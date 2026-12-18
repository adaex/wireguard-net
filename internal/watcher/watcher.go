package watcher

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/adaex/wireguard-net/internal/sys"
)

type Reason int

const (
	ReasonNone Reason = iota
	ReasonStartup
	ReasonNetwork
	ReasonWake
)

func (r Reason) String() string {
	switch r {
	case ReasonWake:
		return "wake"
	case ReasonNetwork:
		return "network"
	case ReasonStartup:
		return "startup"
	default:
		return "none"
	}
}

// Config 控制 watcher 的去抖与超时参数。
type Config struct {
	WakeDebounce    time.Duration
	WakeMaxDelay    time.Duration
	NetworkDebounce time.Duration
	StartupDelay    time.Duration
	TaskTimeout     time.Duration
	SleepWaitLimit  time.Duration
}

// DefaultConfig 返回经过实测调优的默认参数（wake 1s 极速恢复且最多顺延至 2s，network 3s 防抖，startup 1s）。
func DefaultConfig() Config {
	return Config{
		WakeDebounce:    1 * time.Second,
		WakeMaxDelay:    2 * time.Second,
		NetworkDebounce: 3 * time.Second,
		StartupDelay:    1 * time.Second,
		TaskTimeout:     120 * time.Second,
		SleepWaitLimit:  4 * time.Second,
	}
}

// Event 描述单次自愈触发的上下文与重试协作钩子。
type Event struct {
	Reason            string
	Detail            string
	NetChanged        <-chan struct{}
	ConsumeNetPending func()
}

// Runner 是 watcher 触发的单次自愈回调。
type Runner func(ctx context.Context, ev Event) int

// Controller 管理去抖、优先级合并、单并发执行与休眠/退出时的同步取消。
type Controller struct {
	cfg    Config
	runner Runner
	logger *sys.Logger

	mu            sync.Mutex
	sleeping      bool
	closed        bool
	pendingReason Reason
	pendingKeys   []string
	wakeDeadline  time.Time
	debounceTimer *time.Timer
	timerDeadline time.Time
	timerGen      uint64
	running       bool
	runCancel     context.CancelFunc
	runDone       chan struct{}
	runNetNotify  chan struct{}
}

func NewController(cfg Config, runner Runner, logger *sys.Logger) *Controller {
	def := DefaultConfig()
	if cfg.WakeDebounce <= 0 {
		cfg.WakeDebounce = def.WakeDebounce
	}
	if cfg.WakeMaxDelay <= 0 {
		cfg.WakeMaxDelay = def.WakeMaxDelay
	}
	if cfg.WakeMaxDelay < cfg.WakeDebounce {
		cfg.WakeMaxDelay = cfg.WakeDebounce
	}
	if cfg.NetworkDebounce <= 0 {
		cfg.NetworkDebounce = def.NetworkDebounce
	}
	if cfg.StartupDelay < 0 {
		cfg.StartupDelay = def.StartupDelay
	}
	if cfg.TaskTimeout <= 0 {
		cfg.TaskTimeout = def.TaskTimeout
	}
	if cfg.SleepWaitLimit <= 0 {
		cfg.SleepWaitLimit = def.SleepWaitLimit
	}
	return &Controller{
		cfg:    cfg,
		runner: runner,
		logger: logger,
	}
}

// Schedule 记录一个触发事件并按原因刷新去抖定时器。
func (c *Controller) Schedule(reason Reason, keys []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.sleeping || reason == ReasonNone {
		return
	}
	upgraded := false
	if reason > c.pendingReason {
		c.pendingReason = reason
		c.pendingKeys = nil
		upgraded = true
		if reason == ReasonWake {
			c.wakeDeadline = time.Now().Add(c.cfg.WakeMaxDelay)
		}
	}
	if reason == c.pendingReason && len(keys) > 0 {
		c.pendingKeys = appendUniqueKeys(c.pendingKeys, keys)
	}
	if c.running {
		if c.runNetNotify != nil && reason == ReasonNetwork && !sys.IsUtunOnlyKeys(keys) {
			select {
			case c.runNetNotify <- struct{}{}:
			default:
			}
		}
		return
	}
	if !upgraded && c.pendingReason == ReasonWake && c.debounceTimer != nil {
		// 等待唤醒自愈期间，非网络事件、纯 utun* 通知或已达最大顺延上限时均不再重置唤醒定时器
		if reason != ReasonNetwork || sys.IsUtunOnlyKeys(keys) || !c.timerDeadline.Before(c.wakeDeadline) {
			return
		}
	}
	c.armTimerLocked(c.delayLocked(c.pendingReason))
}

func (c *Controller) delayLocked(r Reason) time.Duration {
	switch r {
	case ReasonWake:
		return max(0, min(c.cfg.WakeDebounce, time.Until(c.wakeDeadline)))
	case ReasonStartup:
		return c.cfg.StartupDelay
	default:
		return c.cfg.NetworkDebounce
	}
}

func (c *Controller) clearPendingLocked() {
	c.pendingReason = ReasonNone
	c.pendingKeys = nil
	c.wakeDeadline = time.Time{}
}

func (c *Controller) consumePendingNetwork(netNotify chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.runNetNotify != netNotify {
		return
	}
	if c.pendingReason == ReasonNetwork {
		c.clearPendingLocked()
	}
	select {
	case <-netNotify:
	default:
	}
}

func (c *Controller) armTimerLocked(d time.Duration) {
	if c.debounceTimer != nil {
		c.debounceTimer.Stop()
	}
	c.timerGen++
	gen := c.timerGen
	c.timerDeadline = time.Now().Add(d)
	c.debounceTimer = time.AfterFunc(d, func() {
		c.onDebounceFired(gen)
	})
}

func (c *Controller) disarmTimerLocked() {
	c.timerGen++
	if c.debounceTimer != nil {
		c.debounceTimer.Stop()
		c.debounceTimer = nil
	}
	c.timerDeadline = time.Time{}
}

func (c *Controller) onDebounceFired(gen uint64) {
	c.mu.Lock()
	if gen != c.timerGen || c.closed || c.sleeping || c.running || c.pendingReason == ReasonNone {
		c.mu.Unlock()
		return
	}
	reason := c.pendingReason
	detail := strings.Join(c.pendingKeys, ",")
	c.clearPendingLocked()
	c.debounceTimer = nil
	c.timerDeadline = time.Time{}

	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.TaskTimeout)
	done := make(chan struct{})
	netNotify := make(chan struct{}, 1)
	c.running = true
	c.runCancel = cancel
	c.runDone = done
	c.runNetNotify = netNotify
	c.mu.Unlock()

	if detail != "" {
		c.logger.Printf("触发自愈（原因=%s: %s）", reason.String(), detail)
	} else {
		c.logger.Printf("触发自愈（原因=%s）", reason.String())
	}

	ev := Event{
		Reason:     reason.String(),
		Detail:     detail,
		NetChanged: netNotify,
		ConsumeNetPending: func() {
			c.consumePendingNetwork(netNotify)
		},
	}

	go func() {
		defer func() {
			c.mu.Lock()
			c.running = false
			c.runCancel = nil
			c.runDone = nil
			c.runNetNotify = nil
			if !c.closed && !c.sleeping && c.pendingReason != ReasonNone {
				c.armTimerLocked(c.delayLocked(c.pendingReason))
			}
			c.mu.Unlock()

			cancel()
			close(done)
		}()

		rc := c.runner(ctx, ev)
		if ctx.Err() == context.DeadlineExceeded {
			c.logger.Printf("自愈执行超 %ds，已终止", int(c.cfg.TaskTimeout.Seconds()))
		} else if rc != 0 && ctx.Err() == nil {
			c.logger.Printf("自愈返回退出码=%d", rc)
		}
	}()
}

// OnWillSleep 在系统即将休眠时同步取消并等待在途自愈任务退出（供 IOKit 回调在 IOAllowPowerChange 前调用）。
func (c *Controller) OnWillSleep() {
	c.mu.Lock()
	c.sleeping = true
	c.clearPendingLocked()
	c.disarmTimerLocked()
	cancel := c.runCancel
	done := c.runDone
	c.mu.Unlock()

	c.logger.Printf("系统即将休眠，暂停网络事件监听")
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(c.cfg.SleepWaitLimit):
			c.logger.Printf("等待在途自愈退出超过 %v，提前放行系统休眠", c.cfg.SleepWaitLimit)
		}
	}
}

// OnWake 在系统真实唤醒（Full Wake）后恢复监听并按 wake 去抖时间触发自愈。
func (c *Controller) OnWake() {
	c.mu.Lock()
	c.sleeping = false
	c.mu.Unlock()
	c.logger.Printf("系统已唤醒")
	c.Schedule(ReasonWake, nil)
}

// Stop 关闭控制器并同步等待在途任务退出。
func (c *Controller) Stop() {
	c.mu.Lock()
	c.closed = true
	c.clearPendingLocked()
	c.disarmTimerLocked()
	cancel := c.runCancel
	done := c.runDone
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func appendUniqueKeys(dst []string, add []string) []string {
	for _, k := range add {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		dup := false
		for _, exist := range dst {
			if exist == k {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, k)
		}
	}
	return dst
}

// ShortenSCKey 裁剪 SystemConfiguration 键前缀，保持日志简洁可读。
func ShortenSCKey(raw string) string {
	const (
		ifacePfx = "State:/Network/Interface/"
		netPfx   = "State:/Network/"
	)
	if strings.HasPrefix(raw, ifacePfx) {
		return strings.TrimPrefix(raw, ifacePfx)
	}
	if strings.HasPrefix(raw, netPfx) {
		return strings.TrimPrefix(raw, netPfx)
	}
	return raw
}
