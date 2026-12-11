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
	NetworkDebounce time.Duration
	StartupDelay    time.Duration
	TaskTimeout     time.Duration
	SleepWaitLimit  time.Duration
}

// DefaultConfig 返回经过实测调优的默认参数（wake 1s 极速恢复，network 3s 防抖，startup 1s）。
func DefaultConfig() Config {
	return Config{
		WakeDebounce:    1 * time.Second,
		NetworkDebounce: 3 * time.Second,
		StartupDelay:    1 * time.Second,
		TaskTimeout:     120 * time.Second,
		SleepWaitLimit:  4 * time.Second,
	}
}

// Runner 是 watcher 触发的单次自愈回调。
type Runner func(ctx context.Context, reason string, detail string) int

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
	debounceTimer *time.Timer
	timerGen      uint64
	running       bool
	runCancel     context.CancelFunc
	runDone       chan struct{}
}

func NewController(cfg Config, runner Runner, logger *sys.Logger) *Controller {
	if cfg.WakeDebounce <= 0 {
		cfg.WakeDebounce = 1 * time.Second
	}
	if cfg.NetworkDebounce <= 0 {
		cfg.NetworkDebounce = 3 * time.Second
	}
	if cfg.StartupDelay < 0 {
		cfg.StartupDelay = 1 * time.Second
	}
	if cfg.TaskTimeout <= 0 {
		cfg.TaskTimeout = 120 * time.Second
	}
	if cfg.SleepWaitLimit <= 0 {
		cfg.SleepWaitLimit = 4 * time.Second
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
	if reason > c.pendingReason {
		c.pendingReason = reason
		c.pendingKeys = nil
	}
	if reason == c.pendingReason && len(keys) > 0 {
		c.pendingKeys = appendUniqueKeys(c.pendingKeys, keys)
	}
	if c.running {
		return
	}
	c.armTimerLocked(c.delayFor(c.pendingReason))
}

func (c *Controller) delayFor(r Reason) time.Duration {
	switch r {
	case ReasonWake:
		return c.cfg.WakeDebounce
	case ReasonStartup:
		return c.cfg.StartupDelay
	default:
		return c.cfg.NetworkDebounce
	}
}

func (c *Controller) armTimerLocked(d time.Duration) {
	if c.debounceTimer != nil {
		c.debounceTimer.Stop()
	}
	c.timerGen++
	gen := c.timerGen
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
}

func (c *Controller) onDebounceFired(gen uint64) {
	c.mu.Lock()
	if gen != c.timerGen || c.closed || c.sleeping || c.running || c.pendingReason == ReasonNone {
		c.mu.Unlock()
		return
	}
	reason := c.pendingReason
	detail := strings.Join(c.pendingKeys, ",")
	c.pendingReason = ReasonNone
	c.pendingKeys = nil
	c.debounceTimer = nil

	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.TaskTimeout)
	done := make(chan struct{})
	c.running = true
	c.runCancel = cancel
	c.runDone = done
	c.mu.Unlock()

	if detail != "" {
		c.logger.Printf("触发自愈（原因=%s: %s）", reason.String(), detail)
	} else {
		c.logger.Printf("触发自愈（原因=%s）", reason.String())
	}

	go func() {
		defer func() {
			c.mu.Lock()
			c.running = false
			c.runCancel = nil
			c.runDone = nil
			if !c.closed && !c.sleeping && c.pendingReason != ReasonNone {
				c.armTimerLocked(c.delayFor(c.pendingReason))
			}
			c.mu.Unlock()

			cancel()
			close(done)
		}()

		rc := c.runner(ctx, reason.String(), detail)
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
	c.pendingReason = ReasonNone
	c.pendingKeys = nil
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
	c.pendingReason = ReasonNone
	c.pendingKeys = nil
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
