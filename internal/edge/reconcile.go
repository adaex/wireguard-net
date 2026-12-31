package edge

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/adaex/wireguard-net/internal/config"
	"github.com/adaex/wireguard-net/internal/sys"
)

const (
	defaultDADSteps       = 5
	defaultRetryDelay     = 5 * time.Second
	defaultRetrySettle    = 500 * time.Millisecond
	defaultDirectCooldown = 1800 * time.Second
	defaultLANNotifyHint  = "已进入配置的内网，请检查网络模式"
)

var (
	dadSteps    = defaultDADSteps
	dadInterval = 500 * time.Millisecond
	retryDelay  = defaultRetryDelay
	retrySettle = defaultRetrySettle
)

// ReconcileHooks 允许 watcher 在自愈重试等待期间注入真实网络变更通知，
// 以便在 IPv4/IPv6 就绪后提前重试并消费已排队的 network 事件。
type ReconcileHooks struct {
	NetChanged        <-chan struct{}
	ConsumeNetPending func()
}

// Reconcile 由 wireguard-net-watcher 进程内调用的单次自愈引擎，支持 ctx 随时取消。
func Reconcile(ctx context.Context, paths config.Paths, reason string, detail string, logger *sys.Logger, hooks *ReconcileHooks) int {
	env, err := config.LoadEnv(paths.EnvFile())
	if err != nil {
		logger.Printf("读取配置失败：%v", err)
		return 1
	}
	coreIP := env.CoreWGIP
	if coreIP == "" {
		coreIP = config.DefaultCoreIP
	}

	// 0. startup 距上次 up 不足 15s 直接跳过；
	//    仅由 utun 触发时：刚主动拆除或失败清理 10s 内一律跳过防自激循环，
	//    刚完成初始化/拉起 10s 内仅在 utun 仍活跃时跳过（若 wireguard-go 意外崩溃仍立即自愈）
	lastUpAge := readStateAge(paths.StateDir, stateLastUp)
	if reason == "startup" && lastUpAge >= 0 && lastUpAge < 15*time.Second {
		logger.Printf("跳过（startup 距上次 up 仅 %ds）", int(lastUpAge.Seconds()))
		return 0
	}
	if reason == "network" && isUtunOnlyDetail(detail) {
		utunState, utunAge := readUtunState(paths.StateDir)
		if utunState == "down" && utunAge >= 0 && utunAge < 10*time.Second {
			logger.Printf("跳过（utun 刚完成拆除，忽略自激事件：%s）", detail)
			return 0
		}
		recentUp := (utunState == "up" && utunAge >= 0 && utunAge < 10*time.Second) ||
			(lastUpAge >= 0 && lastUpAge < 10*time.Second)
		if recentUp {
			if _, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir); ok {
				logger.Printf("跳过（utun 刚完成初始化，忽略自激事件：%s）", detail)
				return 0
			}
		}
	}

	// 1. 检测默认路由：离线立即清理失效 SSH 片段（ctx 取消时直接退出，绝不误判离线删片段；离线保留内网提醒去重标）
	v6Iface, hasRoute, err := checkDefaultRouteFn(ctx)
	if err != nil {
		return 0
	}
	if !hasRoute {
		cleanStaleFrag(ctx, paths, coreIP, "跳过", "当前无默认路由，离线", logger)
		return 0
	}

	// 2. 有 IPv6 默认路由时等待 DAD 完成再探测出站 IPv6
	var rawV6, v6 string
	if v6Iface != "" {
		waitV6DAD(ctx, v6Iface)
		if ctx.Err() != nil {
			return 0
		}
		rawV6 = detectOutboundV6Fn()
		if rawV6 != "" {
			if config.MatchLANV6Prefix(rawV6, env.LANV6Prefix) {
				_, hasUtun := sys.ActiveUtun(paths.NameFile(), paths.RunDir)
				if fileExistsOrSymlink(paths.SSHFrag) || hasUtun {
					logger.Printf("检测到内网 IPv6（%s），执行清理残留隧道与 SSH 片段", rawV6)
					_ = runWatchUp(ctx, paths, logger)
				} else {
					logger.Printf("跳过（内网前缀：%s，无残留）", rawV6)
				}
				if ctx.Err() != nil {
					return 0
				}
				notifyLANOnce(ctx, paths, env, logger)
				return 0
			}
			clearLANNotified(paths.StateDir)
			if config.IsGlobalIPv6(rawV6) {
				v6 = rawV6
			}
		}
	}

	// 3. 零打断守卫：本地状态一致且 1 秒 ping 通则静默跳过
	curMode := ReadWGMode(paths.SSHFrag)
	if curMode != "" {
		if _, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir); ok {
			canSkip := false
			switch curMode {
			case "direct":
				lastV6 := readTrimmed(filepath.Join(paths.StateDir, stateDirectV6))
				if v6 != "" && v6 == lastV6 {
					canSkip = true
				} else if v6 == "" {
					logger.Printf("检测到公网 IPv6 丢失（%s -> 无），重连隧道", emptyAsNone(lastV6))
				} else {
					logger.Printf("检测到公网 IPv6 变更（%s -> %s），刷新直连端点", emptyAsNone(lastV6), v6)
				}
			case "relay":
				if v6 == "" {
					canSkip = true
				} else if inDirectCooldown(paths.StateDir, v6, time.Now()) {
					canSkip = true
				} else {
					logger.Printf("当前处于盲中继且检测到可用公网 IPv6（%s），尝试切回直连", v6)
				}
			}
			if canSkip {
				if rtt, ok := pingCoreFn(ctx, coreIP, 1); ok {
					logger.Printf("跳过（%s 健康，%s）", curMode, rtt)
					return 0
				}
				if ctx.Err() != nil {
					return 0
				}
				logger.Printf("%s 隧道 ping 超时（1s），执行重连", curMode)
			}
		} else {
			logger.Printf("本地隧道接口缺失（mode=%s），执行拉起", curMode)
		}
	} else {
		logger.Printf("本地隧道未就绪（mode=无），执行拉起")
	}

	// 4. 执行自愈拉起；若 Wi-Fi 刚关联未完全通公网，最多等待 5s 补试一次（期间若收到真实网络变化则短暂落稳后提前重试）
	var netChanged <-chan struct{}
	var consumeNetPending func()
	if hooks != nil {
		netChanged = hooks.NetChanged
		consumeNetPending = hooks.ConsumeNetPending
	}

	drainNotify(netChanged)
	start := time.Now()
	var rc int
	for attempt := 1; attempt <= 2; attempt++ {
		if ctx.Err() != nil {
			return 0
		}
		rc = runWatchUp(ctx, paths, logger)
		if ctx.Err() != nil {
			return 0
		}
		elapsed := formatElapsed(time.Since(start))
		if rc == 0 {
			logger.Printf("自愈结束（耗时 %s）", elapsed)
			return 0
		}
		if rc == 3 {
			notifyLANOnce(ctx, paths, env, logger)
			logger.Printf("自愈收口（内网拦截，rc=3，耗时 %s）", elapsed)
			return 0
		}
		if attempt == 2 {
			logger.Printf("自愈失败（rc=%d，耗时 %s）", rc, elapsed)
			return rc
		}
		_, hasRoute, err := checkDefaultRouteFn(ctx)
		if err != nil {
			return 0
		}
		if !hasRoute {
			cleanStaleFrag(ctx, paths, coreIP, "中止重试", "当前无默认路由，离线", logger)
			return 0
		}
		logger.Printf("首次自愈失败（rc=%d），最多 %ds 后重试一次...", rc, int(retryDelay.Seconds()))
		early, canceled := waitRetryDelay(ctx, retryDelay, retrySettle, netChanged)
		if canceled || ctx.Err() != nil {
			return 0
		}
		// 先消费已触发本次提前唤醒的待办网络事件，再读取路由与等待 DAD，
		// 避免在路由校验或长达 2.5s 的 waitV6DAD 期间新到达的重连/切网事件被事后误吞
		if early && consumeNetPending != nil {
			consumeNetPending()
		}
		retryV6Iface, retryHasRoute, err := checkDefaultRouteFn(ctx)
		if err != nil {
			return 0
		}
		if !retryHasRoute {
			cleanStaleFrag(ctx, paths, coreIP, "中止重试", "重试前无默认路由，离线", logger)
			return 0
		}
		if retryV6Iface != "" && (early || netChanged == nil || retryV6Iface != v6Iface) {
			// 新到达的 IPv6 地址可能仍处于 DAD tentative，等待就绪再发起重试，
			// 避免绕过内网 LAN_V6_PREFIX 拦截或未等出站地址可用就退回盲中继
			waitV6DAD(ctx, retryV6Iface)
			if ctx.Err() != nil {
				return 0
			}
		}
		if early {
			logger.Printf("检测到网络变化，提前重试...")
		}
	}
	return rc
}

// notifyLANOnce 按「单次停留内网」去重发送桌面提醒：仅投递返回 nil 时落盘 lan-notified，失败记日志留待下次真实事件重试。
func notifyLANOnce(ctx context.Context, paths config.Paths, env *config.Env, logger *sys.Logger) {
	if ctx.Err() != nil || isLANNotified(paths.StateDir) {
		return
	}
	hint := strings.TrimSpace(env.LANNotifyHint)
	if hint == "" {
		hint = defaultLANNotifyHint
	}
	if err := sendDesktopNotificationFn(ctx, "wireguard-net", hint); err != nil {
		if ctx.Err() == nil {
			logger.Printf("发送内网桌面提醒失败（留待下次重试）：%v", err)
		}
		return
	}
	if err := markLANNotified(paths.StateDir); err != nil {
		logger.Printf("写入内网提醒去重标记失败：%v", err)
		return
	}
	logger.Printf("已发送内网桌面提醒")
}

func drainNotify(ch <-chan struct{}) {
	if ch == nil {
		return
	}
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		default:
			return
		}
	}
}

func waitRetryDelay(ctx context.Context, delay, settle time.Duration, netChanged <-chan struct{}) (early bool, canceled bool) {
	if ctx.Err() != nil {
		return false, true
	}
	deadline := time.Now().Add(delay)
	timer := time.NewTimer(delay)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return early, true
		case <-timer.C:
			return early, false
		case _, ok := <-netChanged:
			if !ok {
				netChanged = nil
				continue
			}
			if ctx.Err() != nil {
				return early, true
			}
			early = true
			d := min(settle, time.Until(deadline))
			if d <= 0 {
				return true, false
			}
			timer.Reset(d)
		}
	}
}

func formatElapsed(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.1fs", d.Seconds())
}

func runWatchUp(ctx context.Context, paths config.Paths, logger *sys.Logger) int {
	upLog := logger.LineWriter("wireguard-net-up")
	defer upLog.Flush()
	return CmdUp(ctx, paths, UpOptions{
		FromWatch: true,
		Out:       upLog,
		ErrOut:    upLog,
	})
}

func waitV6DAD(ctx context.Context, iface string) {
	for i := 0; i < dadSteps; i++ {
		if hasUsableV6Fn(ctx, iface) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(dadInterval):
		}
	}
}

func cleanStaleFrag(ctx context.Context, paths config.Paths, coreIP, action, trigger string, logger *sys.Logger) {
	if ctx.Err() != nil {
		return
	}
	if !fileExistsOrSymlink(paths.SSHFrag) {
		logger.Printf("%s（%s）", action, trigger)
		return
	}
	lock, err := sys.AcquireLock(filepath.Join(paths.StateDir, "op.lock"), 0)
	if err != nil {
		logger.Printf("%s（%s，已有操作持有锁）", action, trigger)
		return
	}
	defer lock.Release()

	if ctx.Err() != nil {
		return
	}
	if !fileExistsOrSymlink(paths.SSHFrag) {
		logger.Printf("%s（%s）", action, trigger)
		return
	}
	if _, hasUtun := sys.ActiveUtun(paths.NameFile(), paths.RunDir); !hasUtun {
		_ = os.Remove(paths.SSHFrag)
		logger.Printf("%s（%s，已清理失效 %s）", action, trigger, paths.SSHFrag)
		return
	}
	_, hasRoute, err := checkDefaultRouteFn(ctx)
	if err != nil {
		return
	}
	if !hasRoute {
		_ = os.Remove(paths.SSHFrag)
		logger.Printf("%s（%s，已清理失效 %s）", action, trigger, paths.SSHFrag)
		return
	}
	_, ok := pingCoreFn(ctx, coreIP, 1)
	if ctx.Err() != nil {
		return
	}
	if !ok {
		_ = os.Remove(paths.SSHFrag)
		logger.Printf("%s（%s，已清理失效 %s）", action, trigger, paths.SSHFrag)
		return
	}
	logger.Printf("跳过（路由已恢复，保留 %s）", paths.SSHFrag)
}

func readStateAge(stateDir, name string) time.Duration {
	st, err := os.Stat(filepath.Join(stateDir, name))
	if err != nil {
		return -1
	}
	return time.Since(st.ModTime())
}

func readUtunState(stateDir string) (string, time.Duration) {
	f, err := os.Open(filepath.Join(stateDir, stateLastUtun))
	if err != nil {
		return "", -1
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", -1
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return "", -1
	}
	return strings.TrimSpace(string(data)), time.Since(st.ModTime())
}

func readTrimmed(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func inDirectCooldown(stateDir, v6 string, now time.Time) bool {
	line := readTrimmed(filepath.Join(stateDir, stateFailedDirectV6))
	fields := strings.Fields(line)
	if len(fields) != 2 || fields[1] != v6 {
		return false
	}
	ts, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || ts <= 0 {
		return false
	}
	age := now.Unix() - ts
	return age >= 0 && age < int64(defaultDirectCooldown.Seconds())
}

func isUtunOnlyDetail(detail string) bool {
	return sys.IsUtunOnlyKeys(strings.Split(detail, ","))
}

func emptyAsNone(s string) string {
	if s == "" {
		return "无"
	}
	return s
}
