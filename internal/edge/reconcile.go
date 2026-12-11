package edge

import (
	"context"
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
	defaultDirectCooldown = 1800 * time.Second
)

// Reconcile 由 wireguard-net-watcher 进程内调用的单次自愈引擎，支持 ctx 随时取消。
func Reconcile(ctx context.Context, paths config.Paths, reason string, detail string, logger *sys.Logger) int {
	env, err := config.LoadEnv(paths.EnvFile())
	if err != nil {
		logger.Printf("读取配置失败：%v", err)
		return 1
	}
	coreIP := env.CoreWGIP
	if coreIP == "" {
		coreIP = config.DefaultCoreIP
	}

	// 0. startup 距上次 up 不足 15s 直接跳过；仅由 utun 触发且距上次 up 不足 10s 且 utun 存在时跳过防自激
	lastUpAge := readLastUpAge(paths.StateDir)
	if reason == "startup" && lastUpAge >= 0 && lastUpAge < 15*time.Second {
		logger.Printf("跳过（startup 距上次 up 仅 %ds）", int(lastUpAge.Seconds()))
		return 0
	}
	if reason == "network" && isUtunOnlyDetail(detail) && lastUpAge >= 0 && lastUpAge < 10*time.Second {
		if _, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir); ok {
			logger.Printf("跳过（utun 刚完成初始化，忽略自激事件：%s）", detail)
			return 0
		}
	}

	// 1. 检测默认路由：离线立即清理失效 SSH 片段
	v6Iface, hasV6 := sys.DefaultV6Iface(ctx)
	if ctx.Err() != nil {
		return 0
	}
	if !hasV6 && !sys.HasDefaultV4(ctx) {
		cleanStaleFrag(ctx, paths, coreIP, "跳过", "当前无默认路由，离线", logger)
		return 0
	}

	// 2. 有 IPv6 默认路由时等待 DAD 完成再探测出站 IPv6
	var rawV6, v6 string
	if hasV6 {
		waitV6DAD(ctx, v6Iface)
		if ctx.Err() != nil {
			return 0
		}
		rawV6 = sys.DetectOutboundV6()
		if rawV6 != "" && config.MatchLANV6Prefix(rawV6, env.LANV6Prefix) {
			_, hasUtun := sys.ActiveUtun(paths.NameFile(), paths.RunDir)
			if fileExistsOrSymlink(paths.SSHFrag) || hasUtun {
				logger.Printf("检测到内网 IPv6（%s），执行清理残留隧道与 SSH 片段", rawV6)
				_ = runWatchUp(ctx, paths, logger)
			} else {
				logger.Printf("跳过（内网前缀：%s，无残留）", rawV6)
			}
			return 0
		}
		if rawV6 != "" && config.IsGlobalIPv6(rawV6) {
			v6 = rawV6
		}
	}

	// 3. 零打断守卫：本地状态一致且 1 秒 ping 通则静默跳过
	curMode := ReadWGMode(paths.SSHFrag)
	if curMode != "" {
		if _, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir); ok {
			canSkip := false
			switch curMode {
			case "direct":
				lastV6 := readTrimmed(filepath.Join(paths.StateDir, "direct-v6"))
				if v6 != "" && v6 == lastV6 {
					canSkip = true
				} else {
					logger.Printf("检测到公网 IPv6 变更（%s -> %s），刷新直连端点", emptyAsNone(lastV6), emptyAsNone(v6))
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
				if rtt, ok := sys.PingCore(ctx, coreIP, 1); ok {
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

	// 4. 执行自愈拉起；若 Wi-Fi 刚关联未完全通公网，间隔 5s 补试一次
	start := time.Now()
	var rc int
	for attempt := 1; attempt <= 2; attempt++ {
		if ctx.Err() != nil {
			return 0
		}
		rc = runWatchUp(ctx, paths, logger)
		elapsed := int(time.Since(start).Seconds())
		if rc == 0 {
			logger.Printf("自愈结束（耗时 %ds）", elapsed)
			return 0
		}
		if rc == 3 {
			logger.Printf("自愈收口（内网拦截，rc=3，耗时 %ds）", elapsed)
			return 0
		}
		if attempt == 2 {
			logger.Printf("自愈失败（rc=%d，耗时 %ds）", rc, elapsed)
			return rc
		}
		if !hasAnyDefaultRoute(ctx) {
			cleanStaleFrag(ctx, paths, coreIP, "中止重试", "当前无默认路由，离线", logger)
			return 0
		}
		logger.Printf("首次自愈失败（rc=%d），%ds 后重试一次...", rc, int(defaultRetryDelay.Seconds()))
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(defaultRetryDelay):
		}
		if !hasAnyDefaultRoute(ctx) {
			cleanStaleFrag(ctx, paths, coreIP, "中止重试", "重试前无默认路由，离线", logger)
			return 0
		}
	}
	return rc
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
	for i := 0; i < defaultDADSteps; i++ {
		if sys.HasUsableV6(ctx, iface) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func hasAnyDefaultRoute(ctx context.Context) bool {
	if _, ok := sys.DefaultV6Iface(ctx); ok {
		return true
	}
	return sys.HasDefaultV4(ctx)
}

func cleanStaleFrag(ctx context.Context, paths config.Paths, coreIP, action, trigger string, logger *sys.Logger) {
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

	if !fileExistsOrSymlink(paths.SSHFrag) {
		logger.Printf("%s（%s）", action, trigger)
		return
	}
	_, hasUtun := sys.ActiveUtun(paths.NameFile(), paths.RunDir)
	if !hasAnyDefaultRoute(ctx) || !hasUtun {
		_ = os.Remove(paths.SSHFrag)
		logger.Printf("%s（%s，已清理失效 %s）", action, trigger, paths.SSHFrag)
		return
	}
	if _, ok := sys.PingCore(ctx, coreIP, 1); !ok {
		_ = os.Remove(paths.SSHFrag)
		logger.Printf("%s（%s，已清理失效 %s）", action, trigger, paths.SSHFrag)
		return
	}
	logger.Printf("跳过（路由已恢复，保留 %s）", paths.SSHFrag)
}

func readLastUpAge(stateDir string) time.Duration {
	st, err := os.Stat(filepath.Join(stateDir, "last-up"))
	if err != nil {
		return -1
	}
	return time.Since(st.ModTime())
}

func readTrimmed(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func inDirectCooldown(stateDir, v6 string, now time.Time) bool {
	line := readTrimmed(filepath.Join(stateDir, "failed-direct-v6"))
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
	if detail == "" {
		return false
	}
	parts := strings.Split(detail, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "utun") {
			return false
		}
	}
	return true
}

func emptyAsNone(s string) string {
	if s == "" {
		return "无"
	}
	return s
}
