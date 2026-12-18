package edge

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adaex/wireguard-net/internal/config"
	"github.com/adaex/wireguard-net/internal/sys"
)

// SignalRoute 描述一条到达 core 的 SSH 信令通道。
type SignalRoute struct {
	Hop     string
	DstHost string
	DstPort string
}

func (r SignalRoute) Label() string {
	if r.DstHost == "127.0.0.1" && r.DstPort != "" {
		return r.Hop + ":" + r.DstPort
	}
	return r.Hop
}

// UpOptions 控制 CmdUp 的运行模式（前台 CLI 或后台 watcher 进程内调用）。
type UpOptions struct {
	FromWatch bool
	Version   string
	Out       io.Writer
	ErrOut    io.Writer
}

func (o *UpOptions) out() io.Writer {
	if o.Out != nil {
		return o.Out
	}
	return os.Stdout
}

func (o *UpOptions) errOut() io.Writer {
	if o.ErrOut != nil {
		return o.ErrOut
	}
	return os.Stderr
}

// BuildSignalRoutes 根据 edge 配置组装有序信令候选链。
func BuildSignalRoutes(env *config.Env, preferred *SignalRoute) []SignalRoute {
	var routes []SignalRoute
	addUnique := func(r SignalRoute) {
		for _, exist := range routes {
			if exist == r {
				return
			}
		}
		routes = append(routes, r)
	}
	if preferred != nil && preferred.Hop != "" {
		addUnique(*preferred)
	}
	if env.SignalHost != "" && env.SignalPort != "" && env.SignalPort != "none" {
		addUnique(SignalRoute{
			Hop:     env.SignalHost,
			DstHost: "127.0.0.1",
			DstPort: env.SignalPort,
		})
	}
	if env.CoreLANIP != "" && env.SignalJumps != "" {
		for _, jump := range strings.Fields(env.SignalJumps) {
			addUnique(SignalRoute{
				Hop:     jump,
				DstHost: env.CoreLANIP,
				DstPort: "22",
			})
		}
	}
	return routes
}

func sshCoreVia(ctx context.Context, env *config.Env, route SignalRoute, remoteCmd string, fast bool) (*sys.CmdResult, error) {
	var sshOpts []string
	if fast {
		sshOpts = []string{
			"-o", "IdentitiesOnly=yes",
			"-o", "ConnectTimeout=2",
			"-o", "ServerAliveInterval=2",
			"-o", "ServerAliveCountMax=1",
			"-o", "BatchMode=yes",
			"-o", "ControlMaster=no",
			"-o", "ControlPath=none",
		}
	} else {
		sshOpts = []string{
			"-o", "IdentitiesOnly=yes",
			"-o", "ConnectTimeout=5",
			"-o", "ServerAliveInterval=5",
			"-o", "ServerAliveCountMax=2",
			"-o", "BatchMode=yes",
			"-o", "ControlMaster=no",
			"-o", "ControlPath=none",
		}
	}
	proxyCmd := fmt.Sprintf("/usr/bin/ssh %s -W %s:%s %s", strings.Join(sshOpts, " "), route.DstHost, route.DstPort, route.Hop)
	target := route.DstHost
	if env.CoreUser != "" {
		target = env.CoreUser + "@" + route.DstHost
	}

	args := append([]string{}, sshOpts...)
	args = append(args,
		"-o", "ProxyCommand="+proxyCmd,
		"-p", route.DstPort,
		"-o", "HostKeyAlias="+env.CoreSSHHost,
		target,
		remoteCmd,
	)
	cmdEnv := []string{
		"SSH_ASKPASS_REQUIRE=force",
		"SSH_ASKPASS=/usr/bin/false",
	}
	return sys.RunCmd(ctx, cmdEnv, strings.NewReader(""), "/usr/bin/ssh", args...)
}

func summarizeSSHError(stderr string, runErr error) string {
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Warning: Permanently added") || strings.HasPrefix(line, "** ") || strings.Trim(line, "@") == "" {
			continue
		}
		line = strings.Join(strings.Fields(line), " ")
		if runes := []rune(line); len(runes) > 160 {
			line = string(runes[:157]) + "..."
		}
		return line
	}
	if runErr != nil {
		return runErr.Error()
	}
	return "unknown error"
}

func signalCore(ctx context.Context, env *config.Env, remoteCmd string, fast bool, preferred *SignalRoute) (out string, used *SignalRoute, err error) {
	routes := BuildSignalRoutes(env, preferred)
	if len(routes) == 0 {
		return "", nil, fmt.Errorf("未配置可用信令路由")
	}
	var failures []string
	for _, r := range routes {
		res, runErr := sshCoreVia(ctx, env, r, remoteCmd, fast)
		if fast {
			return strings.TrimSpace(res.Stdout), &r, runErr
		}
		if runErr == nil {
			rCopy := r
			return strings.TrimSpace(res.Stdout), &rCopy, nil
		}
		if ctx.Err() != nil {
			return "", nil, ctx.Err()
		}
		if res.ExitCode != 255 {
			msg := strings.TrimSpace(res.Stderr)
			if msg == "" {
				msg = runErr.Error()
			}
			return "", nil, fmt.Errorf("%s", msg)
		}
		failures = append(failures, fmt.Sprintf("%s: %s", r.Label(), summarizeSSHError(res.Stderr, runErr)))
	}
	return "", nil, fmt.Errorf("全部信令通道不可达（%s）", strings.Join(failures, "; "))
}

func buildRegisterRemoteCmd(env *config.Env, regArgs string) string {
	cmd := fmt.Sprintf("/usr/bin/sudo -n %s %s", config.RegisterBin, regArgs)
	if env.EdgeAddrDir != "" && config.IsValidRelDir(env.EdgeAddrDir) {
		cmd += fmt.Sprintf(` && { /bin/rm -f "$HOME/%s/%s" 2>/dev/null || true; }`, env.EdgeAddrDir, env.EdgeAlias)
	}
	return cmd
}

func runEdgeCtl(ctx context.Context, paths config.Paths, action string) (string, error) {
	// 始终强制非交互 sudo -n，防止 sudoers 缺失时后台进程组挂起读密码导致无法取消
	res, err := sys.RunCmd(ctx, nil, nil, "/usr/bin/sudo", "-n", paths.EdgeCtlBin, action)
	if err != nil {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = err.Error()
		}
		if strings.Contains(strings.ToLower(msg), "password") {
			msg += "（免密 sudoers 缺失或失效，请重新运行 sudo wgn install edge）"
		}
		return strings.TrimSpace(res.Stdout), fmt.Errorf("%s", msg)
	}
	return strings.TrimSpace(res.Stdout), nil
}

// RenderWatcherPlist 生成 LaunchAgent local.wireguard-net-watcher.plist XML（自动派生独立 .launchd.log 路径）。
func RenderWatcherPlist(watcherBin, logPath string) string {
	return sys.RenderLaunchdPlist(sys.LaunchdPlistOptions{
		Label:       config.WatcherLabel,
		Program:     watcherBin,
		LogPath:     config.LaunchdLogPath(logPath),
		EnvPath:     "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
		SessionType: "Aqua",
	})
}

func watcherDomain() string {
	return fmt.Sprintf("gui/%d", os.Getuid())
}

// EnableWatcher 确保 local.wireguard-net-watcher 已按最新 plist 装载（仅 bootout + bootstrap）。
func EnableWatcher(ctx context.Context, paths config.Paths) error {
	if _, err := os.Stat(paths.WatcherBin); err != nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(paths.WatcherLog), 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(paths.WatcherPlist), 0755); err != nil {
		return err
	}

	desired := RenderWatcherPlist(paths.WatcherBin, paths.WatcherLog)
	changed := true
	if cur, err := os.ReadFile(paths.WatcherPlist); err == nil && string(cur) == desired {
		changed = false
	} else {
		if err := sys.WriteFileAtomic(paths.WatcherPlist, []byte(desired), 0644, -1, -1); err != nil {
			return err
		}
	}

	domain := watcherDomain()
	target := domain + "/" + config.WatcherLabel
	loaded := sys.LaunchdIsLoaded(ctx, target)
	if !changed && loaded {
		return nil
	}

	writeStateTimestamp(paths.StateDir, stateLastUp)

	if !loaded {
		return sys.BootstrapLaunchdService(ctx, domain, paths.WatcherPlist)
	}
	return sys.ReloadLoadedLaunchdService(ctx, domain, config.WatcherLabel, paths.WatcherPlist)
}

const (
	stateDirectV6       = "direct-v6"
	stateFailedDirectV6 = "failed-direct-v6"
	stateLastUp         = "last-up"
	stateLastUtun       = "last-utun"
)

func disableWatcher(ctx context.Context, paths config.Paths, stopService bool) {
	if stopService {
		_ = sys.BootoutLoaded(ctx, watcherDomain()+"/"+config.WatcherLabel)
	}
	_ = os.Remove(paths.WatcherPlist)
	for _, name := range []string{stateDirectV6, stateFailedDirectV6, stateLastUp, stateLastUtun} {
		_ = os.Remove(filepath.Join(paths.StateDir, name))
	}
}

func writeStateTimestamp(stateDir, name string) {
	_ = os.MkdirAll(stateDir, 0700)
	_ = sys.WriteFileAtomic(filepath.Join(stateDir, name), []byte(strconv.FormatInt(time.Now().Unix(), 10)+"\n"), 0600, -1, -1)
}

func recordUtunState(stateDir, state string) {
	_ = os.MkdirAll(stateDir, 0700)
	_ = sys.WriteFileAtomic(filepath.Join(stateDir, stateLastUtun), []byte(state+"\n"), 0600, -1, -1)
}

func recordTunnelState(stateDir, modeTag, v6 string, recordDirectFailure bool) {
	_ = os.MkdirAll(stateDir, 0700)
	if modeTag == "direct" && v6 != "" {
		_ = sys.WriteFileAtomic(filepath.Join(stateDir, stateDirectV6), []byte(v6+"\n"), 0600, -1, -1)
		_ = os.Remove(filepath.Join(stateDir, stateFailedDirectV6))
	} else if modeTag == "relay" {
		_ = os.Remove(filepath.Join(stateDir, stateDirectV6))
		if v6 != "" {
			if recordDirectFailure {
				line := fmt.Sprintf("%d %s\n", time.Now().Unix(), v6)
				_ = sys.WriteFileAtomic(filepath.Join(stateDir, stateFailedDirectV6), []byte(line), 0600, -1, -1)
			}
		} else {
			_ = os.Remove(filepath.Join(stateDir, stateFailedDirectV6))
		}
	}
	writeStateTimestamp(stateDir, stateLastUp)
	_ = os.Remove(filepath.Join(stateDir, stateLastUtun))
}

func selectUpModes(v6, relayEndpoint string, fromWatch, inCooldown bool) (modes []string, skippedDirect bool) {
	if v6 != "" {
		if fromWatch && relayEndpoint != "" && inCooldown {
			skippedDirect = true
		} else {
			modes = append(modes, "direct")
		}
	}
	if relayEndpoint != "" {
		modes = append(modes, "relay")
	}
	return modes, skippedDirect
}

func hasTopSSHInclude(sshConfigPath string) bool {
	f, err := os.Open(sshConfigPath)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.FieldsFunc(line, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '='
		})
		if len(fields) == 0 {
			continue
		}
		kw := strings.ToLower(fields[0])
		if kw == "host" || kw == "match" {
			return false
		}
		if kw == "include" && strings.Contains(line, "wireguard-net.conf") {
			return true
		}
	}
	return false
}

// ReadWGMode 从 ~/.ssh/wireguard-net.conf 读取当前模式标记（direct | relay）。
func ReadWGMode(sshFrag string) string {
	f, err := os.Open(sshFrag)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch line {
		case "# wireguard-net-mode: direct":
			return "direct"
		case "# wireguard-net-mode: relay":
			return "relay"
		}
	}
	return ""
}

func extractWGTransfer(wgOut string) string {
	for _, line := range strings.Split(wgOut, "\n") {
		if idx := strings.Index(line, "transfer:"); idx >= 0 {
			return strings.TrimSpace(line[idx+len("transfer:"):])
		}
	}
	return ""
}

func wgTransferNote(ctx context.Context, paths config.Paths) string {
	out, err := runEdgeCtl(ctx, paths, "status")
	if err != nil {
		return ""
	}
	if xfer := extractWGTransfer(out); xfer != "" {
		return "（本地统计：" + xfer + "）"
	}
	return ""
}

func firstVersionLine(ctx context.Context, bin string, arg string) string {
	if !config.IsExecutableFile(bin) {
		return ""
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	res, err := sys.RunCmd(c, nil, nil, bin, arg)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.Split(res.Stdout, "\n")[0])
}

func isSameFile(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

func startInstalledDriftCheck(ctx context.Context, paths config.Paths, curVer, role string) func(io.Writer) {
	if role != "core" && role != "edge" {
		role = "edge"
	}
	type checkItem struct {
		name      string
		managed   string
		upstream  string
		upVersion string // 非空时直接用该值替代调用 upstream
		arg       string
		mv        string
		uv        string
	}
	var items []checkItem
	if curVer != "" && curVer != "dev" {
		if exe, err := os.Executable(); err != nil || !isSameFile(exe, paths.InstalledBin) {
			items = append(items, checkItem{name: "wgn", managed: paths.InstalledBin, upVersion: curVer, arg: "version"})
		}
	}
	for _, pair := range [][3]string{
		{"wg", paths.WGBin, config.FindUpstreamWGBin()},
		{"wireguard-go", paths.WGGOBin, config.FindUpstreamWGGOBin()},
	} {
		if pair[1] != pair[2] && !isSameFile(pair[1], pair[2]) {
			items = append(items, checkItem{name: pair[0], managed: pair[1], upstream: pair[2], arg: "--version"})
		}
	}
	if len(items) == 0 {
		return func(io.Writer) {}
	}

	var wg sync.WaitGroup
	for i := range items {
		it := &items[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			it.mv = firstVersionLine(ctx, it.managed, it.arg)
		}()
		if it.upVersion != "" {
			it.uv = it.upVersion
		} else {
			wg.Add(1)
			go func() {
				defer wg.Done()
				it.uv = firstVersionLine(ctx, it.upstream, it.arg)
			}()
		}
	}

	return func(errOut io.Writer) {
		wg.Wait()
		if ctx.Err() != nil {
			return
		}
		var drifted []string
		for _, it := range items {
			if it.mv != "" && it.mv != "dev" && it.uv != "" && it.mv != it.uv {
				if it.upVersion != "" {
					drifted = append(drifted, fmt.Sprintf("%s(%s → %s)", it.name, it.mv, it.uv))
				} else {
					drifted = append(drifted, it.name)
				}
			}
		}
		if len(drifted) > 0 {
			fmt.Fprintf(errOut, "提示：系统受管副本已落后于 Homebrew（%s），请运行 sudo wgn install %s 同步升级\n",
				strings.Join(drifted, ", "), role)
		}
	}
}

func fileExistsOrSymlink(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// CmdUp 启动 edge 隧道并启用自愈守护（优先 IPv6 直连，失败切 UDP 盲中继）。
func CmdUp(ctx context.Context, paths config.Paths, opts UpOptions) int {
	out := opts.out()
	errOut := opts.errOut()

	env, err := config.LoadEnv(paths.EnvFile())
	if err != nil {
		fmt.Fprintf(errOut, "错误：缺少 %s（请先执行 sudo wgn install edge）\n", paths.EnvFile())
		return 1
	}
	if err := env.ValidateEdge(); err != nil {
		fmt.Fprintf(errOut, "错误：%s 配置无效：%v\n", paths.EnvFile(), err)
		return 1
	}

	// 操作锁：后台自愈非阻塞，交互式 CLI 最多等 30 秒
	lockTimeout := 30 * time.Second
	if opts.FromWatch {
		lockTimeout = 0
	}
	lock, err := sys.AcquireLock(filepath.Join(paths.StateDir, "op.lock"), lockTimeout)
	if err != nil {
		if opts.FromWatch {
			fmt.Fprintln(errOut, "已有另一 wireguard-net up 正在执行，后台自愈跳过")
			return 0
		}
		fmt.Fprintf(errOut, "错误：已有另一 wireguard-net up 正在执行，获取操作锁超时\n")
		return 1
	}
	defer lock.Release()

	upOK := false
	cleanupMode := "frag" // frag | drop | preserve
	armWatch := false

	defer func() {
		if upOK {
			return
		}
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		switch cleanupMode {
		case "drop":
			_, _ = runEdgeCtl(cleanCtx, paths, "down")
			recordUtunState(paths.StateDir, "down")
			_ = os.Remove(paths.SSHFrag)
		case "preserve":
			if ctx.Err() == nil && fileExistsOrSymlink(paths.SSHFrag) {
				if _, ok := sys.PingCore(cleanCtx, env.CoreWGIP, 1); !ok {
					_ = os.Remove(paths.SSHFrag)
				}
			}
		default:
			_ = os.Remove(paths.SSHFrag)
		}
		if armWatch && !opts.FromWatch && ctx.Err() == nil {
			_ = EnableWatcher(cleanCtx, paths)
		}
	}()

	// 1. 探测内核出站 IPv6
	//    - 若命中 LAN_V6_PREFIX：判定处于同一内网，清残留隧道与 SSH 片段并退 3
	//    - 若是其他非公网 IPv6（如普通家用 ULA）：不拦停，置空跳过直连改走盲中继
	rawV6 := sys.DetectOutboundV6()
	if rawV6 != "" && config.MatchLANV6Prefix(rawV6, env.LANV6Prefix) {
		_, hasUtun := sys.ActiveUtun(paths.NameFile(), paths.RunDir)
		hasFrag := fileExistsOrSymlink(paths.SSHFrag)
		if hasUtun {
			cleanupMode = "drop"
		}
		fmt.Fprintf(errOut, "错误：检测到内网 IPv6 地址（%s，命中 LAN_V6_PREFIX），已取消启动\n", rawV6)
		if opts.FromWatch && (hasUtun || hasFrag) {
			hint := env.LANNotifyHint
			if hint == "" {
				hint = fmt.Sprintf("检测到内网环境（%s），已清理残留隧道", rawV6)
			}
			sys.SendDesktopNotification("wireguard-net", hint)
		}
		return 3
	}

	v6 := ""
	if rawV6 != "" && config.IsGlobalIPv6(rawV6) {
		v6 = rawV6
	}
	armWatch = true

	inCooldown := opts.FromWatch && v6 != "" && inDirectCooldown(paths.StateDir, v6, time.Now())
	modes, skippedDirect := selectUpModes(v6, env.WGRelayEndpoint, opts.FromWatch, inCooldown)
	if len(modes) == 0 {
		fmt.Fprintln(errOut, "错误：当前网络无可用公网 IPv6（且未配置 WG_RELAY_ENDPOINT 盲中继）")
		return 1
	}
	if skippedDirect {
		fmt.Fprintf(out, "提示：公网 IPv6（%s）处于直连冷却期内，跳过直连直接走盲中继\n", v6)
	}

	if !opts.FromWatch {
		flushDrift := startInstalledDriftCheck(ctx, paths, opts.Version, "edge")
		defer flushDrift(errOut)
	}

	if _, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir); ok {
		cleanupMode = "preserve"
	}

	// 2. 依次尝试直连 -> 盲中继
	var lastRoute *SignalRoute
	var modeUsed, modeTag, rtt string

	for idx, mode := range modes {
		if ctx.Err() != nil {
			return 130
		}
		isLast := idx == len(modes)-1
		var ctlCmd, regArgs, epDesc, label string
		if mode == "direct" {
			ctlCmd = "up"
			regArgs = fmt.Sprintf("%s %s %d", env.EdgeAlias, v6, env.EdgeListenPort)
			epDesc = fmt.Sprintf("[%s]:%d", v6, env.EdgeListenPort)
			label = "直连"
		} else {
			ctlCmd = "up-relay"
			regArgs = fmt.Sprintf("%s relay", env.EdgeAlias)
			epDesc = fmt.Sprintf("relay (%s)", env.WGRelayEndpoint)
			label = "中继"
		}

		ctlOut, err := runEdgeCtl(ctx, paths, ctlCmd)
		if err != nil {
			if cleanupMode != "drop" {
				if _, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir); !ok {
					recordUtunState(paths.StateDir, "down")
				}
			}
			if ctx.Err() != nil {
				return 130
			}
			fmt.Fprintf(errOut, "错误：本地接口操作失败：%v\n", err)
			return 1
		}
		fields := strings.Fields(ctlOut)
		if len(fields) < 2 || fields[1] != "existing" {
			cleanupMode = "drop"
			recordUtunState(paths.StateDir, "up")
		}

		fmt.Fprintf(out, "本地接口：%s\n", ctlOut)
		fmt.Fprintf(out, "上报端点：%s -> %s\n", env.EdgeAlias, epDesc)

		remoteCmd := buildRegisterRemoteCmd(env, regArgs)
		regOut, usedRoute, err := signalCore(ctx, env, remoteCmd, false, lastRoute)
		if err != nil {
			if ctx.Err() != nil {
				return 130
			}
			fmt.Fprintf(errOut, "错误：向 %s 上报%s端点失败：%v\n", env.CoreSSHHost, label, err)
			return 1
		}
		lastRoute = usedRoute
		// 对端 peer 已重建，旧会话失效；后续任何异常均清理接口与片段
		cleanupMode = "drop"
		printCoreReply(out, regOut, usedRoute)

		var probeRTT string
		var ok, fatal bool
		if mode == "direct" {
			probeRTT, ok, fatal = probeDirect(ctx, env, regArgs, isLast, &lastRoute, out, errOut)
		} else {
			probeRTT, ok = sys.PingCore(ctx, env.CoreWGIP, 5)
		}
		if ok {
			rtt = probeRTT
			modeUsed = label
			modeTag = mode
			break
		}
		if ctx.Err() != nil {
			return 130
		}
		if fatal {
			return 1
		}

		if !isLast {
			fmt.Fprintf(errOut, "提示：直连未收到 %s 回包%s，自动切换盲中继（%s）...\n", env.CoreWGIP, wgTransferNote(ctx, paths), env.WGRelayEndpoint)
		}
	}

	if modeUsed == "" {
		fmt.Fprintf(errOut, "警告：端点已上报，但未收到 %s 回包%s；已关闭本地接口并撤回 %s\n",
			env.CoreWGIP, wgTransferNote(ctx, paths), paths.SSHFrag)
		return 1
	}

	// 3. 隧道确认连通后，原子写入静态 SSH 片段
	fragContent := fmt.Sprintf(`# 由 wireguard-net up 生成，wireguard-net down 删除
# wireguard-net-mode: %s
Host %s
    HostName %s
    Port 22
    ProxyJump none
    HostKeyAlias %s
`, modeTag, env.CoreSSHHost, env.CoreWGIP, env.CoreSSHHost)

	if err := os.MkdirAll(filepath.Dir(paths.SSHFrag), 0700); err != nil {
		fmt.Fprintf(errOut, "错误：创建 SSH 目录失败：%v\n", err)
		return 1
	}
	if err := sys.WriteFileAtomic(paths.SSHFrag, []byte(fragContent), 0600, -1, -1); err != nil {
		fmt.Fprintf(errOut, "错误：写入 %s 失败：%v\n", paths.SSHFrag, err)
		return 1
	}
	upOK = true

	recordTunnelState(paths.StateDir, modeTag, v6, !skippedDirect)
	if !opts.FromWatch {
		if err := EnableWatcher(ctx, paths); err != nil {
			fmt.Fprintf(errOut, "警告：自愈守护 %s 启动失败：%v（隧道本身已就绪）\n", config.WatcherLabel, err)
		}
		if !hasTopSSHInclude(paths.SSHConfig) {
			fmt.Fprintf(errOut, "提醒：~/.ssh/config 顶部尚未在所有 Host/Match 块之前包含 Include ~/.ssh/wireguard-net.conf\n")
		}
	}

	fmt.Fprintf(out, "✓ wireguard-net 已就绪：%s -> %s（%s，%s）\n", env.CoreSSHHost, env.CoreWGIP, modeUsed, rtt)
	return 0
}

func printCoreReply(out io.Writer, regOut string, route *SignalRoute) {
	if route != nil && route.Hop != "" {
		fmt.Fprintf(out, "对端响应（经 %s）：%s\n", route.Label(), regOut)
	} else {
		fmt.Fprintf(out, "对端响应：%s\n", regOut)
	}
}

func probeDirect(ctx context.Context, env *config.Env, regArgs string, isLast bool, lastRoute **SignalRoute, out, errOut io.Writer) (rtt string, ok bool, fatal bool) {
	if r, pass := sys.PingCore(ctx, env.CoreWGIP, 1); pass {
		return r, true, false
	}
	if ctx.Err() != nil {
		return "", false, false
	}
	retryWait := 1
	if isLast {
		retryWait = 3
	}
	fmt.Fprintf(errOut, "提示：直连首轮 1 秒未收到 %s 回包，补发一次端点注册重试...\n", env.CoreWGIP)
	regOK := false
	remoteCmd := buildRegisterRemoteCmd(env, regArgs)
	if regOut, used, err := signalCore(ctx, env, remoteCmd, false, *lastRoute); err == nil {
		regOK = true
		*lastRoute = used
		printCoreReply(out, regOut, used)
	} else if ctx.Err() != nil {
		return "", false, false
	} else {
		fmt.Fprintf(errOut, "警告：直连补发上报失败（%v），继续等待首轮握手回包（%d 秒）...\n", err, retryWait)
	}
	if r, pass := sys.PingCore(ctx, env.CoreWGIP, retryWait); pass {
		return r, true, false
	}
	if ctx.Err() != nil {
		return "", false, false
	}
	if !regOK && !isLast {
		fmt.Fprintln(errOut, "错误：直连补发上报失败且隧道未通，信令链路异常，已取消切换中继")
		return "", false, true
	}
	return "", false, false
}

// CmdDown 关闭 edge 隧道、停自愈守护并尽力清理对端保活。
func CmdDown(ctx context.Context, paths config.Paths) int {
	_, hasUtun := sys.ActiveUtun(paths.NameFile(), paths.RunDir)
	watcherLoaded := sys.LaunchdIsLoaded(ctx, watcherDomain()+"/"+config.WatcherLabel)
	needClear := hasUtun ||
		fileExistsOrSymlink(paths.SSHFrag) ||
		fileExistsOrSymlink(paths.WatcherPlist) ||
		watcherLoaded

	// 先停自愈守护避免关闭期间后台反写状态，再持 op.lock 串行化在途 wgn up（超时报错不裸奔，防交错复活隧道）
	disableWatcher(ctx, paths, watcherLoaded)
	lock, err := sys.AcquireLock(filepath.Join(paths.StateDir, "op.lock"), 15*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：另一条 wireguard-net up 仍在执行（等待操作锁超时），请待其结束后重试 wgn down\n")
		return 1
	}
	defer lock.Release()
	_ = os.Remove(paths.SSHFrag)

	ctlOut, err := runEdgeCtl(ctx, paths, "down")
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：关闭本地接口失败：%v\n", err)
		return 1
	}

	if needClear {
		if env, err := config.LoadEnv(paths.EnvFile()); err == nil && env.ValidateEdge() == nil {
			if _, hasRoute, err := sys.CheckDefaultRoute(ctx); err == nil && hasRoute {
				fastCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
				remoteCmd := fmt.Sprintf("/usr/bin/sudo -n %s %s clear", config.RegisterBin, env.EdgeAlias)
				_, _, _ = signalCore(fastCtx, env, remoteCmd, true, nil)
				cancel()
			}
		}
	}

	fmt.Printf("✓ wireguard-net 已关闭（%s），SSH 已回退 ~/.ssh/config 默认地址\n", ctlOut)
	return 0
}

// CmdStatusCore 输出 core 侧运行状态。
func CmdStatusCore(ctx context.Context, paths config.Paths, curVer string) int {
	flushDrift := startInstalledDriftCheck(ctx, paths, curVer, "core")
	defer flushDrift(os.Stderr)
	env, _ := config.LoadEnv(paths.EnvFile())
	fmt.Println("角色：core")
	if sys.LaunchdIsLoaded(ctx, "system/"+config.CoreLabel) {
		fmt.Printf("守护：%s 已加载\n", config.CoreLabel)
	} else {
		fmt.Printf("守护：%s 未加载\n", config.CoreLabel)
	}

	if env != nil && env.SocksPort > 0 {
		localIP := env.LocalIP()
		addr := fmt.Sprintf("%s:%d", localIP, env.SocksPort)
		if pid, user, ok := findManagedMicrosocks(ctx, paths.MicrosocksBin, localIP, env.SocksPort); ok {
			fmt.Printf("内网 SOCKS5：运行中（%s，PID %d，%s 降权托管）\n", addr, pid, user)
		} else {
			fmt.Printf("内网 SOCKS5：未就绪（期望 %s）\n", addr)
		}
	}
	fmt.Printf("日志：%s\n", paths.CoreLog)

	iface, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir)
	if !ok {
		fmt.Println("接口：未运行")
		return 0
	}
	fmt.Printf("接口：%s\n", iface)
	if res, err := sys.RunCmd(ctx, nil, nil, "/sbin/ifconfig", iface); err == nil {
		for _, line := range strings.Split(res.Stdout, "\n") {
			if strings.Contains(line, "mtu") || strings.Contains(line, "inet ") {
				fmt.Println(line)
			}
		}
	}
	if os.Geteuid() == 0 {
		if err := sys.VerifyRootOwnedExecutables(paths.WGBin); err != nil {
			fmt.Fprintf(os.Stderr, "警告：安全校验未通过，跳过 wg show（%v）\n", err)
		} else if res, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "show", iface); err == nil {
			fmt.Print(res.Stdout)
		}
	} else {
		fmt.Printf("提示：查看握手与流量详情请运行 sudo %s show %s\n", paths.WGBin, iface)
	}
	return 0
}

// CmdStatusEdge 输出 edge 侧运行状态。
func CmdStatusEdge(ctx context.Context, paths config.Paths, curVer string) int {
	env, err := config.LoadEnv(paths.EnvFile())
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：缺少 %s（请先完成部署）\n", paths.EnvFile())
		return 1
	}
	if err := env.ValidateEdge(); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%s 配置无效：%v\n", paths.EnvFile(), err)
		return 1
	}
	flushDrift := startInstalledDriftCheck(ctx, paths, curVer, "edge")
	defer flushDrift(os.Stderr)

	fmt.Printf("角色：edge (%s)\n", env.EdgeAlias)

	v6 := sys.DetectOutboundV6()
	if v6 != "" {
		note := ""
		if config.MatchLANV6Prefix(v6, env.LANV6Prefix) {
			note = "（命中内网前缀）"
		} else if !config.IsGlobalIPv6(v6) {
			note = "（非公网，跳过直连）"
		}
		fmt.Printf("当前出站 IPv6：%s%s\n", v6, note)
	} else {
		fmt.Println("当前出站 IPv6：无")
	}

	ifaceUp := false
	wgOut := ""
	if _, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir); ok {
		if out, err := runEdgeCtl(ctx, paths, "status"); err == nil {
			ifaceUp = true
			wgOut = out
		}
	}

	if ifaceUp {
		if strings.Contains(wgOut, "persistent keepalive:") {
			ep := env.WGRelayEndpoint
			if ep == "" {
				ep = "未配置"
			}
			fmt.Printf("隧道模式：盲中继（%s）\n", ep)
		} else {
			fmt.Println("隧道模式：IPv6 直连")
		}
	} else if env.WGRelayEndpoint != "" {
		fmt.Printf("盲中继端点：%s\n", env.WGRelayEndpoint)
	}

	if fileExistsOrSymlink(paths.SSHFrag) {
		fmt.Printf("SSH 路由：%s -> %s（%s）\n", env.CoreSSHHost, env.CoreWGIP, paths.SSHFrag)
	} else {
		fmt.Println("SSH 路由：未启用（走 ~/.ssh/config 默认地址）")
	}

	if sys.LaunchdIsLoaded(ctx, watcherDomain()+"/"+config.WatcherLabel) {
		fmt.Printf("自愈守护：运行中（%s）\n", config.WatcherLabel)
	} else if fileExistsOrSymlink(paths.WatcherPlist) {
		fmt.Printf("自愈守护：已配置但未加载（%s）\n", config.WatcherLabel)
	} else {
		fmt.Println("自愈守护：已关闭")
	}
	fmt.Printf("日志：%s\n", paths.WatcherLog)

	if !ifaceUp {
		fmt.Println("隧道状态：已关闭")
		if fileExistsOrSymlink(paths.SSHFrag) {
			fmt.Fprintf(os.Stderr, "警告：隧道已关闭但 %s 仍残留；请运行 wgn up 重连或 wgn down 清理\n", paths.SSHFrag)
			return 1
		}
		return 0
	}

	fmt.Println("--- WireGuard ---")
	fmt.Println(wgOut)
	fmt.Println("--- 连通实测 ---")
	if rtt, ok := sys.PingCore(ctx, env.CoreWGIP, 1); ok {
		fmt.Printf("ping %s：通（%s）\n", env.CoreWGIP, rtt)
		return 0
	}
	fmt.Printf("ping %s：超时（如刚换网，重跑 wgn up 刷新端点）\n", env.CoreWGIP)
	return 1
}

// findManagedMicrosocks 通过进程表精确识别由 core 以 nobody 降权托管的受管 microsocks 进程。
// macOS utun 为 POINTOPOINT 接口，本机 Dial 本端 IP 会落入 utun 丢弃，且非平台签名进程调用 netstat -p tcp 会被内核脱敏为空，
// 因此以受管二进制路径、降权用户及绑定参数对精确核验最为可靠。
func findManagedMicrosocks(ctx context.Context, bin, bindIP string, port int) (int, string, bool) {
	if bin == "" || bindIP == "" || port <= 0 {
		return 0, "", false
	}
	res, err := sys.RunCmd(ctx, nil, nil, "/bin/ps", "-axo", "user=,pid=,args=")
	if err != nil {
		return 0, "", false
	}
	return parseManagedMicrosocksPS(res.Stdout, bin, bindIP, port)
}

func parseManagedMicrosocksPS(out, bin, bindIP string, port int) (int, string, bool) {
	portStr := strconv.Itoa(port)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		user := fields[0]
		if user != "nobody" && user != "_nobody" {
			continue
		}
		pid, err := strconv.Atoi(fields[1])
		if err != nil || pid <= 0 {
			continue
		}
		if fields[2] != bin {
			continue
		}
		var gotIP, gotPort string
		for i := 3; i+1 < len(fields); i++ {
			switch fields[i] {
			case "-i":
				gotIP = fields[i+1]
				i++
			case "-p":
				gotPort = fields[i+1]
				i++
			}
		}
		if gotIP == bindIP && gotPort == portStr {
			return pid, user, true
		}
	}
	return 0, "", false
}
