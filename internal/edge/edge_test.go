package edge

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adaex/wireguard-net/internal/config"
	"github.com/adaex/wireguard-net/internal/sys"
)

func TestSignalLabelAndMissingSignal(t *testing.T) {
	env := &config.Env{
		SignalHost: "relay1",
		SignalPort: "12022",
	}
	if got := signalLabel(env); got != "relay1:12022" {
		t.Fatalf("expected relay1:12022, got %q", got)
	}
	if _, err := signalCore(context.Background(), &config.Env{}, "true", false); err == nil {
		t.Fatal("expected error when signal host/port missing")
	}
}

func TestReadWGModeAndTopInclude(t *testing.T) {
	dir := t.TempDir()
	frag := filepath.Join(dir, "wireguard-net.conf")
	_ = os.WriteFile(frag, []byte("# wireguard-net-mode: direct\nHost wg-core\n"), 0600)
	if ReadWGMode(frag) != "direct" {
		t.Fatalf("expected direct mode")
	}

	cfg := filepath.Join(dir, "config")
	_ = os.WriteFile(cfg, []byte("# comment\nInclude ~/.ssh/wireguard-net.conf\nHost foo\n"), 0600)
	if !hasTopSSHInclude(cfg) {
		t.Fatal("expected top include detected")
	}
	_ = os.WriteFile(cfg, []byte("Host foo\nInclude ~/.ssh/wireguard-net.conf\n"), 0600)
	if hasTopSSHInclude(cfg) {
		t.Fatal("include after Host must not count as top include")
	}
}

func TestIsUtunOnlyDetailAndCooldown(t *testing.T) {
	if !isUtunOnlyDetail("utun6/IPv4") || !isUtunOnlyDetail("utun4/IPv4,utun6/IPv4") {
		t.Fatal("expected utun-only true")
	}
	if isUtunOnlyDetail("en0/IPv6,utun6/IPv4") || isUtunOnlyDetail("") || isUtunOnlyDetail(",") || isUtunOnlyDetail("   ") {
		t.Fatal("expected utun-only false")
	}

	dir := t.TempDir()
	now := time.Unix(1700001000, 0)
	_ = os.WriteFile(filepath.Join(dir, "failed-direct-v6"), []byte("1700000500 240e::1\n"), 0600)
	if !inDirectCooldown(dir, "240e::1", now) {
		t.Fatal("expected within cooldown")
	}
	if inDirectCooldown(dir, "240e::2", now) {
		t.Fatal("different ipv6 must not be in cooldown")
	}
	if inDirectCooldown(dir, "240e::1", now.Add(2000*time.Second)) {
		t.Fatal("expired cooldown must return false")
	}
}

func TestUtunSelfTriggerGuardAfterFailedTeardown(t *testing.T) {
	// macOS unix socket 路径上限 104 字节，使用短路径 /tmp 目录
	dir, err := os.MkdirTemp("/tmp", "wgnedge-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	confDir := filepath.Join(dir, "conf")
	stateDir := filepath.Join(dir, "state")
	runDir := filepath.Join(dir, "run")
	_ = os.MkdirAll(confDir, 0700)
	_ = os.MkdirAll(stateDir, 0700)
	_ = os.MkdirAll(runDir, 0755)

	env := &config.Env{
		Role:            "edge",
		EdgeAlias:       "edge1",
		CoreWGIP:        "172.31.250.1",
		CoreSSHHost:     "wg-core",
		WGRelayEndpoint: "203.0.113.10:13345",
	}
	_ = os.WriteFile(filepath.Join(confDir, "env"), []byte(config.FormatEnv(env)), 0644)

	paths := config.Paths{
		ConfDir:  confDir,
		RunDir:   runDir,
		StateDir: stateDir,
		SSHFrag:  filepath.Join(dir, "wireguard-net.conf"),
	}

	// 1. 模拟刚失败拆除 utun：既无 ActiveUtun 也无 last-up，仅有刚写入的 last-utun(down) -> 必须跳过防自激循环
	recordUtunState(stateDir, "down")
	var logBuf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &logBuf)
	rc := Reconcile(context.Background(), paths, "network", "utun4/IPv4", logger, nil)
	if rc != 0 {
		t.Fatalf("expected rc=0 when self-trigger utun event is skipped, got %d (log=%s)", rc, logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "忽略自激事件") {
		t.Fatalf("expected self-trigger skip log after teardown, got: %s", logBuf.String())
	}

	// 2. 模拟刚成功拉起（写 last-up 并清除旧 last-utun）但 wireguard-go 意外崩溃（ActiveUtun=false）：
	//    绝不能被自激守卫吞掉，必须进入后续自愈流程（用已取消 ctx 停在 Step 1 验证已穿透 Step 0 且零子进程）
	recordTunnelState(stateDir, "direct", "240e::1", false)
	if _, err := os.Stat(filepath.Join(stateDir, stateLastUtun)); !os.IsNotExist(err) {
		t.Fatalf("expected recordTunnelState to clear stale %s, got err=%v", stateLastUtun, err)
	}
	logBuf.Reset()
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = Reconcile(canceledCtx, paths, "network", "utun4/IPv4", logger, nil)
	if strings.Contains(logBuf.String(), "忽略自激事件") {
		t.Fatalf("crashed utun within 10s of successful up must not be skipped, got: %s", logBuf.String())
	}

	// 3. 模拟 utun 刚完成创建且仍活跃（ActiveUtun=true）：必须命中初始化自激守卫直接跳过
	_ = os.WriteFile(paths.NameFile(), []byte("utun4\n"), 0644)
	ln, err := net.Listen("unix", filepath.Join(runDir, "utun4.sock"))
	if err != nil {
		t.Fatalf("listen unix mock socket: %v", err)
	}
	defer ln.Close()
	recordUtunState(stateDir, "up")
	logBuf.Reset()
	rc = Reconcile(context.Background(), paths, "network", "utun4/IPv4", logger, nil)
	if rc != 0 || !strings.Contains(logBuf.String(), "忽略自激事件") {
		t.Fatalf("expected active utun init self-trigger skipped, rc=%d log=%s", rc, logBuf.String())
	}
}

func TestCleanStaleFragIgnoredOnCanceledCtx(t *testing.T) {
	dir := t.TempDir()
	frag := filepath.Join(dir, "wireguard-net.conf")
	_ = os.WriteFile(frag, []byte("# wireguard-net-mode: direct\nHost wg-core\n"), 0600)

	paths := config.Paths{
		StateDir: filepath.Join(dir, "state"),
		RunDir:   filepath.Join(dir, "run"),
		SSHFrag:  frag,
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var logBuf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &logBuf)
	cleanStaleFrag(ctx, paths, "172.31.250.1", "跳过", "当前无默认路由，离线", logger)

	if _, err := os.Stat(frag); err != nil {
		t.Fatalf("canceled ctx must never delete SSH fragment: %v", err)
	}
}

func TestSelectUpModesAndCooldownNoRenewal(t *testing.T) {
	// 后台自愈在冷却期内且配置了中继：跳过直连直接走中继
	modes, skipped := selectUpModes("240e::1", "203.0.113.10:13345", true, true)
	if !skipped || len(modes) != 1 || modes[0] != "relay" {
		t.Fatalf("expected relay-only with skipped=true, got modes=%v skipped=%v", modes, skipped)
	}
	// 手动 wgn up 即使在冷却期内仍优先尝试直连
	modes, skipped = selectUpModes("240e::1", "203.0.113.10:13345", false, true)
	if skipped || len(modes) != 2 || modes[0] != "direct" || modes[1] != "relay" {
		t.Fatalf("manual up must still try direct first, got modes=%v skipped=%v", modes, skipped)
	}
	// 无中继配置时不能跳过直连
	modes, skipped = selectUpModes("240e::1", "", true, true)
	if skipped || len(modes) != 1 || modes[0] != "direct" {
		t.Fatalf("must keep direct when no relay configured, got modes=%v skipped=%v", modes, skipped)
	}

	// 验证因冷却跳过直连走中继时不会刷新原 failed-direct-v6 时间戳（避免冷却无限续期）
	dir := t.TempDir()
	origLine := "1700000500 240e::1\n"
	_ = os.WriteFile(filepath.Join(dir, "failed-direct-v6"), []byte(origLine), 0600)
	recordTunnelState(dir, "relay", "240e::1", false)
	got, err := os.ReadFile(filepath.Join(dir, "failed-direct-v6"))
	if err != nil || string(got) != origLine {
		t.Fatalf("cooldown timestamp must not be renewed when direct was skipped: got %q (%v)", string(got), err)
	}
	// 实际直连失败切中继时应写入新时间戳
	recordTunnelState(dir, "relay", "240e::1", true)
	got, err = os.ReadFile(filepath.Join(dir, "failed-direct-v6"))
	if err != nil || string(got) == origLine || !strings.Contains(string(got), "240e::1") {
		t.Fatalf("expected refreshed cooldown timestamp after real direct failure, got %q (%v)", string(got), err)
	}
}

func TestSummarizeSSHError(t *testing.T) {
	stderr := "\nWarning: Permanently added 'example.com' (ED25519) to the list of known hosts.\n" +
		"ssh: connect to host 203.0.113.10 port 22: No route to host\n" +
		"Connection closed by UNKNOWN port 65535\n"
	got := summarizeSSHError(stderr, errors.New("exit status 255"))
	if got != "ssh: connect to host 203.0.113.10 port 22: No route to host" {
		t.Fatalf("unexpected ssh error summary: %q", got)
	}
	if got := summarizeSSHError("  \n", errors.New("exit status 255")); got != "exit status 255" {
		t.Fatalf("expected fallback to runErr, got %q", got)
	}
	longErr := strings.Repeat("x", 200)
	if got := summarizeSSHError(longErr, nil); len(got) != 160 || !strings.HasSuffix(got, "...") {
		t.Fatalf("expected truncated summary len=160, got len=%d %q", len(got), got)
	}
	banner := "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n" +
		"@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n" +
		"@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
	if got := summarizeSSHError(banner, nil); !strings.Contains(got, "REMOTE HOST IDENTIFICATION HAS CHANGED") {
		t.Fatalf("expected banner delimiter skipped, got %q", got)
	}
	pqWarn := "** WARNING: connection is not using a post-quantum key exchange algorithm.\n" +
		"** This session may be vulnerable to \"store now, decrypt later\" attacks.\n" +
		"kex_exchange_identification: Connection closed by remote host\n"
	if got := summarizeSSHError(pqWarn, nil); got != "kex_exchange_identification: Connection closed by remote host" {
		t.Fatalf("expected OpenSSH 10+ advisory skipped, got %q", got)
	}
}

func TestWaitRetryDelayAndFormatElapsed(t *testing.T) {
	// 收到真实网络变化信号时，短暂落稳后提前唤醒重试；落稳期间再收到新信号会继续顺延但受 delay 封顶
	ch := make(chan struct{}, 1)
	go func() {
		time.Sleep(25 * time.Millisecond)
		ch <- struct{}{}
		time.Sleep(40 * time.Millisecond)
		ch <- struct{}{}
	}()
	t0 := time.Now()
	early, canceled := waitRetryDelay(context.Background(), 2*time.Second, 100*time.Millisecond, ch)
	if !early || canceled {
		t.Fatalf("expected early=true canceled=false, got early=%v canceled=%v", early, canceled)
	}
	// 至少等到第二次信号（65ms）后再落稳 100ms ≈ 165ms，且远小于 2s
	if elapsed := time.Since(t0); elapsed < 130*time.Millisecond || elapsed > 600*time.Millisecond {
		t.Fatalf("expected settle reset on follow-up netChanged (~165ms), got %v", elapsed)
	}

	// 无信号时正常等满 delay
	early, canceled = waitRetryDelay(context.Background(), 40*time.Millisecond, 20*time.Millisecond, nil)
	if early || canceled {
		t.Fatalf("expected early=false canceled=false, got early=%v canceled=%v", early, canceled)
	}

	// 已关闭的 netChanged 绝不能在 drainNotify 死循环或在 waitRetryDelay 忙等/误判 early
	closedCh := make(chan struct{})
	close(closedCh)
	drainNotify(closedCh)
	early, canceled = waitRetryDelay(context.Background(), 30*time.Millisecond, 10*time.Millisecond, closedCh)
	if early || canceled {
		t.Fatalf("closed netChanged must fall back to normal timer wait, got early=%v canceled=%v", early, canceled)
	}

	// ctx 已取消且 netChanged 同时已有缓冲信号时，绝不能落入 select 随机分支误返 canceled=false
	buffered := make(chan struct{}, 1)
	buffered <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 20; i++ {
		if _, canceled = waitRetryDelay(ctx, 2*time.Second, 0, buffered); !canceled {
			t.Fatal("expected canceled=true deterministically on canceled ctx")
		}
	}

	if formatElapsed(0) != "0ms" || formatElapsed(420*time.Millisecond) != "420ms" {
		t.Fatalf("unexpected sub-second format: %q %q", formatElapsed(0), formatElapsed(420*time.Millisecond))
	}
	if formatElapsed(1260*time.Millisecond) != "1.3s" {
		t.Fatalf("unexpected second format: %q", formatElapsed(1260*time.Millisecond))
	}
	if formatElapsed(-5*time.Second) != "0ms" {
		t.Fatalf("negative duration must clamp to 0ms, got %q", formatElapsed(-5*time.Second))
	}
}

func TestRenderWatcherPlist(t *testing.T) {
	xml := RenderWatcherPlist("/usr/local/libexec/wireguard-net/wireguard-net-watcher", "/Users/u/Library/Logs/wireguard-net-watcher.log")
	if !strings.Contains(xml, "<string>local.wireguard-net-watcher</string>") ||
		!strings.Contains(xml, "<string>/usr/local/libexec/wireguard-net/wireguard-net-watcher</string>") ||
		!strings.Contains(xml, "<string>/Users/u/Library/Logs/wireguard-net-watcher.launchd.log</string>") ||
		strings.Contains(xml, "<string>/Users/u/Library/Logs/wireguard-net-watcher.log</string>") {
		t.Fatalf("unexpected plist:\n%s", xml)
	}
}

func TestParseManagedMicrosocksPS(t *testing.T) {
	bin := config.ManagedMicrosocksBin
	sample := "" +
		"root    1001 " + bin + " -q -i 172.31.250.1 -p 1090\n" +
		"nobody  1002 /opt/homebrew/bin/microsocks -q -i 172.31.250.1 -p 1090\n" +
		"nobody  1003 " + bin + " -q -i 172.31.250.10 -p 1090\n" +
		"nobody  1004 " + bin + " -q -i 172.31.250.1 -p 10900\n" +
		"nobody  57009 " + bin + " -q -i 172.31.250.1 -p 1090\n"

	pid, user, ok := parseManagedMicrosocksPS(sample, bin, "172.31.250.1", 1090)
	if !ok || pid != 57009 || user != "nobody" {
		t.Fatalf("expected pid=57009 user=nobody, got ok=%v pid=%d user=%q", ok, pid, user)
	}
	if _, _, ok := parseManagedMicrosocksPS(sample, bin, "172.31.250.1", 1091); ok {
		t.Fatal("must not match wrong port")
	}
	if _, _, ok := parseManagedMicrosocksPS("root 1001 "+bin+" -q -i 172.31.250.1 -p 1090\n", bin, "172.31.250.1", 1090); ok {
		t.Fatal("must not match root-owned microsocks")
	}
}

type edgeTestHarness struct {
	dir     string
	paths   config.Paths
	env     *config.Env
	muState struct {
		v6Iface   string
		hasRoute  bool
		rawV6     string
		pingOK    bool
		ctlErr    error
		ctlOut    string
		sigErr    error
		sigOut    string
		notifyErr error
		loaded    bool
	}
	ctlCalls    []string
	sigCalls    []string
	notifyCalls []string
	enableCalls int
	bootCalls   int
}

func newEdgeTestHarness(t *testing.T, modifyEnv func(*config.Env)) *edgeTestHarness {
	t.Helper()
	// macOS unix socket 路径上限 104 字节，使用短路径 /tmp 目录
	dir, err := os.MkdirTemp("/tmp", "wgnedgetest-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	confDir := filepath.Join(dir, "conf")
	stateDir := filepath.Join(dir, "state")
	runDir := filepath.Join(dir, "run")
	sshDir := filepath.Join(dir, "ssh")
	for _, d := range []string{confDir, stateDir, runDir, sshDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}

	env := &config.Env{
		Role:            "edge",
		EdgeAlias:       "laptop1",
		WGAddr:          "172.31.250.2/24",
		WGSubnet:        "172.31.250.0/24",
		WGMTU:           1280,
		CoreWGIP:        "172.31.250.1",
		CoreSSHHost:     "wg-core",
		CoreUser:        "alice",
		EdgeListenPort:  51820,
		SignalHost:      "relay-box",
		SignalPort:      "12022",
		WGRelayEndpoint: "203.0.113.10:13345",
		LANV6Prefix:     "fd00:abcd:",
	}
	if modifyEnv != nil {
		modifyEnv(env)
	}
	if err := os.WriteFile(filepath.Join(confDir, "env"), []byte(config.FormatEnv(env)), 0644); err != nil {
		t.Fatal(err)
	}

	h := &edgeTestHarness{
		dir: dir,
		env: env,
		paths: config.Paths{
			ConfDir:      confDir,
			RunDir:       runDir,
			StateDir:     stateDir,
			SSHFrag:      filepath.Join(sshDir, "wireguard-net.conf"),
			SSHConfig:    filepath.Join(sshDir, "config"),
			WatcherPlist: filepath.Join(dir, "local.wireguard-net-watcher.plist"),
			WatcherLog:   filepath.Join(dir, "watcher.log"),
		},
	}
	h.muState.ctlOut = "utun9 created"
	h.muState.sigOut = "ok"

	origCheckRoute := checkDefaultRouteFn
	origHasUsableV6 := hasUsableV6Fn
	origDetectV6 := detectOutboundV6Fn
	origPing := pingCoreFn
	origNotify := sendDesktopNotificationFn
	origCtl := runEdgeCtlFn
	origSig := signalCoreFn
	origEnable := enableWatcherFn
	origLoaded := launchdIsLoadedFn
	origBootout := bootoutLoadedFn
	origDADSteps := dadSteps
	origDADInterval := dadInterval
	origRetryDelay := retryDelay
	origRetrySettle := retrySettle

	t.Cleanup(func() {
		checkDefaultRouteFn = origCheckRoute
		hasUsableV6Fn = origHasUsableV6
		detectOutboundV6Fn = origDetectV6
		pingCoreFn = origPing
		sendDesktopNotificationFn = origNotify
		runEdgeCtlFn = origCtl
		signalCoreFn = origSig
		enableWatcherFn = origEnable
		launchdIsLoadedFn = origLoaded
		bootoutLoadedFn = origBootout
		dadSteps = origDADSteps
		dadInterval = origDADInterval
		retryDelay = origRetryDelay
		retrySettle = origRetrySettle
	})

	dadSteps = 1
	dadInterval = time.Millisecond
	retryDelay = 15 * time.Millisecond
	retrySettle = 5 * time.Millisecond

	checkDefaultRouteFn = func(ctx context.Context) (string, bool, error) {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
		return h.muState.v6Iface, h.muState.hasRoute, nil
	}
	hasUsableV6Fn = func(ctx context.Context, iface string) bool {
		return ctx.Err() == nil && h.muState.v6Iface != ""
	}
	detectOutboundV6Fn = func() string {
		return h.muState.rawV6
	}
	pingCoreFn = func(ctx context.Context, ip string, maxSecs int) (string, bool) {
		if ctx.Err() != nil {
			return "", false
		}
		if h.muState.pingOK {
			return "4.20 ms", true
		}
		return "", false
	}
	sendDesktopNotificationFn = func(ctx context.Context, title, msg string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		h.notifyCalls = append(h.notifyCalls, title+": "+msg)
		return h.muState.notifyErr
	}
	runEdgeCtlFn = func(ctx context.Context, paths config.Paths, action string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		h.ctlCalls = append(h.ctlCalls, action)
		if action == "down" {
			_ = os.Remove(paths.NameFile())
			return "down", nil
		}
		if h.muState.ctlErr != nil {
			return "", h.muState.ctlErr
		}
		return h.muState.ctlOut, nil
	}
	signalCoreFn = func(ctx context.Context, env *config.Env, remoteCmd string, fast bool) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		h.sigCalls = append(h.sigCalls, remoteCmd)
		if h.muState.sigErr != nil {
			return "", h.muState.sigErr
		}
		return h.muState.sigOut, nil
	}
	enableWatcherFn = func(ctx context.Context, paths config.Paths) error {
		h.enableCalls++
		return nil
	}
	launchdIsLoadedFn = func(ctx context.Context, target string) bool {
		return h.muState.loaded
	}
	bootoutLoadedFn = func(ctx context.Context, target string) error {
		h.bootCalls++
		h.muState.loaded = false
		return nil
	}
	return h
}

func (h *edgeTestHarness) writeEnv(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(h.paths.EnvFile(), []byte(config.FormatEnv(h.env)), 0644); err != nil {
		t.Fatal(err)
	}
}

func (h *edgeTestHarness) startMockUtun(t *testing.T, name string) net.Listener {
	t.Helper()
	if err := os.WriteFile(h.paths.NameFile(), []byte(name+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(h.paths.RunDir, name+".sock")
	_ = os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen mock utun sock: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func TestReconcileLANNotifyDeduplicationAndClearRules(t *testing.T) {
	h := newEdgeTestHarness(t, nil)
	var logBuf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &logBuf)

	// 1. 离线先删残留 SSH 片段（尚未进入内网，不发提醒）
	if err := os.WriteFile(h.paths.SSHFrag, []byte("# wireguard-net-mode: direct\nHost wg-core\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h.muState.hasRoute = false
	if rc := Reconcile(context.Background(), h.paths, "network", "en0/IPv6", logger, nil); rc != 0 {
		t.Fatalf("offline reconcile expected rc=0, got %d", rc)
	}
	if fileExistsOrSymlink(h.paths.SSHFrag) {
		t.Fatal("offline reconcile must clean stale SSH fragment")
	}
	if len(h.notifyCalls) != 0 || isLANNotified(h.paths.StateDir) {
		t.Fatalf("offline must not notify or mark lan-notified, calls=%v", h.notifyCalls)
	}

	// 2. 进入内网且无残留：仍须发一次默认文案提醒并落盘 0600 lan-notified
	h.muState.hasRoute = true
	h.muState.v6Iface = "en0"
	h.muState.rawV6 = "fd00:abcd::10"
	if rc := Reconcile(context.Background(), h.paths, "network", "en0/IPv6", logger, nil); rc != 0 {
		t.Fatalf("lan reconcile expected rc=0, got %d", rc)
	}
	if len(h.notifyCalls) != 1 || h.notifyCalls[0] != "wireguard-net: "+defaultLANNotifyHint {
		t.Fatalf("expected 1 default LAN notification, got %v", h.notifyCalls)
	}
	st, err := os.Stat(lanNotifiedPath(h.paths.StateDir))
	if err != nil {
		t.Fatalf("expected lan-notified marker created: %v", err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("expected lan-notified perm 0600, got %#o", st.Mode().Perm())
	}

	// 3. 再次唤醒 / 短暂无 IPv6 / 离线 / ctx 取消：均保留标记且不重复弹窗
	_ = Reconcile(context.Background(), h.paths, "wake", "", logger, nil)
	if len(h.notifyCalls) != 1 {
		t.Fatalf("wake in same LAN stay must not re-notify, got %v", h.notifyCalls)
	}

	// 短暂无 IPv6（纯 IPv4 阶段拉起失败）：必须保留 lan-notified
	h.muState.v6Iface = ""
	h.muState.rawV6 = ""
	h.muState.sigErr = errors.New("unreachable")
	_ = Reconcile(context.Background(), h.paths, "network", "en0/IPv4", logger, nil)
	if !isLANNotified(h.paths.StateDir) {
		t.Fatal("temporary missing IPv6 must keep lan-notified marker")
	}

	// 离线与取消也必须保留标记
	h.muState.hasRoute = false
	_ = Reconcile(context.Background(), h.paths, "network", "en0/IPv4", logger, nil)
	if !isLANNotified(h.paths.StateDir) {
		t.Fatal("offline must keep lan-notified marker")
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	h.muState.hasRoute = true
	h.muState.v6Iface = "en0"
	h.muState.rawV6 = "240e:3b3::1"
	_ = Reconcile(canceledCtx, h.paths, "network", "en0/IPv6", logger, nil)
	if !isLANNotified(h.paths.StateDir) {
		t.Fatal("canceled ctx must keep lan-notified marker")
	}

	// 回到内网且此时有新残留（SSH 片段 + utun）：即使已打标也必须照常清理，且不重复弹窗
	h.muState.rawV6 = "fd00:abcd::11"
	if err := os.WriteFile(h.paths.SSHFrag, []byte("# wireguard-net-mode: relay\nHost wg-core\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ln := h.startMockUtun(t, "utun7")
	h.ctlCalls = nil
	_ = Reconcile(context.Background(), h.paths, "network", "en0/IPv6", logger, nil)
	_ = ln.Close()
	if fileExistsOrSymlink(h.paths.SSHFrag) {
		t.Fatal("already-notified LAN hit must still clean stale SSH fragment")
	}
	if len(h.ctlCalls) == 0 || h.ctlCalls[len(h.ctlCalls)-1] != "down" {
		t.Fatalf("already-notified LAN hit with active utun must still run edge-ctl down, ctlCalls=%v", h.ctlCalls)
	}
	if len(h.notifyCalls) != 1 {
		t.Fatalf("already-notified LAN hit must not re-notify, got %v", h.notifyCalls)
	}

	// 4. 通知投递失败时不写标，留待下次真实事件重试（同时验证自定义 LAN_NOTIFY_HINT 优先）
	clearLANNotified(h.paths.StateDir)
	h.env.LANNotifyHint = "自定义内网提醒文案"
	h.writeEnv(t)
	h.muState.notifyErr = errors.New("osascript permission denied")
	logBuf.Reset()
	_ = Reconcile(context.Background(), h.paths, "network", "en0/IPv6", logger, nil)
	if isLANNotified(h.paths.StateDir) {
		t.Fatal("failed notification must not write lan-notified")
	}
	if !strings.Contains(logBuf.String(), "留待下次重试") {
		t.Fatalf("expected failure log for retry, got: %s", logBuf.String())
	}
	h.muState.notifyErr = nil
	_ = Reconcile(context.Background(), h.paths, "network", "en0/IPv6", logger, nil)
	if !isLANNotified(h.paths.StateDir) {
		t.Fatal("successful retry must write lan-notified")
	}
	if got := h.notifyCalls[len(h.notifyCalls)-1]; got != "wireguard-net: 自定义内网提醒文案" {
		t.Fatalf("expected custom LAN_NOTIFY_HINT, got %q", got)
	}
	countAfterRetry := len(h.notifyCalls)
	_ = Reconcile(context.Background(), h.paths, "wake", "", logger, nil)
	if len(h.notifyCalls) != countAfterRetry {
		t.Fatalf("must not re-notify after successful retry, got %v", h.notifyCalls)
	}

	// 5. 清标路径 A：外网拿到非匹配出站 IPv6（如家用 ULA）→ 清标 → 再回内网可重新提醒一次
	h.muState.rawV6 = "fd12:3456::1"
	h.muState.sigErr = errors.New("core offline")
	_ = Reconcile(context.Background(), h.paths, "network", "en0/IPv6", logger, nil)
	if isLANNotified(h.paths.StateDir) {
		t.Fatal("non-matching outbound IPv6 must clear lan-notified")
	}
	h.muState.rawV6 = "fd00:abcd::20"
	_ = Reconcile(context.Background(), h.paths, "network", "en0/IPv6", logger, nil)
	if len(h.notifyCalls) != countAfterRetry+1 || !isLANNotified(h.paths.StateDir) {
		t.Fatalf("re-entering LAN after non-LAN IPv6 must notify again, calls=%v", h.notifyCalls)
	}
	countAfterPathA := len(h.notifyCalls)

	// 6. 清标路径 B：纯 IPv4 外网 CmdUp 成功建立盲中继隧道 → 清标 → 再回内网可重新提醒一次
	h.muState.v6Iface = ""
	h.muState.rawV6 = ""
	h.muState.sigErr = nil
	h.muState.pingOK = true
	var upOut, upErr bytes.Buffer
	if rc := CmdUp(context.Background(), h.paths, UpOptions{FromWatch: true, Out: &upOut, ErrOut: &upErr}); rc != 0 {
		t.Fatalf("IPv4-only relay CmdUp expected rc=0, got %d (err=%s)", rc, upErr.String())
	}
	if isLANNotified(h.paths.StateDir) {
		t.Fatal("successful IPv4-only relay CmdUp must clear lan-notified")
	}
	h.muState.v6Iface = "en0"
	h.muState.rawV6 = "fd00:abcd::30"
	_ = Reconcile(context.Background(), h.paths, "network", "en0/IPv6", logger, nil)
	if len(h.notifyCalls) != countAfterPathA+1 || !isLANNotified(h.paths.StateDir) {
		t.Fatalf("re-entering LAN after relay CmdUp success must notify again, calls=%v", h.notifyCalls)
	}
	countAfterPathB := len(h.notifyCalls)

	// 7. 清标路径 C：显式 CmdDown（停 watcher 并拿到操作锁后）→ 清标 → 再回内网可重新提醒一次
	h.muState.loaded = true
	if rc := CmdDown(context.Background(), h.paths); rc != 0 {
		t.Fatalf("CmdDown expected rc=0, got %d", rc)
	}
	if isLANNotified(h.paths.StateDir) {
		t.Fatal("CmdDown must clear lan-notified after stopping watcher and acquiring op.lock")
	}
	if h.bootCalls != 1 {
		t.Fatalf("CmdDown expected 1 bootout call, got %d", h.bootCalls)
	}
	_ = Reconcile(context.Background(), h.paths, "network", "en0/IPv6", logger, nil)
	if len(h.notifyCalls) != countAfterPathB+1 || !isLANNotified(h.paths.StateDir) {
		t.Fatalf("re-entering LAN after CmdDown must notify again, calls=%v", h.notifyCalls)
	}
}

func TestReconcileRetryAttemptRC3NotifiesOnce(t *testing.T) {
	h := newEdgeTestHarness(t, nil)
	var logBuf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &logBuf)

	// 首次检测只有 IPv4（未命中内网），attempt=1 信令失败；重试前网络切入内网 IPv6，attempt=2 返回 rc=3 → 走同一去重通知函数提醒一次
	h.muState.hasRoute = true
	h.muState.v6Iface = ""
	h.muState.rawV6 = ""
	h.muState.sigErr = errors.New("temporary fail")

	sigStep := 0
	origSig := signalCoreFn
	signalCoreFn = func(ctx context.Context, env *config.Env, remoteCmd string, fast bool) (string, error) {
		sigStep++
		if sigStep == 1 {
			// 在 attempt=1 失败后，下一次探测切换到内网 IPv6
			h.muState.v6Iface = "en0"
			h.muState.rawV6 = "fd00:abcd::99"
		}
		return origSig(ctx, env, remoteCmd, fast)
	}

	if rc := Reconcile(context.Background(), h.paths, "network", "en0/IPv4", logger, nil); rc != 0 {
		t.Fatalf("expected rc=0 when retry hits LAN rc=3, got %d (log=%s)", rc, logBuf.String())
	}
	if len(h.notifyCalls) != 1 || !isLANNotified(h.paths.StateDir) {
		t.Fatalf("retry rc=3 must notify once and mark lan-notified, calls=%v log=%s", h.notifyCalls, logBuf.String())
	}

	// 若已打标，重试阶段再次命中 rc=3 不得重复弹窗
	h.muState.v6Iface = ""
	h.muState.rawV6 = ""
	sigStep = 0
	if rc := Reconcile(context.Background(), h.paths, "network", "en0/IPv4", logger, nil); rc != 0 {
		t.Fatalf("expected rc=0 on second retry rc=3, got %d", rc)
	}
	if len(h.notifyCalls) != 1 {
		t.Fatalf("already-marked retry rc=3 must not re-notify, calls=%v", h.notifyCalls)
	}
}

func TestCmdUpWatcherEnableLifecycle(t *testing.T) {
	// 1. 首次 CmdUp 各种失败路径：绝不调用 EnableWatcher，不创建 watcher plist
	t.Run("first failure never enables watcher", func(t *testing.T) {
		cases := []struct {
			name   string
			setup  func(h *edgeTestHarness) (context.Context, int)
			assert func(t *testing.T, h *edgeTestHarness)
		}{
			{
				name: "no ipv6 and no relay",
				setup: func(h *edgeTestHarness) (context.Context, int) {
					h.env.WGRelayEndpoint = ""
					h.writeEnv(t)
					h.muState.rawV6 = ""
					return context.Background(), 1
				},
			},
			{
				name: "signal register failed",
				setup: func(h *edgeTestHarness) (context.Context, int) {
					h.muState.rawV6 = "240e:3b3::1"
					h.muState.sigErr = errors.New("ssh failed")
					return context.Background(), 1
				},
			},
			{
				name: "registered but ping timeout",
				setup: func(h *edgeTestHarness) (context.Context, int) {
					h.muState.rawV6 = "240e:3b3::1"
					h.muState.pingOK = false
					return context.Background(), 1
				},
			},
			{
				name: "lan prefix exit 3",
				setup: func(h *edgeTestHarness) (context.Context, int) {
					h.muState.rawV6 = "fd00:abcd::1"
					return context.Background(), 3
				},
			},
			{
				name: "canceled right after ping before writing frag",
				setup: func(h *edgeTestHarness) (context.Context, int) {
					h.muState.rawV6 = "240e:3b3::1"
					ctx, cancel := context.WithCancel(context.Background())
					pingCoreFn = func(c context.Context, ip string, maxSecs int) (string, bool) {
						cancel()
						return "3.10 ms", true
					}
					return ctx, 130
				},
				assert: func(t *testing.T, h *edgeTestHarness) {
					if fileExistsOrSymlink(h.paths.SSHFrag) {
						t.Fatal("canceled CmdUp before commit must not leave SSH fragment")
					}
					if len(h.ctlCalls) == 0 || h.ctlCalls[len(h.ctlCalls)-1] != "down" {
						t.Fatalf("canceled CmdUp must drop interface in cleanup, ctlCalls=%v", h.ctlCalls)
					}
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := newEdgeTestHarness(t, nil)
				ctx, wantRC := tc.setup(h)
				var out, errOut bytes.Buffer
				rc := CmdUp(ctx, h.paths, UpOptions{FromWatch: false, Out: &out, ErrOut: &errOut})
				if rc != wantRC {
					t.Fatalf("expected rc=%d, got %d (out=%s err=%s)", wantRC, rc, out.String(), errOut.String())
				}
				if h.enableCalls != 0 {
					t.Fatalf("failed CmdUp must not call EnableWatcher, got %d calls", h.enableCalls)
				}
				if fileExistsOrSymlink(h.paths.WatcherPlist) {
					t.Fatal("failed CmdUp must not create watcher plist")
				}
				if len(h.notifyCalls) != 0 {
					t.Fatalf("CmdUp must never directly send desktop notification, got %v", h.notifyCalls)
				}
				if tc.assert != nil {
					tc.assert(t, h)
				}
			})
		}
	})

	// 2. 已有运行态（已存在 plist 且已加载）时 CmdUp 失败：不触碰原有 watcher 状态
	t.Run("existing running watcher untouched on failure", func(t *testing.T) {
		h := newEdgeTestHarness(t, nil)
		origPlist := "<plist>existing</plist>\n"
		if err := os.WriteFile(h.paths.WatcherPlist, []byte(origPlist), 0644); err != nil {
			t.Fatal(err)
		}
		h.muState.loaded = true
		h.muState.rawV6 = "240e:3b3::1"
		h.muState.sigErr = errors.New("signal down")

		var out, errOut bytes.Buffer
		if rc := CmdUp(context.Background(), h.paths, UpOptions{FromWatch: false, Out: &out, ErrOut: &errOut}); rc != 1 {
			t.Fatalf("expected rc=1, got %d", rc)
		}
		if h.enableCalls != 0 || h.bootCalls != 0 {
			t.Fatalf("failed CmdUp must leave existing watcher untouched, enable=%d boot=%d", h.enableCalls, h.bootCalls)
		}
		got, err := os.ReadFile(h.paths.WatcherPlist)
		if err != nil || string(got) != origPlist {
			t.Fatalf("existing watcher plist must remain intact, got %q (%v)", string(got), err)
		}
	})

	// 3. 前台 CmdUp 成功提交 SSH 片段后启用 watcher 恰好一次
	t.Run("foreground success enables watcher once", func(t *testing.T) {
		h := newEdgeTestHarness(t, nil)
		h.muState.rawV6 = "240e:3b3::1"
		h.muState.pingOK = true

		var out, errOut bytes.Buffer
		if rc := CmdUp(context.Background(), h.paths, UpOptions{FromWatch: false, Out: &out, ErrOut: &errOut}); rc != 0 {
			t.Fatalf("expected rc=0, got %d (err=%s)", rc, errOut.String())
		}
		if h.enableCalls != 1 {
			t.Fatalf("foreground CmdUp success must call EnableWatcher once, got %d", h.enableCalls)
		}
		if ReadWGMode(h.paths.SSHFrag) != "direct" {
			t.Fatalf("expected direct SSH fragment committed, got mode=%q", ReadWGMode(h.paths.SSHFrag))
		}
	})

	// 4. 后台 FromWatch 成功提交 SSH 片段后零调用 EnableWatcher
	t.Run("background FromWatch success calls EnableWatcher zero times", func(t *testing.T) {
		h := newEdgeTestHarness(t, nil)
		h.muState.rawV6 = "240e:3b3::1"
		h.muState.pingOK = true

		var out, errOut bytes.Buffer
		if rc := CmdUp(context.Background(), h.paths, UpOptions{FromWatch: true, Out: &out, ErrOut: &errOut}); rc != 0 {
			t.Fatalf("expected rc=0, got %d (err=%s)", rc, errOut.String())
		}
		if h.enableCalls != 0 {
			t.Fatalf("FromWatch CmdUp success must not call EnableWatcher, got %d", h.enableCalls)
		}
		if ReadWGMode(h.paths.SSHFrag) != "direct" {
			t.Fatalf("expected direct SSH fragment committed, got mode=%q", ReadWGMode(h.paths.SSHFrag))
		}
	})
}
