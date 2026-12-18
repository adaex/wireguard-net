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

func TestBuildSignalRoutes(t *testing.T) {
	env := &config.Env{
		SignalHost:  "relay1",
		SignalPort:  "12022",
		CoreLANIP:   "10.0.0.5",
		SignalJumps: "jump1 jump2",
	}
	pref := &SignalRoute{Hop: "jump1", DstHost: "10.0.0.5", DstPort: "22"}
	routes := BuildSignalRoutes(env, pref)
	if len(routes) != 3 {
		t.Fatalf("expected 3 unique routes, got %d: %+v", len(routes), routes)
	}
	if routes[0] != *pref || routes[1].Label() != "relay1:12022" || routes[2].Hop != "jump2" {
		t.Fatalf("unexpected route order: %+v", routes)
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
