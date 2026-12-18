package core

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adaex/wireguard-net/internal/config"
	"github.com/adaex/wireguard-net/internal/sys"
)

func setupCoreFixture(t *testing.T, wgScript string) (config.Paths, string, string) {
	t.Helper()
	// macOS unix socket 路径上限 104 字节，使用短路径 /tmp 目录
	dir, err := os.MkdirTemp("/tmp", "wgncore-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	confDir := filepath.Join(dir, "conf")
	runDir := filepath.Join(dir, "run")
	_ = os.MkdirAll(filepath.Join(confDir, "endpoints"), 0700)
	_ = os.MkdirAll(runDir, 0755)

	pub := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	peers := config.FormatPeers([]config.Peer{{Alias: "edge1", IP: "172.31.250.3", PubKey: pub}})
	_ = os.WriteFile(filepath.Join(confDir, "peers.conf"), []byte(peers), 0600)
	env := &config.Env{Role: "core", WGAddr: "172.31.250.1/24", WGRelayEndpoint: "203.0.113.10:13345"}
	_ = os.WriteFile(filepath.Join(confDir, "env"), []byte(config.FormatEnv(env)), 0644)

	// 创建真实的 unix domain socket 模拟活跃 utun9.sock
	sockPath := filepath.Join(runDir, "utun9.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_ = os.WriteFile(filepath.Join(runDir, "wg0.name"), []byte("utun9\n"), 0644)

	logCalls := filepath.Join(dir, "wg-calls.log")
	wgBin := filepath.Join(dir, "fake-wg")
	if wgScript == "" {
		wgScript = "#!/bin/sh\necho \"$@\" >> \"" + logCalls + "\"\n"
	}
	_ = os.WriteFile(wgBin, []byte(wgScript), 0755)

	paths := config.Paths{
		ConfDir: confDir,
		RunDir:  runDir,
		CoreLog: filepath.Join(dir, "core.log"),
		WGBin:   wgBin,
	}
	return paths, pub, logCalls
}

func TestRunRegisterValidationAndThreeStepRebuild(t *testing.T) {
	paths, pub, logCalls := setupCoreFixture(t, "")

	// 非法参数拒绝
	if rc := RunRegister(paths, []string{"-bad", "240e::1"}); rc != 2 {
		t.Fatalf("expected rc=2 for bad alias, got %d", rc)
	}
	if rc := RunRegister(paths, []string{"edge1", "fd00::1"}); rc != 2 {
		t.Fatalf("expected rc=2 for non-global ipv6, got %d", rc)
	}
	if rc := RunRegister(paths, []string{"unknown", "240e::1"}); rc != 2 {
		t.Fatalf("expected rc=2 for unknown peer, got %d", rc)
	}

	// 公网 IPv6 直连注册 -> 验证三步调用顺序与落盘
	if rc := RunRegister(paths, []string{"edge1", "240e:3b3::10", "51820"}); rc != 0 {
		t.Fatalf("expected rc=0 for valid ipv6 register, got %d", rc)
	}
	callsRaw, _ := os.ReadFile(logCalls)
	lines := strings.Split(strings.TrimSpace(string(callsRaw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 wg calls, got %d: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "remove") ||
		!strings.Contains(lines[1], "endpoint [240e:3b3::10]:51820") ||
		!strings.Contains(lines[2], "persistent-keepalive 25") {
		t.Fatalf("unexpected three-step sequence: %v", lines)
	}
	epRaw, err := os.ReadFile(filepath.Join(paths.EndpointsDir(), "edge1"))
	if err != nil || strings.TrimSpace(string(epRaw)) != "[240e:3b3::10]:51820" {
		t.Fatalf("unexpected persisted endpoint: %q (%v)", string(epRaw), err)
	}

	// relay 模式注册
	if rc := RunRegister(paths, []string{"edge1", "relay"}); rc != 0 {
		t.Fatalf("expected rc=0 for relay register, got %d", rc)
	}
	epRaw, _ = os.ReadFile(filepath.Join(paths.EndpointsDir(), "edge1"))
	if strings.TrimSpace(string(epRaw)) != "203.0.113.10:13345" {
		t.Fatalf("unexpected relay endpoint: %q", string(epRaw))
	}

	// clear 模式
	if rc := RunRegister(paths, []string{"edge1", "clear"}); rc != 0 {
		t.Fatalf("expected rc=0 for clear, got %d", rc)
	}
	if _, err := os.Stat(filepath.Join(paths.EndpointsDir(), "edge1")); !os.IsNotExist(err) {
		t.Fatalf("expected endpoint file removed after clear, err=%v", err)
	}
	_ = pub
}

func TestPruneStalePeers(t *testing.T) {
	pub := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	wgScript := "#!/bin/sh\nif [ \"$1\" = \"show\" ]; then\n  printf '%s\\t1000\\n' '" + pub + "'\n  exit 0\nfi\nexit 0\n"
	paths, _, _ := setupCoreFixture(t, wgScript)

	epPath := filepath.Join(paths.EndpointsDir(), "edge1")
	_ = os.WriteFile(epPath, []byte("203.0.113.10:13345\n"), 0600)
	oldTime := time.Unix(1000, 0)
	_ = os.Chtimes(epPath, oldTime, oldTime)

	logger := sys.NewLogger("test", nil)
	// 未到 3600s 不应清理
	PruneStalePeers(context.Background(), paths, "utun9", 3600, 4000, logger)
	if _, err := os.Stat(epPath); err != nil {
		t.Fatalf("should not prune before idle timeout: %v", err)
	}

	// 超过 3600s 应清理
	PruneStalePeers(context.Background(), paths, "utun9", 3600, 5000, logger)
	if _, err := os.Stat(epPath); !os.IsNotExist(err) {
		t.Fatalf("expected stale endpoint pruned after timeout, err=%v", err)
	}
}

func TestPruneStalePeersRefreshesMtimeAndAvoidsRepeatedFork(t *testing.T) {
	pub := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	callsFile := filepath.Join(t.TempDir(), "wg-show.calls")
	wgScript := "#!/bin/sh\nif [ \"$1\" = \"show\" ]; then\n  echo show >> \"" + callsFile + "\"\n  printf '%s\\t4540\\n' '" + pub + "'\n  exit 0\nfi\nexit 0\n"
	paths, _, _ := setupCoreFixture(t, wgScript)

	epPath := filepath.Join(paths.EndpointsDir(), "edge1")
	_ = os.WriteFile(epPath, []byte("203.0.113.10:13345\n"), 0600)
	oldTime := time.Unix(1000, 0)
	_ = os.Chtimes(epPath, oldTime, oldTime)

	logger := sys.NewLogger("test", nil)

	// now=4600 时原 mtime(1000) 已超 3600s，触发一次 wg show；
	// 查到最新握手 4540 仍活跃，不清理且将文件 mtime 推进到 4540
	PruneStalePeers(context.Background(), paths, "utun9", 3600, 4600, logger)
	st, err := os.Stat(epPath)
	if err != nil {
		t.Fatalf("active peer endpoint must be kept: %v", err)
	}
	if st.ModTime().Unix() != 4540 {
		t.Fatalf("expected mtime refreshed to latest handshake 4540, got %d", st.ModTime().Unix())
	}

	// 后续在 4540+3600=8140 之前均应命中无锁快路径，零新增 wg show fork
	PruneStalePeers(context.Background(), paths, "utun9", 3600, 4660, logger)
	PruneStalePeers(context.Background(), paths, "utun9", 3600, 8000, logger)
	raw, err := os.ReadFile(callsFile)
	if err != nil {
		t.Fatalf("expected calls log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected only 1 wg show call before 8140, got %d: %v", len(lines), lines)
	}

	// 到达 8140（距最后握手 4540 恰好满 3600s）必须准时清理，误差 0s
	PruneStalePeers(context.Background(), paths, "utun9", 3600, 8140, logger)
	if _, err := os.Stat(epPath); !os.IsNotExist(err) {
		t.Fatalf("expected endpoint pruned exactly at 4540+3600=8140, err=%v", err)
	}
}

func TestPruneScheduleWallClockJump(t *testing.T) {
	sched := newPruneSchedule(1000, 60, 60, 3600)

	// 正常推进未到宽限
	prune, jumped, _ := sched.step(1060)
	if sched.lastWallUnix != 1060 || sched.nextPruneUnix != 4600 || prune || jumped {
		t.Fatalf("unexpected normal tick: sched=%+v prune=%v jumped=%v", sched, prune, jumped)
	}
	// 宿主机休眠 2 小时（墙钟前进 7200s > 60+120s），必须重置宽限且不立即清理
	prune, jumped, delta := sched.step(8260)
	if sched.lastWallUnix != 8260 || sched.nextPruneUnix != 8260+3600 || prune || !jumped || delta != 7200 {
		t.Fatalf("sleep wake must reset grace period: sched=%+v prune=%v jumped=%v delta=%d", sched, prune, jumped, delta)
	}
	// NTP 回调（delta < 0）同样重置宽限
	prune, jumped, _ = sched.step(8000)
	if sched.lastWallUnix != 8000 || sched.nextPruneUnix != 8000+3600 || prune || !jumped {
		t.Fatalf("NTP step-back must reset grace period: sched=%+v prune=%v jumped=%v", sched, prune, jumped)
	}
	// 正常走满宽限后触发清理
	sched.lastWallUnix = 11540
	prune, jumped, _ = sched.step(11600)
	if sched.lastWallUnix != 11600 || sched.nextPruneUnix != 11660 || !prune || jumped {
		t.Fatalf("expected prune at deadline: sched=%+v prune=%v jumped=%v", sched, prune, jumped)
	}
}
