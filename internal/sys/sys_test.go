package sys

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFileLockNonBlocking(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "test.lock")
	l1, err := AcquireLock(lockPath, 0)
	if err != nil {
		t.Fatalf("first lock failed: %v", err)
	}
	defer l1.Release()

	if l2, err := AcquireLock(lockPath, 0); err == nil {
		l2.Release()
		t.Fatal("expected second non-blocking lock to fail")
	}

	l1.Release()
	l3, err := AcquireLock(lockPath, 0)
	if err != nil {
		t.Fatalf("lock after release failed: %v", err)
	}
	l3.Release()
}

func TestRotatingWriter(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "test.log")
	w, err := NewRotatingWriter(logPath, 64, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	if _, err := w.Write([]byte(strings.Repeat("a", 50) + "\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(strings.Repeat("b", 30) + "\n")); err != nil {
		t.Fatal(err)
	}

	backup, err := os.ReadFile(logPath + ".1")
	if err != nil {
		t.Fatalf("expected rotated backup .1: %v", err)
	}
	if !strings.HasPrefix(string(backup), "aaaa") {
		t.Fatalf("unexpected backup content: %q", string(backup))
	}
	cur, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(cur), "bbbb") {
		t.Fatalf("unexpected current log content: %q", string(cur))
	}
}

func TestLookupNobodyCred(t *testing.T) {
	cred, err := LookupNobodyCred()
	if err != nil {
		t.Fatalf("LookupNobodyCred failed: %v", err)
	}
	// macOS nobody 为 4294967294 (-2)，Linux 通常为 65534
	if cred.Uid == 0 || cred.Gid == 0 {
		t.Fatalf("nobody must never resolve to root: %+v", cred)
	}
	if len(cred.Groups) != 1 || cred.Groups[0] != cred.Gid {
		t.Fatalf("expected single supplementary group matching gid: %+v", cred.Groups)
	}
}

func TestRunCmdCancelKillsProcessGroup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := RunCmd(ctx, nil, nil, "/bin/sh", "-c", "sleep 30 & wait")
	if err == nil {
		t.Fatal("expected context deadline error")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("cancel took too long: %v", time.Since(start))
	}
}

func TestRunCmdCanceledCtxDoesNotSpawn(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "should-not-exist")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	res, err := RunCmd(ctx, nil, nil, "/usr/bin/touch", marker)
	if err == nil || res.ExitCode != -1 {
		t.Fatalf("expected canceled error with exitCode=-1, got res=%+v err=%v", res, err)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("canceled ctx must not spawn subprocess, marker stat err=%v", statErr)
	}
}

func TestParseRouteInterface(t *testing.T) {
	v4Out := `   route to: default
destination: default
       mask: default
    gateway: 192.0.2.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`
	if iface, ok := ParseRouteInterface(v4Out); !ok || iface != "en0" {
		t.Fatalf("expected en0/true, got %q/%v", iface, ok)
	}

	v6Out := `   route to: ::
destination: ::
       mask: default
    gateway: fe80::1%en7
  interface: en7
      flags: <UP,GATEWAY,DONE,PRCLONING,GLOBAL>
`
	if iface, ok := ParseRouteInterface(v6Out); !ok || iface != "en7" {
		t.Fatalf("expected en7/true, got %q/%v", iface, ok)
	}

	// macOS route -n get 查无路由（not in table）时退出码为 0 且 stdout 为空
	if iface, ok := ParseRouteInterface(""); ok || iface != "" {
		t.Fatalf("empty stdout must report no route, got %q/%v", iface, ok)
	}
	if iface, ok := ParseRouteInterface("   route to: default\n    gateway: 192.0.2.1\n"); ok || iface != "" {
		t.Fatalf("missing interface line must report no route, got %q/%v", iface, ok)
	}
	// REJECT / BLACKHOLE 路由不算有效出口
	rejectOut := "  interface: lo0\n      flags: <UP,REJECT,STATIC>\n"
	if iface, ok := ParseRouteInterface(rejectOut); ok || iface != "" {
		t.Fatalf("REJECT route must report no route, got %q/%v", iface, ok)
	}
	blackholeOut := "  interface: lo0\n      flags: <UP,BLACKHOLE,STATIC>\n"
	if iface, ok := ParseRouteInterface(blackholeOut); ok || iface != "" {
		t.Fatalf("BLACKHOLE route must report no route, got %q/%v", iface, ok)
	}
}

func TestLatestHandshake(t *testing.T) {
	pub := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	out := pub + "\t1700000000\n"
	if ts, ok := LatestHandshake(out, pub); !ok || ts != 1700000000 {
		t.Fatalf("expected ts=1700000000/true, got %d/%v", ts, ok)
	}
	if _, ok := LatestHandshake(pub+"\t0\n", pub); ok {
		t.Fatal("timestamp 0 must return ok=false")
	}
	if _, ok := LatestHandshake("other\t1700000000\n", pub); ok {
		t.Fatal("unmatched pubkey must return ok=false")
	}
}

func TestIsUtunOnlyKeysAndCheckDefaultRouteCanceled(t *testing.T) {
	if !IsUtunOnlyKeys([]string{"utun4/IPv4", " utun6/IPv4 "}) {
		t.Fatal("expected utun-only keys true")
	}
	if IsUtunOnlyKeys(nil) || IsUtunOnlyKeys([]string{"", "  "}) || IsUtunOnlyKeys([]string{"en0/IPv6", "utun4/IPv4"}) {
		t.Fatal("expected non-utun or empty keys false")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v6, ok, err := CheckDefaultRoute(ctx); err == nil || ok || v6 != "" {
		t.Fatalf("canceled ctx must return error without misreporting offline, got v6=%q ok=%v err=%v", v6, ok, err)
	}
	if err := SendDesktopNotification(ctx, "wireguard-net", "should not run"); err == nil {
		t.Fatal("SendDesktopNotification must return error on canceled ctx without spawning osascript")
	}
}

func TestRotatingWriterExternalRenameAndAppendLogLine(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "core.log")
	w, err := NewRotatingWriter(logPath, 64, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	if _, err := w.Write([]byte("first\n")); err != nil {
		t.Fatal(err)
	}
	// 模拟外部轮转后重开新路径，原 RotatingWriter 应自动察觉 inode 变更并写到新文件
	if err := os.Rename(logPath, logPath+".ext"); err != nil {
		t.Fatal(err)
	}
	if err := AppendLogLine(logPath, "register", 0644, "hello %s", "peer1"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("second\n")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	if !strings.Contains(s, "[register] hello peer1") || !strings.Contains(s, "second\n") {
		t.Fatalf("expected both appended and reopened writes in current log, got: %q", s)
	}
}

func TestVerifyRootOwnedExecutable(t *testing.T) {
	// 解析系统 shell 实体路径（macOS 为 /bin/sh，Ubuntu 24.04 为 /usr/bin/dash），确认 root 实体二进制必须通过
	realSh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Fatalf("resolve /bin/sh failed: %v", err)
	}
	if err := VerifyRootOwnedExecutable(realSh); err != nil {
		t.Fatalf("expected %s to pass root check: %v", realSh, err)
	}
	// 非绝对路径必须拒绝
	if err := VerifyRootOwnedExecutable("sh"); err == nil {
		t.Fatal("expected relative path rejected")
	}
	// 普通用户临时目录下的可执行文件（非 root）必须拒绝
	tmp := t.TempDir()
	userBin := filepath.Join(tmp, "evil")
	if err := os.WriteFile(userBin, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if err := VerifyRootOwnedExecutable(userBin); err == nil {
			t.Fatal("expected user-owned binary rejected")
		}
	}
	// 指向 /bin/sh 的 symlink 也必须拒绝
	sym := filepath.Join(tmp, "sym-sh")
	if err := os.Symlink("/bin/sh", sym); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRootOwnedExecutable(sym); err == nil {
		t.Fatal("expected symlink rejected")
	}
}

func TestLoggerLineWriter(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger("parent", &buf)
	lw := logger.LineWriter("child")
	_, _ = lw.Write([]byte("part1-"))
	_, _ = lw.Write([]byte("part2\n\nline2"))
	lw.Flush()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 non-empty prefixed lines, got %d: %q", len(lines), buf.String())
	}
	if !strings.Contains(lines[0], "[child] part1-part2") || !strings.Contains(lines[1], "[child] line2") {
		t.Fatalf("unexpected formatted lines: %+v", lines)
	}
}

func TestEnsureRunDirPerms(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wireguard")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	nameFile := filepath.Join(dir, "wg0.name")
	if err := os.WriteFile(nameFile, []byte("utun6\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureRunDirPerms(dir, nameFile); err != nil {
		t.Fatalf("EnsureRunDirPerms failed: %v", err)
	}
	stDir, err := os.Stat(dir)
	if err != nil || stDir.Mode().Perm() != 0755 {
		t.Fatalf("expected dir mode 0755, got %v (%v)", stDir.Mode().Perm(), err)
	}
	stName, err := os.Stat(nameFile)
	if err != nil || stName.Mode().Perm() != 0644 {
		t.Fatalf("expected wg0.name mode 0644, got %v (%v)", stName.Mode().Perm(), err)
	}
}
