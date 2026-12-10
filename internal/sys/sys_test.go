package sys

import (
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

func TestHasRecentHandshake(t *testing.T) {
	pub := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	out := pub + "\t1700000000\n"
	if !HasRecentHandshake(out, pub, 1700003000, 3600) {
		t.Fatal("expected recent handshake")
	}
	if HasRecentHandshake(out, pub, 1700004000, 3600) {
		t.Fatal("expected expired handshake")
	}
	if HasRecentHandshake(pub+"\t0\n", pub, 1700000010, 3600) {
		t.Fatal("timestamp 0 must not count as recent")
	}
}
