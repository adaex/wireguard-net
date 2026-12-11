package watcher

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/adaex/wireguard-net/internal/sys"
)

func TestControllerPriorityAndDebounce(t *testing.T) {
	var mu sync.Mutex
	var gotReasons []string
	done := make(chan struct{}, 4)

	var buf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &buf)
	cfg := Config{
		WakeDebounce:    30 * time.Millisecond,
		NetworkDebounce: 120 * time.Millisecond,
		StartupDelay:    80 * time.Millisecond,
		TaskTimeout:     2 * time.Second,
	}

	ctrl := NewController(cfg, func(ctx context.Context, reason, detail string) int {
		mu.Lock()
		gotReasons = append(gotReasons, reason)
		mu.Unlock()
		done <- struct{}{}
		return 0
	}, logger)
	defer ctrl.Stop()

	// network 排期后紧接 wake：wake 优先级更高且去抖更短，应合并为一次 wake
	ctrl.Schedule(ReasonNetwork, []string{"Global/IPv4"})
	ctrl.Schedule(ReasonWake, nil)

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("expected wake trigger")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotReasons) != 1 || gotReasons[0] != "wake" {
		t.Fatalf("expected single wake run, got %v", gotReasons)
	}
}

func TestControllerWillSleepCancelsInflight(t *testing.T) {
	started := make(chan struct{})
	canceled := make(chan struct{})

	var buf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &buf)
	cfg := Config{
		WakeDebounce:    10 * time.Millisecond,
		NetworkDebounce: 10 * time.Millisecond,
		StartupDelay:    10 * time.Millisecond,
		TaskTimeout:     5 * time.Second,
	}

	ctrl := NewController(cfg, func(ctx context.Context, reason, detail string) int {
		close(started)
		<-ctx.Done()
		close(canceled)
		return 0
	}, logger)
	defer ctrl.Stop()

	ctrl.Schedule(ReasonNetwork, []string{"en0/IPv6"})
	<-started

	ctrl.OnWillSleep()
	select {
	case <-canceled:
	default:
		t.Fatal("OnWillSleep must synchronously wait for inflight cancellation")
	}
}

func TestControllerWillSleepRespectsWaitLimit(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)

	var buf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &buf)
	ctrl := NewController(Config{
		WakeDebounce:    10 * time.Millisecond,
		NetworkDebounce: 10 * time.Millisecond,
		StartupDelay:    10 * time.Millisecond,
		TaskTimeout:     5 * time.Second,
		SleepWaitLimit:  60 * time.Millisecond,
	}, func(ctx context.Context, reason, detail string) int {
		close(started)
		<-release
		return 0
	}, logger)

	ctrl.Schedule(ReasonNetwork, []string{"en0/IPv6"})
	<-started

	t0 := time.Now()
	ctrl.OnWillSleep()
	if elapsed := time.Since(t0); elapsed > 500*time.Millisecond {
		t.Fatalf("OnWillSleep blocked too long despite SleepWaitLimit: %v", elapsed)
	}
}

func TestShortenSCKey(t *testing.T) {
	if ShortenSCKey("State:/Network/Interface/en0/IPv6") != "en0/IPv6" {
		t.Fatal("expected interface prefix stripped")
	}
	if ShortenSCKey("State:/Network/Global/IPv4") != "Global/IPv4" {
		t.Fatal("expected network prefix stripped")
	}
	if ShortenSCKey("State:/Network/Interface/utun6/IPv4") != "utun6/IPv4" {
		t.Fatal("expected utun prefix stripped")
	}
}

func TestControllerStaleTimerGenerationIgnored(t *testing.T) {
	var mu sync.Mutex
	runs := 0
	var buf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &buf)
	ctrl := NewController(Config{
		WakeDebounce:    80 * time.Millisecond,
		NetworkDebounce: 80 * time.Millisecond,
		StartupDelay:    80 * time.Millisecond,
		TaskTimeout:     2 * time.Second,
	}, func(ctx context.Context, reason, detail string) int {
		mu.Lock()
		runs++
		mu.Unlock()
		return 0
	}, logger)
	defer ctrl.Stop()

	ctrl.Schedule(ReasonNetwork, []string{"Global/IPv4"})
	// 模拟过期的旧代际定时器回调，绝不能提前穿透新定时器
	ctrl.onDebounceFired(0)
	mu.Lock()
	if runs != 0 {
		mu.Unlock()
		t.Fatalf("stale timer generation must be ignored, got runs=%d", runs)
	}
	mu.Unlock()
}
