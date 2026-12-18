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

	ctrl := NewController(cfg, func(ctx context.Context, ev Event) int {
		mu.Lock()
		gotReasons = append(gotReasons, ev.Reason)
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

	ctrl := NewController(cfg, func(ctx context.Context, ev Event) int {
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
	}, func(ctx context.Context, ev Event) int {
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
	}, func(ctx context.Context, ev Event) int {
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

func TestControllerWakeMaxDelayCapsNetworkResets(t *testing.T) {
	fired := make(chan time.Time, 2)
	var buf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &buf)

	ctrl := NewController(Config{
		WakeDebounce:    60 * time.Millisecond,
		WakeMaxDelay:    130 * time.Millisecond,
		NetworkDebounce: 200 * time.Millisecond,
		StartupDelay:    100 * time.Millisecond,
		TaskTimeout:     2 * time.Second,
	}, func(ctx context.Context, ev Event) int {
		fired <- time.Now()
		return 0
	}, logger)
	defer ctrl.Stop()

	start := time.Now()
	ctrl.OnWake()

	// 持续按小于 WakeDebounce 的间隔注入网络事件，验证不会无限顺延，必须在 WakeMaxDelay 上限附近触发
	stopFeed := make(chan struct{})
	feedDone := make(chan struct{})
	go func() {
		defer close(feedDone)
		ticker := time.NewTicker(15 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopFeed:
				return
			case <-ticker.C:
				ctrl.Schedule(ReasonNetwork, []string{"en0/IPv6"})
			}
		}
	}()

	select {
	case ts := <-fired:
		close(stopFeed)
		<-feedDone
		elapsed := ts.Sub(start)
		if elapsed < 100*time.Millisecond || elapsed > 350*time.Millisecond {
			t.Fatalf("expected wake capped near 130ms, got %v", elapsed)
		}
	case <-time.After(600 * time.Millisecond):
		close(stopFeed)
		<-feedDone
		t.Fatal("wake was starved past WakeMaxDelay by continuous network events")
	}
}

func TestControllerWakeTimerNotReArmedOnceCapped(t *testing.T) {
	var buf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &buf)

	ctrl := NewController(Config{
		WakeDebounce:    80 * time.Millisecond,
		WakeMaxDelay:    80 * time.Millisecond,
		NetworkDebounce: 200 * time.Millisecond,
		StartupDelay:    100 * time.Millisecond,
		TaskTimeout:     2 * time.Second,
	}, func(ctx context.Context, ev Event) int {
		return 0
	}, logger)
	defer ctrl.Stop()

	ctrl.OnWake()
	ctrl.mu.Lock()
	genAfterWake := ctrl.timerGen
	ctrl.mu.Unlock()

	// WakeMaxDelay == WakeDebounce 时已触达上限，后续网络事件与低优先级 startup 均不得停表递增 timerGen
	ctrl.Schedule(ReasonNetwork, []string{"en0/IPv6"})
	ctrl.Schedule(ReasonStartup, nil)
	ctrl.mu.Lock()
	genAfterExtra := ctrl.timerGen
	ctrl.mu.Unlock()
	if genAfterExtra != genAfterWake {
		t.Fatalf("capped wake timer must not be re-armed: timerGen changed %d -> %d", genAfterWake, genAfterExtra)
	}
}

func TestControllerUtunOnlyDoesNotDelayWake(t *testing.T) {
	fired := make(chan time.Time, 2)
	var buf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &buf)

	ctrl := NewController(Config{
		WakeDebounce:    60 * time.Millisecond,
		WakeMaxDelay:    300 * time.Millisecond,
		NetworkDebounce: 200 * time.Millisecond,
		StartupDelay:    100 * time.Millisecond,
		TaskTimeout:     2 * time.Second,
	}, func(ctx context.Context, ev Event) int {
		fired <- time.Now()
		return 0
	}, logger)
	defer ctrl.Stop()

	start := time.Now()
	ctrl.OnWake()
	time.Sleep(30 * time.Millisecond)
	ctrl.Schedule(ReasonNetwork, []string{"utun4/IPv4"})

	select {
	case ts := <-fired:
		if elapsed := ts.Sub(start); elapsed > 140*time.Millisecond {
			t.Fatalf("utun-only event must not extend wake timer, elapsed=%v", elapsed)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("expected wake trigger")
	}
}

func TestControllerInflightNetNotifyAndConsumePending(t *testing.T) {
	started := make(chan struct{})
	gotNotify := make(chan struct{}, 1)
	var mu sync.Mutex
	runs := 0
	var buf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &buf)

	ctrl := NewController(Config{
		WakeDebounce:    20 * time.Millisecond,
		WakeMaxDelay:    40 * time.Millisecond,
		NetworkDebounce: 40 * time.Millisecond,
		StartupDelay:    20 * time.Millisecond,
		TaskTimeout:     2 * time.Second,
	}, func(ctx context.Context, ev Event) int {
		mu.Lock()
		runs++
		curRun := runs
		mu.Unlock()
		if curRun == 1 {
			close(started)
			select {
			case <-ev.NetChanged:
				gotNotify <- struct{}{}
			case <-time.After(500 * time.Millisecond):
				t.Errorf("expected real network event to notify inflight run")
			}
			// 消费已排队的 ReasonNetwork，避免任务结束后再多余跑一轮
			ev.ConsumeNetPending()
		}
		return 0
	}, logger)
	defer ctrl.Stop()

	ctrl.Schedule(ReasonNetwork, []string{"en0/IPv6"})
	<-started

	// 纯 utun 事件不应触发 NetChanged
	ctrl.Schedule(ReasonNetwork, []string{"utun4/IPv4"})
	select {
	case <-gotNotify:
		t.Fatal("utun-only event must not notify inflight retry")
	case <-time.After(30 * time.Millisecond):
	}

	// 真实网络事件（Global/IPv4）应立刻唤醒在途任务
	ctrl.Schedule(ReasonNetwork, []string{"Global/IPv4"})
	select {
	case <-gotNotify:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("expected Global/IPv4 notification")
	}

	// 等待超过 NetworkDebounce，验证因为调用了 ConsumeNetPending 不会多跑第二轮
	time.Sleep(120 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if runs != 1 {
		t.Fatalf("expected exactly 1 run after consuming pending network, got %d", runs)
	}
}

func TestControllerConsumePendingPreservesWake(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	secondRun := make(chan string, 1)
	var mu sync.Mutex
	runs := 0
	var buf bytes.Buffer
	logger := sys.NewLogger("watcher-test", &buf)

	ctrl := NewController(Config{
		WakeDebounce:    20 * time.Millisecond,
		WakeMaxDelay:    40 * time.Millisecond,
		NetworkDebounce: 40 * time.Millisecond,
		StartupDelay:    20 * time.Millisecond,
		TaskTimeout:     2 * time.Second,
	}, func(ctx context.Context, ev Event) int {
		mu.Lock()
		runs++
		curRun := runs
		mu.Unlock()
		if curRun == 1 {
			close(started)
			<-release
			ev.ConsumeNetPending()
		} else {
			secondRun <- ev.Reason
		}
		return 0
	}, logger)
	defer ctrl.Stop()

	ctrl.Schedule(ReasonNetwork, []string{"en0/IPv6"})
	<-started

	// 高优先级 ReasonWake 绝不能被 ConsumeNetPending 吞掉
	ctrl.Schedule(ReasonNetwork, []string{"Global/IPv4"})
	ctrl.Schedule(ReasonWake, nil)
	close(release)

	select {
	case reason := <-secondRun:
		if reason != "wake" {
			t.Fatalf("expected preserved wake run, got %q", reason)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("expected preserved wake trigger after ConsumeNetPending")
	}
}
