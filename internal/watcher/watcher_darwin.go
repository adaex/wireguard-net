//go:build darwin

package watcher

/*
#cgo LDFLAGS: -framework CoreFoundation -framework IOKit -framework SystemConfiguration
int wgn_run_darwin_watcher(void);
void wgn_stop_darwin_watcher(void);
*/
import "C"

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"github.com/adaex/wireguard-net/internal/config"
	"github.com/adaex/wireguard-net/internal/edge"
	"github.com/adaex/wireguard-net/internal/sys"
)

var (
	activeMu   sync.RWMutex
	activeCtrl *Controller
)

//export goWatcherWillSleep
func goWatcherWillSleep() {
	activeMu.RLock()
	ctrl := activeCtrl
	activeMu.RUnlock()
	if ctrl != nil {
		ctrl.OnWillSleep()
	}
}

//export goWatcherWake
func goWatcherWake() {
	activeMu.RLock()
	ctrl := activeCtrl
	activeMu.RUnlock()
	if ctrl != nil {
		ctrl.OnWake()
	}
}

//export goWatcherNetworkChanged
func goWatcherNetworkChanged(keysCSV *C.char) {
	activeMu.RLock()
	ctrl := activeCtrl
	activeMu.RUnlock()
	if ctrl == nil {
		return
	}
	raw := C.GoString(keysCSV)
	var keys []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			keys = append(keys, ShortenSCKey(part))
		}
	}
	ctrl.Schedule(ReasonNetwork, keys)
}

// Run 启动 macOS 唤醒与网络变化自愈守护（由 LaunchAgent local.wireguard-net-watcher 托管）。
func Run(paths config.Paths) int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	rot, err := sys.NewRotatingWriter(paths.WatcherLog, sys.DefaultMaxLogBytes, 0644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "打开日志失败（%s）：%v\n", paths.WatcherLog, err)
		rot = nil
	} else {
		defer rot.Close()
	}

	logger := sys.NewLogger("wireguard-net-watcher", os.Stderr)
	if rot != nil {
		logger = sys.NewLogger("wireguard-net-watcher", rot)
	}

	cfg := DefaultConfig()
	ctrl := NewController(cfg, func(ctx context.Context, ev Event) int {
		return edge.Reconcile(ctx, paths, ev.Reason, ev.Detail, logger, &edge.ReconcileHooks{
			NetChanged:        ev.NetChanged,
			ConsumeNetPending: ev.ConsumeNetPending,
		})
	}, logger)

	activeMu.Lock()
	activeCtrl = ctrl
	activeMu.Unlock()
	defer func() {
		activeMu.Lock()
		activeCtrl = nil
		activeMu.Unlock()
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)
	var stopOnce sync.Once
	go func() {
		for sig := range sigCh {
			stopOnce.Do(func() {
				logger.Printf("收到退出信号（%v），清理退出", sig)
				ctrl.Stop()
			})
			C.wgn_stop_darwin_watcher()
		}
	}()

	logger.Printf("已启动（wake=%dms/%dms, network=%dms）",
		cfg.WakeDebounce.Milliseconds(), cfg.WakeMaxDelay.Milliseconds(), cfg.NetworkDebounce.Milliseconds())
	ctrl.Schedule(ReasonStartup, nil)

	rc := int(C.wgn_run_darwin_watcher())
	if rc != 0 {
		logger.Printf("CFRunLoop 初始化失败（rc=%d）", rc)
		ctrl.Stop()
		return 1
	}
	ctrl.Stop()
	return 0
}
