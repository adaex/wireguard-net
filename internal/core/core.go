package core

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/adaex/wireguard-net/internal/config"
	"github.com/adaex/wireguard-net/internal/sys"
)

const (
	pruneInterval = 60 * time.Second
	aliveInterval = 60 * time.Second
)

// Run 启动 core 侧常驻守护（由 LaunchDaemon local.wireguard-net-core 前台托管）。
func Run(paths config.Paths) int {
	rot, err := sys.NewRotatingWriter(paths.CoreLog, sys.DefaultMaxLogBytes, 0644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "打开日志失败（%s）：%v\n", paths.CoreLog, err)
		rot = nil
	} else {
		defer rot.Close()
	}

	var logOut = os.Stderr
	logger := sys.NewLogger("wireguard-net-core", logOut)
	if rot != nil {
		logger = sys.NewLogger("wireguard-net-core", rot)
	}

	env, err := config.LoadEnv(paths.EnvFile())
	if err != nil {
		logger.Printf("读取配置失败（%s）：%v", paths.EnvFile(), err)
		return 1
	}
	if _, err := os.Stat(paths.WGConf()); err != nil {
		logger.Printf("缺少 WireGuard 配置（%s）：%v", paths.WGConf(), err)
		return 1
	}

	if env.WGAddr == "" {
		env.WGAddr = config.DefaultCoreIP + "/24"
	}
	if env.WGSubnet == "" {
		env.WGSubnet = config.DefaultSubnet
	}
	if env.WGMTU <= 0 {
		env.WGMTU = config.DefaultMTU
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if err := os.MkdirAll(paths.RunDir, 0755); err != nil {
		logger.Printf("创建运行目录失败（%s）：%v", paths.RunDir, err)
		return 1
	}
	sys.TeardownUtun(context.Background(), paths.NameFile(), paths.RunDir, "")

	logger.Printf("启动 wireguard-go (addr=%s subnet=%s mtu=%d)", env.WGAddr, env.WGSubnet, env.WGMTU)
	wgCmd := exec.Command(paths.WGGOBin, "-f", "utun")
	wgCmd.Env = append(os.Environ(), "WG_TUN_NAME_FILE="+paths.NameFile())
	wgCmd.Stdout = logger.Writer()
	wgCmd.Stderr = logger.Writer()
	if err := wgCmd.Start(); err != nil {
		logger.Printf("启动 wireguard-go 失败：%v", err)
		return 1
	}

	wgDone := make(chan error, 1)
	go func() {
		wgDone <- wgCmd.Wait()
	}()

	var iface string
	var socksCancel context.CancelFunc
	var socksWG sync.WaitGroup

	cleanup := func() {
		if socksCancel != nil {
			socksCancel()
			socksWG.Wait()
			socksCancel = nil
		}
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = sys.RunCmd(cleanCtx, nil, nil, "/sbin/route", "-q", "-n", "delete", "-inet", env.WGSubnet)
		sys.TeardownUtun(cleanCtx, paths.NameFile(), paths.RunDir, iface)
		if wgCmd.Process != nil {
			_ = wgCmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-wgDone:
			case <-time.After(3 * time.Second):
				_ = wgCmd.Process.Kill()
				<-wgDone
			}
		}
	}

	// 等待 wireguard-go 写出接口名与 UAPI socket（最多 5 秒）
	ready := false
	for i := 0; i < 50; i++ {
		select {
		case err := <-wgDone:
			logger.Printf("wireguard-go 提前退出：%v", err)
			return 1
		default:
		}
		if name, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir); ok {
			iface = name
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		logger.Printf("等待 wireguard-go 接口就绪超时")
		cleanup()
		return 1
	}

	_ = os.Chmod(paths.NameFile(), 0644)
	logger.Printf("已分配接口：%s", iface)

	localIP := env.LocalIP()
	if !config.IsValidIPv4(localIP) {
		logger.Printf("WG_ADDR 本地地址非法：%s", env.WGAddr)
		cleanup()
		return 1
	}

	if _, err := sys.RunCmd(ctx, nil, nil, "/sbin/ifconfig", iface, "inet", env.WGAddr, localIP, "alias"); err != nil {
		logger.Printf("配置 %s 地址失败：%v", iface, err)
		cleanup()
		return 1
	}
	if _, err := sys.RunCmd(ctx, nil, nil, "/sbin/ifconfig", iface, "mtu", strconv.Itoa(env.WGMTU), "up"); err != nil {
		logger.Printf("配置 %s MTU/UP 失败：%v", iface, err)
		cleanup()
		return 1
	}
	_, _ = sys.RunCmd(ctx, nil, nil, "/sbin/route", "-q", "-n", "delete", "-inet", env.WGSubnet)
	if _, err := sys.RunCmd(ctx, nil, nil, "/sbin/route", "-q", "-n", "add", "-inet", env.WGSubnet, "-interface", iface); err != nil {
		logger.Printf("添加路由 %s -> %s 失败：%v", env.WGSubnet, iface, err)
		cleanup()
		return 1
	}

	// 持共享文件锁加载静态配置并恢复端点，防止启动窗口与 wireguard-net-register 竞态
	lock, err := sys.AcquireLock(paths.CoreLockFile(), 5*time.Second)
	if err != nil {
		logger.Printf("获取状态锁超时（%s）：%v", paths.CoreLockFile(), err)
		cleanup()
		return 1
	}
	if res, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "setconf", iface, paths.WGConf()); err != nil {
		lock.Release()
		logger.Printf("加载 %s 失败：%v (%s)", paths.WGConf(), err, strings.TrimSpace(res.Stderr))
		cleanup()
		return 1
	}
	restoreEndpoints(ctx, paths, iface, logger)
	lock.Release()

	// 可选：在 utun 就绪后以 nobody 降权托管 microsocks（仅监听 WireGuard 本地 IP，绝不监听 0.0.0.0）
	if env.SocksPort > 0 {
		socksCtx, cancel := context.WithCancel(ctx)
		socksCancel = cancel
		socksWG.Add(1)
		go func() {
			defer socksWG.Done()
			superviseMicrosocks(socksCtx, env, localIP, logger)
		}()
	}

	idleTimeout := time.Duration(env.IdleTimeout) * time.Second
	if env.IdleTimeout < 0 {
		idleTimeout = 0
	}
	logger.Printf("就绪，进入前台保活（离线止损 %ds）", env.IdleTimeout)

	ticker := time.NewTicker(aliveInterval)
	defer ticker.Stop()

	lastWall := time.Now()
	nextPrune := time.Now().Add(idleTimeout)

	for {
		select {
		case <-ctx.Done():
			logger.Printf("收到退出信号，清理接口 %s", iface)
			cleanup()
			return 0
		case err := <-wgDone:
			logger.Printf("wireguard-go 进程已退出（%v），清理残留路由与状态", err)
			cleanup()
			return 1
		case now := <-ticker.C:
			if idleTimeout <= 0 {
				continue
			}
			// 检测宿主机休眠唤醒或 NTP 回调造成的时钟跳跃，重置宽限至完整 idleTimeout
			delta := now.Sub(lastWall)
			if delta > aliveInterval+120*time.Second || delta < 0 {
				nextPrune = now.Add(idleTimeout)
			}
			lastWall = now

			if !now.Before(nextPrune) {
				PruneStalePeers(ctx, paths, iface, int64(env.IdleTimeout), now.Unix(), logger)
				nextPrune = now.Add(pruneInterval)
			}
		}
	}
}

func restoreEndpoints(ctx context.Context, paths config.Paths, iface string, logger *sys.Logger) {
	entries, err := os.ReadDir(paths.EndpointsDir())
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		alias := entry.Name()
		if !config.IsValidAlias(alias) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(paths.EndpointsDir(), alias))
		if err != nil {
			continue
		}
		ep := strings.TrimSpace(string(data))
		if ep == "" {
			continue
		}
		peer, err := config.LookupPeer(paths.PeersFile(), alias)
		if err != nil || !config.IsValidPubKey(peer.PubKey) {
			continue
		}
		if _, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "set", iface, "peer", peer.PubKey, "endpoint", ep, "persistent-keepalive", "25"); err == nil {
			logger.Printf("已恢复端点：%s -> %s", alias, ep)
		} else {
			logger.Printf("恢复端点失败：%s -> %s (%v)", alias, ep, err)
		}
	}
}

// PruneStalePeers 巡检落盘端点，清理连续无握手且无新上报超过 idleSecs 的 peer。
func PruneStalePeers(ctx context.Context, paths config.Paths, iface string, idleSecs int64, now int64, logger *sys.Logger) {
	if idleSecs <= 0 {
		return
	}
	entries, err := os.ReadDir(paths.EndpointsDir())
	if err != nil || len(entries) == 0 {
		return
	}
	var aliases []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if config.IsValidAlias(entry.Name()) {
			aliases = append(aliases, entry.Name())
		}
	}
	if len(aliases) == 0 {
		return
	}

	lock, err := sys.AcquireLock(paths.CoreLockFile(), 2*time.Second)
	if err != nil {
		return
	}
	defer lock.Release()

	res, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "show", iface, "latest-handshakes")
	if err != nil {
		return
	}

	for _, alias := range aliases {
		epPath := filepath.Join(paths.EndpointsDir(), alias)
		st, err := os.Stat(epPath)
		if err != nil {
			continue
		}
		peer, err := config.LookupPeer(paths.PeersFile(), alias)
		if err != nil || !config.IsValidIPv4(peer.IP) || !config.IsValidPubKey(peer.PubKey) {
			continue
		}
		if sys.HasRecentHandshake(res.Stdout, peer.PubKey, now, idleSecs) {
			continue
		}
		if now-st.ModTime().Unix() < idleSecs {
			continue
		}
		if err := sys.ResetStaticPeer(ctx, paths.WGBin, iface, peer.PubKey, peer.IP); err == nil {
			_ = os.Remove(epPath)
			logger.Printf("对端离线超过 %d 秒，已暂停保活并清理端点：%s", idleSecs, alias)
		}
	}
}

// superviseMicrosocks 以 nobody 降权看护 microsocks，严格仅绑定到 WireGuard 本地 IP。
func superviseMicrosocks(ctx context.Context, env *config.Env, bindIP string, logger *sys.Logger) {
	// 安全护栏：绝不允许监听 0.0.0.0 或空地址
	if bindIP == "" || bindIP == "0.0.0.0" || !config.IsValidIPv4(bindIP) || !config.IsValidPort(env.SocksPort) {
		logger.Printf("跳过 microsocks：非法绑定地址 %q 或端口 %d", bindIP, env.SocksPort)
		return
	}
	bin := config.FindMicrosocks(env.SocksBin)
	if bin == "" {
		logger.Printf("警告：配置了 SOCKS_PORT=%d 但未找到 microsocks，已跳过启动", env.SocksPort)
		return
	}
	if _, err := os.Stat(bin); err != nil {
		logger.Printf("警告：microsocks 不可用（%s）：%v", bin, err)
		return
	}

	cred, err := sys.LookupNobodyCred()
	if err != nil {
		logger.Printf("警告：解析 nobody 凭证失败，拒绝以 root 运行 microsocks：%v", err)
		return
	}

	portStr := strconv.Itoa(env.SocksPort)
	logger.Printf("托管 microsocks：%s -q -i %s -p %s (uid=%d)", bin, bindIP, portStr, cred.Uid)

	for {
		if ctx.Err() != nil {
			return
		}
		cmd := exec.Command(bin, "-q", "-i", bindIP, "-p", portStr)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: cred,
			Setpgid:    true,
		}
		cmd.Stdout = logger.Writer()
		cmd.Stderr = logger.Writer()

		if err := cmd.Start(); err != nil {
			logger.Printf("启动 microsocks 失败：%v（3 秒后重试）", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
				continue
			}
		}

		waitCh := make(chan error, 1)
		go func() { waitCh <- cmd.Wait() }()

		select {
		case <-ctx.Done():
			pid := cmd.Process.Pid
			_ = syscall.Kill(-pid, syscall.SIGTERM)
			select {
			case <-waitCh:
			case <-time.After(2 * time.Second):
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				<-waitCh
			}
			logger.Printf("已停止 microsocks")
			return
		case err := <-waitCh:
			if ctx.Err() != nil {
				return
			}
			logger.Printf("microsocks 意外退出（%v），3 秒后重启", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
		}
	}
}
