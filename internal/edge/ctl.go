package edge

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/adaex/wireguard-net/internal/config"
	"github.com/adaex/wireguard-net/internal/sys"
)

// RunEdgeCtl 执行 edge 侧唯一经 sudoers 放行的提权控制器。
// 只接受 4 个固定字面量动作：up | up-relay | down | status，不接受任何外部网络参数。
func RunEdgeCtl(paths config.Paths, args []string) int {
	if err := sys.VerifyRootOwnedExecutables(paths.WGBin, paths.WGGOBin); err != nil {
		fmt.Fprintf(os.Stderr, "错误：安全校验失败（%v）\n", err)
		return 1
	}
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "用法：wireguard-net-edge-ctl <up|up-relay|down|status>")
		return 2
	}

	switch args[0] {
	case "up":
		return withEdgeCtlLock(paths, func() int { return ctlUpLocked(paths, false) })
	case "up-relay":
		return withEdgeCtlLock(paths, func() int { return ctlUpLocked(paths, true) })
	case "down":
		return withEdgeCtlLock(paths, func() int { return ctlDownLocked(paths) })
	case "status":
		return ctlStatus(paths)
	default:
		fmt.Fprintf(os.Stderr, "错误：未知动作 '%s'（仅支持 up|up-relay|down|status）\n", args[0])
		return 2
	}
}

func withEdgeCtlLock(paths config.Paths, fn func() int) int {
	lock, err := sys.AcquireLock(paths.EdgeCtlLockFile(), 10*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：获取本地控制锁超时（%s）：%v\n", paths.EdgeCtlLockFile(), err)
		return 1
	}
	defer lock.Release()
	return fn()
}

func ifaceHasKeepalive(ctx context.Context, wgBin, iface string) bool {
	res, err := sys.RunCmd(ctx, nil, nil, wgBin, "show", iface, "persistent-keepalive")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] != "off" && fields[1] != "0" {
			return true
		}
	}
	return false
}

func ctlDownLocked(paths config.Paths) int {
	subnet := config.DefaultSubnet
	if env, err := config.LoadEnv(paths.EnvFile()); err == nil && env.WGSubnet != "" {
		subnet = env.WGSubnet
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = sys.RunCmd(ctx, nil, nil, "/sbin/route", "-q", "-n", "delete", "-inet", subnet)
	sys.TeardownUtun(ctx, paths.NameFile(), paths.RunDir, "")
	fmt.Println("down")
	return 0
}

func ctlStatus(paths config.Paths) int {
	iface, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir)
	if !ok {
		fmt.Println("stopped")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "show", iface)
	if err != nil {
		fmt.Fprint(os.Stderr, res.Stderr)
		return 1
	}
	fmt.Print(res.Stdout)
	return 0
}

func ctlUpLocked(paths config.Paths, relayMode bool) int {
	env, err := config.LoadEnv(paths.EnvFile())
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：缺少 %s（%v）\n", paths.EnvFile(), err)
		return 1
	}
	localIP := env.LocalIP()
	if !config.IsValidIPv4(localIP) {
		fmt.Fprintf(os.Stderr, "错误：%s 中缺少合法 WG_ADDR\n", paths.EnvFile())
		return 1
	}
	if _, err := os.Stat(paths.WGConf()); err != nil {
		fmt.Fprintf(os.Stderr, "错误：缺少 %s\n", paths.WGConf())
		return 1
	}

	var corePub string
	if relayMode {
		if !config.IsValidIPv4Endpoint(env.WGRelayEndpoint) {
			fmt.Fprintf(os.Stderr, "错误：%s 中未配置合法的 WG_RELAY_ENDPOINT\n", paths.EnvFile())
			return 1
		}
		corePub, err = config.ReadWGConfValue(paths.WGConf(), "PublicKey")
		if err != nil || !config.IsValidPubKey(corePub) {
			fmt.Fprintf(os.Stderr, "错误：无法从 %s 提取合法的 core 公钥\n", paths.WGConf())
			return 1
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 幂等修正运行目录权限（防止 wireguard-go 历史创建的 0700 目录阻断非 root wgn status / watcher）
	_ = sys.EnsureRunDirPerms(paths.RunDir, paths.NameFile())

	// 幂等复用健康接口或原地切换直连/中继，避免反复拆建 utun
	if iface, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir); ok {
		ifRes, ifErr := sys.RunCmd(ctx, nil, nil, "/sbin/ifconfig", iface)
		if ifErr == nil && strings.Contains(ifRes.Stdout, "inet "+localIP+" ") {
			mtuStr := strconv.Itoa(env.WGMTU)
			needMTUUp := !(strings.Contains(ifRes.Stdout, "<UP,") || strings.Contains(ifRes.Stdout, "<UP>") || strings.Contains(ifRes.Stdout, ",UP,") || strings.Contains(ifRes.Stdout, ",UP>"))
			needRoute := false
			if !strings.Contains(ifRes.Stdout, "mtu "+mtuStr+"\n") && !strings.Contains(ifRes.Stdout, "mtu "+mtuStr+" ") && !strings.HasSuffix(strings.TrimSpace(ifRes.Stdout), "mtu "+mtuStr) {
				needMTUUp = true
				needRoute = true
			}
			if needMTUUp {
				if _, err := sys.RunCmd(ctx, nil, nil, "/sbin/ifconfig", iface, "mtu", mtuStr, "up"); err != nil {
					fmt.Fprintf(os.Stderr, "错误：更新接口 %s MTU/UP 失败：%v\n", iface, err)
					return 1
				}
			}
			if !needRoute {
				rRes, rErr := sys.RunCmd(ctx, nil, nil, "/sbin/route", "-n", "get", "-inet", env.WGSubnet)
				if rErr != nil || (!strings.Contains(rRes.Stdout, "interface: "+iface+"\n") && !strings.HasSuffix(strings.TrimSpace(rRes.Stdout), "interface: "+iface)) {
					needRoute = true
				}
			}
			if needRoute {
				_, _ = sys.RunCmd(ctx, nil, nil, "/sbin/route", "-q", "-n", "delete", "-inet", env.WGSubnet)
				if _, err := sys.RunCmd(ctx, nil, nil, "/sbin/route", "-q", "-n", "add", "-inet", env.WGSubnet, "-interface", iface); err != nil {
					fmt.Fprintf(os.Stderr, "错误：恢复路由失败：%v\n", err)
					return 1
				}
			}

			if relayMode {
				if _, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "setconf", iface, paths.WGConf()); err != nil {
					fmt.Fprintf(os.Stderr, "错误：重置接口 %s 配置失败：%v\n", iface, err)
					return 1
				}
				if _, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "set", iface, "peer", corePub, "endpoint", env.WGRelayEndpoint, "persistent-keepalive", "25"); err != nil {
					fmt.Fprintf(os.Stderr, "错误：设置中继端点失败：%v\n", err)
					return 1
				}
				fmt.Printf("up-relay reset %s\n", iface)
				return 0
			}
			if ifaceHasKeepalive(ctx, paths.WGBin, iface) {
				if _, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "setconf", iface, paths.WGConf()); err != nil {
					fmt.Fprintf(os.Stderr, "错误：重置直连配置失败：%v\n", err)
					return 1
				}
				fmt.Printf("up reset %s\n", iface)
				return 0
			}
			fmt.Printf("up existing %s\n", iface)
			return 0
		}
		// 残留损坏态：彻底拆除并等待释放 UDP 端口
		_ = ctlDownLocked(paths)
	}

	// 新建 utun 接口，失败或中断时彻底清理
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	cleanupNew := func(launched bool) {
		signal.Ignore(syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
		if launched {
			for i := 0; i < 5; i++ {
				if st, err := os.Stat(paths.NameFile()); err == nil && st.Size() > 0 {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
		_ = ctlDownLocked(paths)
	}

	if err := sys.EnsureRunDirPerms(paths.RunDir, ""); err != nil {
		fmt.Fprintf(os.Stderr, "错误：创建或修正 %s 权限失败：%v\n", paths.RunDir, err)
		return 1
	}
	_ = os.Remove(paths.NameFile())

	wgCmd := exec.Command(paths.WGGOBin, "utun")
	wgCmd.Env = append(os.Environ(), "WG_TUN_NAME_FILE="+paths.NameFile())
	if err := wgCmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "错误：启动 wireguard-go 失败：%v\n", err)
		cleanupNew(false)
		return 1
	}

	var iface string
	ready := false
	for i := 0; i < 50; i++ {
		select {
		case <-sigCh:
			cleanupNew(true)
			return 130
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
		fmt.Fprintln(os.Stderr, "错误：等待 wireguard-go 接口就绪超时")
		cleanupNew(false)
		return 1
	}

	failClean := func(msg string) int {
		fmt.Fprintln(os.Stderr, msg)
		cleanupNew(true)
		return 1
	}

	if err := sys.EnsureRunDirPerms(paths.RunDir, paths.NameFile()); err != nil {
		return failClean("错误：设置运行目录与 wg0.name 权限失败")
	}
	if _, err := sys.RunCmd(ctx, nil, nil, "/sbin/ifconfig", iface, "inet", env.WGAddr, localIP, "alias"); err != nil {
		return failClean(fmt.Sprintf("错误：配置接口 %s 地址失败，已清理残留", iface))
	}
	if _, err := sys.RunCmd(ctx, nil, nil, "/sbin/ifconfig", iface, "mtu", strconv.Itoa(env.WGMTU), "up"); err != nil {
		return failClean(fmt.Sprintf("错误：配置接口 %s MTU 失败，已清理残留", iface))
	}
	_, _ = sys.RunCmd(ctx, nil, nil, "/sbin/route", "-q", "-n", "delete", "-inet", env.WGSubnet)
	if _, err := sys.RunCmd(ctx, nil, nil, "/sbin/route", "-q", "-n", "add", "-inet", env.WGSubnet, "-interface", iface); err != nil {
		return failClean(fmt.Sprintf("错误：添加路由 %s -> %s 失败，已清理残留", env.WGSubnet, iface))
	}
	if _, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "setconf", iface, paths.WGConf()); err != nil {
		return failClean(fmt.Sprintf("错误：加载 %s 失败，已清理残留", paths.WGConf()))
	}

	outTag := "up"
	if relayMode {
		if _, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "set", iface, "peer", corePub, "endpoint", env.WGRelayEndpoint, "persistent-keepalive", "25"); err != nil {
			return failClean(fmt.Sprintf("错误：为接口 %s 配置中继端点失败，已清理残留", iface))
		}
		outTag = "up-relay"
	}

	fmt.Printf("%s created %s\n", outTag, iface)
	return 0
}
