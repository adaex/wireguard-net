package core

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/adaex/wireguard-net/internal/config"
	"github.com/adaex/wireguard-net/internal/sys"
)

// RunRegister 执行 core 侧唯一经 sudoers 放行的端点注册逻辑：
//   <alias> <global-ipv6> [port]  切公网 IPv6 直连
//   <alias> relay                 切预置 UDP 盲中继端点
//   <alias> clear                 清端点与保活
func RunRegister(paths config.Paths, args []string) int {
	if err := sys.VerifyRootOwnedExecutables(paths.WGBin); err != nil {
		fmt.Fprintf(os.Stderr, "错误：安全校验失败（%v）\n", err)
		return 1
	}

	if len(args) < 2 || len(args) > 3 {
		fmt.Fprintln(os.Stderr, "用法：wireguard-net-register <alias> <ipv6> [port] | <alias> relay | <alias> clear")
		return 2
	}

	alias := args[0]
	target := args[1]
	portStr := strconv.Itoa(config.DefaultEdgePort)
	if len(args) == 3 {
		portStr = args[2]
	}

	if !config.IsValidAlias(alias) {
		fmt.Fprintln(os.Stderr, "错误：非法 peer 别名")
		return 2
	}

	var endpoint, epLabel string
	switch {
	case target == "relay" && len(args) == 2:
		env, err := config.LoadEnv(paths.EnvFile())
		if err != nil || !config.IsValidIPv4Endpoint(env.WGRelayEndpoint) {
			fmt.Fprintf(os.Stderr, "错误：core 尚未在 %s 配置合法的 WG_RELAY_ENDPOINT\n", paths.EnvFile())
			return 1
		}
		endpoint = env.WGRelayEndpoint
		epLabel = "relay " + endpoint
	case target == "clear" && len(args) == 2:
		epLabel = "clear"
	default:
		if !config.IsGlobalIPv6(target) {
			fmt.Fprintln(os.Stderr, "错误：仅接受合法的全局公网 IPv6 地址（2000::/3）或固定关键字 relay / clear")
			return 2
		}
		if !config.IsValidPortStr(portStr) {
			fmt.Fprintln(os.Stderr, "错误：端口必须为 1-65535 的数字")
			return 2
		}
		endpoint = fmt.Sprintf("[%s]:%s", target, portStr)
		epLabel = endpoint
	}

	peer, err := config.LookupPeer(paths.PeersFile(), alias)
	if err != nil {
		if os.IsNotExist(err) {
			if _, statErr := os.Stat(paths.PeersFile()); statErr != nil {
				fmt.Fprintf(os.Stderr, "错误：缺少 %s\n", paths.PeersFile())
				return 1
			}
			fmt.Fprintf(os.Stderr, "错误：未登记的 peer 别名：%s\n", alias)
			return 2
		}
		fmt.Fprintf(os.Stderr, "错误：读取 %s 失败：%v\n", paths.PeersFile(), err)
		return 1
	}
	if !config.IsValidIPv4(peer.IP) || !config.IsValidPubKey(peer.PubKey) {
		fmt.Fprintf(os.Stderr, "错误：%s 中 %s 记录格式非法\n", paths.PeersFile(), alias)
		return 1
	}

	iface, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir)
	if !ok {
		fmt.Fprintf(os.Stderr, "错误：wireguard-net-core 未运行（缺少活跃接口或 socket：%s）\n", paths.NameFile())
		return 1
	}

	logEvent := func(format string, a ...any) {
		_ = sys.AppendLogLine(paths.CoreLog, "wireguard-net-register", 0644, format, a...)
	}

	// 临界区屏蔽断连信号，防止删完 peer 来不及重建
	signal.Ignore(syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Reset(syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)

	lock, err := sys.AcquireLock(paths.CoreLockFile(), 5*time.Second)
	if err != nil {
		logEvent("失败：%s -> %s (%s，获取状态锁超时)", alias, epLabel, iface)
		fmt.Fprintf(os.Stderr, "错误：获取状态锁超时（%s）\n", paths.CoreLockFile())
		return 1
	}
	defer lock.Release()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	epPath := filepath.Join(paths.EndpointsDir(), alias)
	if target == "clear" {
		if err := sys.ResetStaticPeer(ctx, paths.WGBin, iface, peer.PubKey, peer.IP); err != nil {
			logEvent("失败：%s -> %s (%s)", alias, epLabel, iface)
			fmt.Fprintf(os.Stderr, "错误：清理接口 %s 端点失败\n", iface)
			return 1
		}
		_ = os.Remove(epPath)
		logEvent("%s -> cleared (%s)", alias, iface)
		fmt.Printf("ok %s -> cleared (%s)\n", alias, iface)
		return 0
	}

	oldEP := ""
	if raw, err := os.ReadFile(epPath); err == nil {
		oldEP = strings.TrimSpace(string(raw))
	}

	setPeerEndpoint := func(callCtx context.Context, ep string) error {
		if _, err := sys.RunCmd(callCtx, nil, nil, paths.WGBin, "set", iface, "peer", peer.PubKey, "allowed-ips", peer.IP+"/32", "endpoint", ep); err != nil {
			return err
		}
		_, err := sys.RunCmd(callCtx, nil, nil, paths.WGBin, "set", iface, "peer", peer.PubKey, "persistent-keepalive", "25")
		return err
	}

	// 三步热重建单 peer（不影响其他 peer）：
	// 1. remove 清空旧会话密钥与 20 次握手超时计数
	// 2. 新建 peer 设 allowed-ips/endpoint 使 wireguard-go 完成 peer.Start()
	// 3. 单独设 persistent-keepalive 25，立即触发全新 Type 1 握手
	if _, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "set", iface, "peer", peer.PubKey, "remove"); err != nil {
		logEvent("失败：%s -> %s (%s，移除旧 peer 失败)", alias, epLabel, iface)
		fmt.Fprintf(os.Stderr, "错误：热更新接口 %s 端点失败\n", iface)
		return 1
	}
	if err := setPeerEndpoint(ctx, endpoint); err != nil {
		// 使用独立未过期上下文执行回滚，防止超时场景下 peer 从运行接口永久消失
		rbCtx, rbCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = sys.RunCmd(rbCtx, nil, nil, paths.WGBin, "set", iface, "peer", peer.PubKey, "remove")
		if oldEP == "" || setPeerEndpoint(rbCtx, oldEP) != nil {
			_ = sys.ResetStaticPeer(rbCtx, paths.WGBin, iface, peer.PubKey, peer.IP)
		}
		rbCancel()
		logEvent("失败：%s -> %s (%s，已回滚)", alias, epLabel, iface)
		fmt.Fprintf(os.Stderr, "错误：热更新接口 %s 端点失败\n", iface)
		return 1
	}

	if err := os.MkdirAll(paths.EndpointsDir(), 0700); err != nil {
		logEvent("失败：%s -> %s (%s，创建端点目录失败)", alias, epLabel, iface)
		return 1
	}
	now := time.Now()
	if oldEP != endpoint || os.Chtimes(epPath, now, now) != nil {
		if err := sys.WriteFileAtomic(epPath, []byte(endpoint+"\n"), 0600, -1, -1); err != nil {
			logEvent("失败：%s -> %s (%s，落盘端点失败)", alias, epLabel, iface)
			return 1
		}
	}

	logEvent("%s -> %s (%s)", alias, epLabel, iface)
	fmt.Printf("ok %s -> %s (%s)\n", alias, endpoint, iface)
	return 0
}
