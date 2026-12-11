package sys

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/adaex/wireguard-net/internal/config"
)

// DetectOutboundV6 通过无发包 UDP6 connect 向内核查询真实出站 IPv6 源地址（严格匹配 RFC 6724 选源）。
func DetectOutboundV6() string {
	conn, err := net.Dial("udp6", "[2400:3200::1]:53")
	if err != nil {
		return ""
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP == nil {
		return ""
	}
	return addr.IP.String()
}

// HasDefaultV4 检查当前是否存在 IPv4 默认路由。
func HasDefaultV4(ctx context.Context) bool {
	_, err := RunCmd(ctx, nil, nil, "/sbin/route", "-n", "get", "default")
	return err == nil
}

// DefaultV6Iface 检查是否存在 IPv6 默认路由，并返回出口网卡名（如 en0）。
func DefaultV6Iface(ctx context.Context) (iface string, ok bool) {
	res, err := RunCmd(ctx, nil, nil, "/sbin/route", "-n", "get", "-inet6", "default")
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "interface:") {
			rest := strings.TrimSpace(strings.TrimPrefix(t, "interface:"))
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				return fields[0], true
			}
		}
	}
	return "", true
}

// HasUsableV6 检查 IPv6 出口网卡是否存在非 tentative/duplicated/detached/deprecated 的非链路本地地址。
func HasUsableV6(ctx context.Context, iface string) bool {
	if iface == "" {
		var ok bool
		iface, ok = DefaultV6Iface(ctx)
		if !ok {
			return false
		}
		if iface == "" {
			return true
		}
	}
	res, err := RunCmd(ctx, nil, nil, "/sbin/ifconfig", iface, "inet6")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "inet6 ") {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) < 2 {
			continue
		}
		addr := strings.ToLower(fields[1])
		if strings.HasPrefix(addr, "fe80:") || addr == "::1" {
			continue
		}
		padded := " " + line + " "
		if strings.Contains(padded, " tentative ") ||
			strings.Contains(padded, " duplicated ") ||
			strings.Contains(padded, " detached ") ||
			strings.Contains(padded, " deprecated ") {
			continue
		}
		return true
	}
	return false
}

// PingCore 探活目标 IPv4；成功时返回 RTT（如 "5.12 ms"）与 true。
func PingCore(ctx context.Context, ip string, maxSecs int) (string, bool) {
	if maxSecs <= 0 {
		maxSecs = 5
	}
	res, err := RunCmd(ctx, nil, nil, "/sbin/ping", "-o", "-i", "0.2", "-t", strconv.Itoa(maxSecs), ip)
	if err != nil {
		return "", false
	}
	if idx := strings.Index(res.Stdout, "time="); idx >= 0 {
		rest := res.Stdout[idx+len("time="):]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[:nl]
		}
		return strings.TrimSpace(rest), true
	}
	return "ok", true
}

// ReadUtunName 从 wg0.name 读取并校验合法 utun 名。
func ReadUtunName(nameFile string) (string, error) {
	data, err := os.ReadFile(nameFile)
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(string(data))
	if !config.IsValidUtun(name) {
		return "", fmt.Errorf("非法接口名：%q", name)
	}
	return name, nil
}

// EnsureRunDirPerms 确保运行目录（/var/run/wireguard）为 0755 且 wg0.name 为 0644。
// wireguard-go 在目录缺失时会默认以 0700 创建该目录（os.MkdirAll 不会修正已有目录权限），
// 显式 Chmod 0755 可确保非 root 的 wgn status / watcher 读取 wg0.name 并检查 socket 存在性
// （UAPI *.sock 与 lock 文件自身保持 0600 root，不受目录 0755 影响）。
func EnsureRunDirPerms(runDir, nameFile string) error {
	if err := os.MkdirAll(runDir, 0755); err != nil {
		return err
	}
	if err := os.Chmod(runDir, 0755); err != nil {
		return err
	}
	if nameFile != "" {
		if _, err := os.Stat(nameFile); err == nil {
			if err := os.Chmod(nameFile, 0644); err != nil {
				return err
			}
		}
	}
	return nil
}

// ActiveUtun 返回当前运行且 UAPI socket 存在的 utun 名称。
func ActiveUtun(nameFile, runDir string) (string, bool) {
	iface, err := ReadUtunName(nameFile)
	if err != nil {
		return "", false
	}
	st, err := os.Stat(filepath.Join(runDir, iface+".sock"))
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return "", false
	}
	return iface, true
}

// TeardownUtun 删除 UAPI socket 等待 wireguard-go 退出释放端口，并清理 wg0.name。
func TeardownUtun(ctx context.Context, nameFile, runDir, iface string) {
	if !config.IsValidUtun(iface) {
		if name, err := ReadUtunName(nameFile); err == nil {
			iface = name
		}
	}
	if config.IsValidUtun(iface) {
		_ = os.Remove(filepath.Join(runDir, iface+".sock"))
		for i := 0; i < 20; i++ {
			if _, err := RunCmd(ctx, nil, nil, "/sbin/ifconfig", iface); err != nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	_ = os.Remove(nameFile)
}

// ResetStaticPeer 将指定 peer 重置为无端点、无保活的纯静态 peer（清旧会话与重传计数）。
func ResetStaticPeer(ctx context.Context, wgBin, iface, pubkey, peerIP string) error {
	if _, err := RunCmd(ctx, nil, nil, wgBin, "set", iface, "peer", pubkey, "remove"); err != nil {
		return err
	}
	_, err := RunCmd(ctx, nil, nil, wgBin, "set", iface, "peer", pubkey, "allowed-ips", peerIP+"/32")
	return err
}

// HasRecentHandshake 检查 `wg show <iface> latest-handshakes` 输出中目标公钥是否在 maxAge 秒内握手过。
func HasRecentHandshake(hsOut, targetPub string, now int64, maxAge int64) bool {
	for _, line := range strings.Split(hsOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != targetPub {
			continue
		}
		ts, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || ts <= 0 {
			return false
		}
		return now-ts < maxAge
	}
	return false
}
