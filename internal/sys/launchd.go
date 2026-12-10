package sys

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// LaunchdIsLoaded 检查指定 domain/label（如 system/local.wireguard-net-core 或 gui/501/local.wireguard-net-watcher）是否已加载。
func LaunchdIsLoaded(ctx context.Context, target string) bool {
	_, err := RunCmd(ctx, nil, nil, "/bin/launchctl", "print", target)
	return err == nil
}

// StopLaunchdService 卸载 launchd 服务并轮询等待完全退出（最多 4 秒）。
func StopLaunchdService(ctx context.Context, target string) {
	if !LaunchdIsLoaded(ctx, target) {
		return
	}
	_, _ = RunCmd(ctx, nil, nil, "/bin/launchctl", "bootout", target)
	for i := 0; i < 40; i++ {
		if !LaunchdIsLoaded(ctx, target) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// ReloadLaunchdService 通过 bootout + bootstrap 重新加载 plist（绝不使用 kickstart -k，规避 macOS LWCR 签名崩溃）。
func ReloadLaunchdService(ctx context.Context, domain, label, plistPath string) error {
	StopLaunchdService(ctx, domain+"/"+label)
	res, err := RunCmd(ctx, nil, nil, "/bin/launchctl", "bootstrap", domain, plistPath)
	if err != nil {
		return fmt.Errorf("launchctl bootstrap %s %s: %w (%s)", domain, plistPath, err, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// CodeSignAdHoc 使用固定 identifier 对 Mach-O 二进制执行 ad-hoc 签名，满足 macOS LWCR 稳定校验。
func CodeSignAdHoc(ctx context.Context, binPath, identifier string) error {
	res, err := RunCmd(ctx, nil, nil, "/usr/bin/codesign", "--force", "--sign", "-", "--identifier", identifier, binPath)
	if err != nil {
		return fmt.Errorf("codesign %s: %w (%s)", binPath, err, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// SendDesktopNotification 发送一条非阻塞 macOS 系统通知（失败静默忽略）。
func SendDesktopNotification(title, message string) {
	escape := func(s string) string {
		s = strings.ReplaceAll(s, `\`, `\\`)
		s = strings.ReplaceAll(s, `"`, `\"`)
		return s
	}
	script := fmt.Sprintf(`display notification "%s" with title "%s"`, escape(message), escape(title))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _ = RunCmd(ctx, nil, nil, "/usr/bin/osascript", "-e", script)
}

// XMLEscape 转义 plist XML 特殊字符。
func XMLEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}
