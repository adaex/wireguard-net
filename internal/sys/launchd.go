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

// StopLaunchdService 卸载 launchd 服务并轮询等待完全退出（最多 10 秒）。
func StopLaunchdService(ctx context.Context, target string) error {
	if !LaunchdIsLoaded(ctx, target) {
		return nil
	}
	return BootoutLoaded(ctx, target)
}

// BootoutLoaded 对已知已加载的 launchd 目标执行 bootout 并轮询等待退出（避免重复 launchctl print）。
func BootoutLoaded(ctx context.Context, target string) error {
	_, _ = RunCmd(ctx, nil, nil, "/bin/launchctl", "bootout", target)
	for i := 0; i < 100; i++ {
		if !LaunchdIsLoaded(ctx, target) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !LaunchdIsLoaded(ctx, target) {
		return nil
	}
	return fmt.Errorf("等待 %s 卸载超时（10s）", target)
}

// BootstrapLaunchdService 带退避重试执行 launchctl bootstrap，应对卸载后短暂竞态。
func BootstrapLaunchdService(ctx context.Context, domain, plistPath string) error {
	var lastErr error
	var lastStderr string
	backoffs := []time.Duration{0, 300 * time.Millisecond, 600 * time.Millisecond}
	for _, wait := range backoffs {
		if wait > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		res, err := RunCmd(ctx, nil, nil, "/bin/launchctl", "bootstrap", domain, plistPath)
		if err == nil {
			return nil
		}
		lastErr = err
		lastStderr = strings.TrimSpace(res.Stderr)
	}
	return fmt.Errorf("launchctl bootstrap %s %s: %w (%s)", domain, plistPath, lastErr, lastStderr)
}

// ReloadLaunchdService 通过 bootout + bootstrap 重新加载 plist（绝不使用 kickstart -k，规避 macOS LWCR 签名崩溃）。
func ReloadLaunchdService(ctx context.Context, domain, label, plistPath string) error {
	if err := StopLaunchdService(ctx, domain+"/"+label); err != nil {
		return err
	}
	return BootstrapLaunchdService(ctx, domain, plistPath)
}

// ReloadLoadedLaunchdService 对已知已加载的 launchd 服务直接执行 bootout + bootstrap（免去重复 print 检查）。
func ReloadLoadedLaunchdService(ctx context.Context, domain, label, plistPath string) error {
	if err := BootoutLoaded(ctx, domain+"/"+label); err != nil {
		return err
	}
	return BootstrapLaunchdService(ctx, domain, plistPath)
}

// LaunchdPlistOptions 描述一个 LaunchDaemon / LaunchAgent plist 模板参数。
type LaunchdPlistOptions struct {
	Label       string
	Program     string
	LogPath     string // 原样写入 StandardOutPath / StandardErrorPath
	EnvPath     string // 可选：设置 EnvironmentVariables.PATH
	SessionType string // 可选：设置 LimitLoadToSessionType（如 Aqua）
}

// RenderLaunchdPlist 生成统一的 launchd plist XML。
func RenderLaunchdPlist(opts LaunchdPlistOptions) string {
	var extra strings.Builder
	if opts.EnvPath != "" {
		fmt.Fprintf(&extra, `    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>%s</string>
    </dict>
`, XMLEscape(opts.EnvPath))
	}
	if opts.SessionType != "" {
		fmt.Fprintf(&extra, `    <key>LimitLoadToSessionType</key>
    <string>%s</string>
`, XMLEscape(opts.SessionType))
	}
	logEsc := XMLEscape(opts.LogPath)
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
    </array>
%s    <key>ProcessType</key>
    <string>Standard</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardOutPath</key>
    <string>%s</string>
    <key>StandardErrorPath</key>
    <string>%s</string>
</dict>
</plist>
`, XMLEscape(opts.Label), XMLEscape(opts.Program), extra.String(), logEsc, logEsc)
}

// CodeSignAdHoc 使用固定 identifier 对 Mach-O 二进制执行 ad-hoc 签名，满足 macOS LWCR 稳定校验。
func CodeSignAdHoc(ctx context.Context, binPath, identifier string) error {
	res, err := RunCmd(ctx, nil, nil, "/usr/bin/codesign", "--force", "--sign", "-", "--identifier", identifier, binPath)
	if err != nil {
		return fmt.Errorf("codesign %s: %w (%s)", binPath, err, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// SendDesktopNotification 发送一条 macOS 系统通知（遵守 ctx 取消，最多等待 3 秒）。
func SendDesktopNotification(ctx context.Context, title, message string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	escape := func(s string) string {
		s = strings.ReplaceAll(s, `\`, `\\`)
		s = strings.ReplaceAll(s, `"`, `\"`)
		s = strings.ReplaceAll(s, "\r", " ")
		s = strings.ReplaceAll(s, "\n", " ")
		return s
	}
	script := fmt.Sprintf(`display notification "%s" with title "%s"`, escape(message), escape(title))
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	res, err := RunCmd(c, nil, nil, "/usr/bin/osascript", "-e", script)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if msg := strings.TrimSpace(res.Stderr); msg != "" {
			return fmt.Errorf("osascript: %w (%s)", err, msg)
		}
		return fmt.Errorf("osascript: %w", err)
	}
	return nil
}

// XMLEscape 转义 plist XML 特殊字符。
func XMLEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}
