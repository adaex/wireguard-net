package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/adaex/wireguard-net/internal/config"
	"github.com/adaex/wireguard-net/internal/core"
	"github.com/adaex/wireguard-net/internal/edge"
	"github.com/adaex/wireguard-net/internal/install"
	"github.com/adaex/wireguard-net/internal/watcher"
)

// Version 在编译时经 -ldflags "-X main.Version=v6.12.x" 注入。
var Version = "dev"

func usage() {
	fmt.Print(`wireguard-net (wgn) — macOS 动态双栈 WireGuard 隧道与自愈守护

用法：
  wireguard-net up         启动 WireGuard 隧道并开启唤醒/换网自愈守护（优先 IPv6 直连，自动切盲中继）
  wireguard-net down       关闭 WireGuard 隧道、停止自愈守护并清理对端保活
  wireguard-net status     查看当前角色、隧道、模式、自愈守护、IPv6、SSH 路由与连通状态
  wireguard-net install    安装/配置/升级/配对/卸载系统服务（需 sudo）
  wireguard-net version    打印当前版本号
`)
}

func main() {
	paths := config.DefaultPaths()

	// 按 argv[0] 自动分发受管后台服务与 sudoers 提权入口（锁死最小权限边界）
	invoked := filepath.Base(os.Args[0])
	switch invoked {
	case "wireguard-net-core":
		os.Exit(core.Run(paths))
	case "wireguard-net-watcher":
		os.Exit(watcher.Run(paths))
	case "wireguard-net-register":
		os.Exit(core.RunRegister(paths, os.Args[1:]))
	case "wireguard-net-edge-ctl":
		os.Exit(edge.RunEdgeCtl(paths, os.Args[1:]))
	}

	args := os.Args[1:]
	if len(args) == 0 {
		usage()
		os.Exit(0)
	}

	switch args[0] {
	case "-h", "--help", "help":
		usage()
		os.Exit(0)
	case "version", "-v", "--version":
		fmt.Println(Version)
		os.Exit(0)
	case "install":
		os.Exit(install.Run(paths, args[1:]))
	case "_core":
		os.Exit(core.Run(paths))
	case "_watcher":
		os.Exit(watcher.Run(paths))
	case "_register":
		os.Exit(core.RunRegister(paths, args[1:]))
	case "_edge-ctl":
		os.Exit(edge.RunEdgeCtl(paths, args[1:]))
	case "up", "down":
		if len(args) > 1 {
			fmt.Fprintf(os.Stderr, "错误：多余参数：%v\n", args[1:])
			usage()
			os.Exit(2)
		}
		if config.DetectRole(paths) == "core" {
			fmt.Fprintf(os.Stderr, "错误：core 节点由系统级 LaunchDaemon %s 常驻管理，请勿手动执行 %s\n", config.CoreLabel, args[0])
			os.Exit(1)
		}
		if os.Geteuid() == 0 {
			fmt.Fprintf(os.Stderr, "错误：请以普通用户运行 wireguard-net %s（内部会按需调用 sudo），勿直接加 sudo\n", args[0])
			os.Exit(1)
		}
		ctx := context.Background()
		if args[0] == "up" {
			os.Exit(edge.CmdUp(ctx, paths, edge.UpOptions{Version: Version}))
		}
		os.Exit(edge.CmdDown(ctx, paths))
	case "status":
		if len(args) > 1 {
			fmt.Fprintf(os.Stderr, "错误：多余参数：%v\n", args[1:])
			usage()
			os.Exit(2)
		}
		ctx := context.Background()
		if config.DetectRole(paths) == "core" {
			os.Exit(edge.CmdStatusCore(ctx, paths))
		}
		os.Exit(edge.CmdStatusEdge(ctx, paths))
	default:
		fmt.Fprintf(os.Stderr, "错误：未知子命令 %q\n", args[0])
		usage()
		os.Exit(2)
	}
}
