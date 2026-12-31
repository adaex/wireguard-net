//go:build !darwin

package watcher

import (
	"fmt"
	"os"

	"github.com/adaex/wireguard-net/internal/config"
)

// Run 在非 macOS 平台上的占位实现（支持 Linux CI 编译与单元测试）。
func Run(_ config.Paths) int {
	fmt.Fprintln(os.Stderr, "错误：wireguard-net-watcher 仅支持 macOS")
	return 1
}
