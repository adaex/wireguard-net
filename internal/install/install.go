package install

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/adaex/wireguard-net/internal/config"
	"github.com/adaex/wireguard-net/internal/edge"
	"github.com/adaex/wireguard-net/internal/sys"
)

// Run 分发 sudo wireguard-net install <core|edge|add-peer|remove-peer|uninstall> 子命令。
func Run(paths config.Paths, args []string) int {
	if len(args) < 1 {
		printUsage()
		return 2
	}
	if args[0] == "-h" || args[0] == "--help" {
		printUsage()
		return 0
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "错误：请使用 sudo 运行 install 子命令（例如 sudo wgn install core|edge）")
		return 1
	}

	switch args[0] {
	case "core":
		return cmdCore(paths, args[1:])
	case "edge":
		return cmdEdge(paths, args[1:])
	case "add-peer":
		return cmdAddPeer(paths, args[1:])
	case "remove-peer":
		return cmdRemovePeer(paths, args[1:])
	case "uninstall":
		return cmdUninstall(paths, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "错误：未知 install 子命令 %q\n", args[0])
		printUsage()
		return 2
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `用法：
  sudo wireguard-net install core [选项]
    --relay-endpoint <ip:port|none>   UDP 盲中继端点
    --socks-port <port|none>          内网 SOCKS5（microsocks，仅绑定 WG IP）端口
    --idle-timeout <秒>               对端离线止损秒数（默认 3600，0 为关闭）
    --addr <cidr>                     core 虚拟 IPv4 CIDR（默认 172.31.250.1/24）
    --subnet <cidr>                   WireGuard 私网子网（默认 172.31.250.0/24）
    --mtu <数值>                      接口 MTU（默认 1280）
    --user <用户名>                   授权 sudoers 的非 root 用户名

  sudo wireguard-net install add-peer <alias> <ipv4> <pubkey>
  sudo wireguard-net install remove-peer <alias>

  sudo wireguard-net install edge [选项]
    首次初始化必填：
      --alias <名>                    本机 peer 别名
      --ip <ipv4[/prefix]>            本机虚拟 IPv4
      --core-pub <公钥>               core 公钥
      --signal-host <别名>            反向 SSH 所在中转机别名（原地升级可覆盖）
      --signal-port <port>            反向 SSH 端口（原地升级可覆盖）
    可选 / 原地升级可独立覆盖（传 none 清空可选项）：
      --subnet <cidr>                 WireGuard 私网子网（默认按 --ip 自动推导）
      --mtu <数值>                    接口 MTU（默认 1280）
      --core-ssh-host <别名>          写入 ~/.ssh/wireguard-net.conf 的 Host 别名（默认 wg-core）
      --core-wg-ip <ipv4>             core 虚拟 IPv4（默认 172.31.250.1）
      --core-user <用户名>            SSH 登录 core 的用户名
      --relay-endpoint <ip:port|none> UDP 盲中继端点
      --lan-v6-prefix <前缀|none>     内网 IPv6 前缀（命中时拦截退 3）
      --lan-notify-hint <文案|none>   命中内网前缀时的桌面通知文案
      --edge-addr-dir <相对目录|none> 注册成功后顺手清理 core 上对应目录/<alias>
      --user <用户名>                 授权 sudoers 与 watcher 的非 root 用户名

  sudo wireguard-net install uninstall [--purge] [--user <用户名>]
`)
}

// parseOptionFlags 解析 --flag <value> 参数表；返回 0 表示成功，2 表示参数错误。
func parseOptionFlags(args []string, handlers map[string]func(string) error) int {
	for i := 0; i < len(args); i++ {
		h, ok := handlers[args[i]]
		if !ok {
			fmt.Fprintf(os.Stderr, "错误：未知参数 %q\n", args[i])
			printUsage()
			return 2
		}
		if i+1 >= len(args) {
			printUsage()
			return 2
		}
		i++
		if err := h(args[i]); err != nil {
			fmt.Fprintf(os.Stderr, "错误：%v\n", err)
			return 2
		}
	}
	return 0
}

func optString(flagName string, clearable bool, valid func(string) bool, apply func(string)) func(string) error {
	return func(v string) error {
		if clearable && v == "none" {
			apply("")
			return nil
		}
		if valid != nil && !valid(v) {
			return fmt.Errorf("非法 %s %q", flagName, v)
		}
		apply(v)
		return nil
	}
}

func optMTU(apply func(int)) func(string) error {
	return func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || !config.IsValidMTU(n) {
			return fmt.Errorf("非法 --mtu %q", v)
		}
		apply(n)
		return nil
	}
}

func checkUpstreamDeps() (wgSrc, wggoSrc string, err error) {
	wgSrc = config.FindUpstreamWGBin()
	wggoSrc = config.FindUpstreamWGGOBin()
	for _, bin := range []string{wgSrc, wggoSrc} {
		if !config.IsExecutableFile(bin) {
			return "", "", fmt.Errorf("缺少 wireguard-tools（未找到 %s），请先运行：brew install wireguard-tools", bin)
		}
	}
	return wgSrc, wggoSrc, nil
}

func checkManagedWG(paths config.Paths) error {
	if err := sys.VerifyRootOwnedExecutable(paths.WGBin); err != nil {
		return fmt.Errorf("缺少受管 wg 二进制（%v），请先运行：sudo wgn install core", err)
	}
	return nil
}

// installManagedBinary 将源可执行文件复制到 root:wheel 0755 的目标路径并执行固定 identifier 签名后原子替换。
func installManagedBinary(ctx context.Context, srcPath, dstPath, signID string) error {
	if resolved, err := filepath.EvalSymlinks(srcPath); err == nil {
		srcPath = resolved
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
		return fmt.Errorf("创建 %s 失败：%w", filepath.Dir(dstPath), err)
	}
	_ = os.Chown(filepath.Dir(dstPath), 0, 0)
	_ = os.Chmod(filepath.Dir(dstPath), 0755)

	src, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("打开源二进制失败（%s）：%w", srcPath, err)
	}
	defer src.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dstPath), "."+filepath.Base(dstPath)+".tmp.*")
	if err != nil {
		return fmt.Errorf("创建临时文件失败：%w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, src); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("复制二进制失败（%s）：%w", srcPath, err)
	}
	if err := tmp.Chmod(0755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chown(tmpPath, 0, 0); err != nil {
		return err
	}
	// 固定 identifier 签名，彻底规避 macOS LWCR 每次升级触发 OS_REASON_CODESIGNING 崩溃
	if err := sys.CodeSignAdHoc(ctx, tmpPath, signID); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	if err := sys.VerifyRootOwnedExecutable(dstPath); err != nil {
		return fmt.Errorf("受管二进制权限校验未通过（请检查 %s 及上级目录属主须为 root 且禁止组/其他用户写）：%w", dstPath, err)
	}
	return nil
}

func fileSHA256(path string) ([32]byte, bool) {
	f, err := os.Open(path)
	if err != nil {
		return [32]byte{}, false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [32]byte{}, false
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, true
}

// installManagedWGBins 将上游 wg / wireguard-go（优先随包修复版）复制为 root:wheel 0755 受管副本并签名，
// 防止特权入口执行普通用户可写的 Homebrew 路径二进制导致本地提权。
func installManagedWGBins(ctx context.Context, wgSrc, wggoSrc string) error {
	if err := installManagedBinary(ctx, wgSrc, config.ManagedWGBin, config.WGCodeSignID); err != nil {
		return fmt.Errorf("安装受管 wg 失败：%w", err)
	}
	if err := installManagedBinary(ctx, wggoSrc, config.ManagedWGGOBin, config.WGGOCodeSignID); err != nil {
		return fmt.Errorf("安装受管 wireguard-go 失败：%w", err)
	}
	return nil
}

// installSelfBinary 安装受管 wireguard-net 主二进制并为指定角色名原子创建硬链接。
func installSelfBinary(ctx context.Context, links []string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("获取当前可执行文件路径失败：%w", err)
	}
	if err := installManagedBinary(ctx, exe, config.InstalledBin, config.CodeSignID); err != nil {
		return err
	}
	for _, name := range links {
		dst := filepath.Join(config.LibexecDir, name)
		tmpLink := filepath.Join(config.LibexecDir, fmt.Sprintf(".%s.link.%d", name, os.Getpid()))
		_ = os.Remove(tmpLink)
		if err := os.Link(config.InstalledBin, tmpLink); err != nil {
			return fmt.Errorf("创建硬链接 %s 失败：%w", name, err)
		}
		if err := os.Rename(tmpLink, dst); err != nil {
			_ = os.Remove(tmpLink)
			return fmt.Errorf("原子替换 %s 失败：%w", dst, err)
		}
	}
	return nil
}

func resolveTargetUser(userArg string) (string, int, int, string, error) {
	u := userArg
	if u == "" {
		u = os.Getenv("SUDO_USER")
	}
	if u == "" || u == "root" {
		return "", 0, 0, "", fmt.Errorf("无法确定目标非 root 用户名，请显式传入 --user <username>")
	}
	if !config.IsSafeIdent(u) {
		return "", 0, 0, "", fmt.Errorf("非法用户名：%q", u)
	}
	uid, gid, home, err := sys.LookupUserUIDHome(u)
	if err != nil {
		return "", 0, 0, "", fmt.Errorf("用户不存在：%s（%v）", u, err)
	}
	return u, uid, gid, home, nil
}

func installSudoers(ctx context.Context, content string) error {
	sudoersDir := filepath.Dir(config.SudoersPath)
	if err := os.MkdirAll(sudoersDir, 0755); err != nil {
		return err
	}
	// 临时文件建在 /etc/sudoers.d 同目录且带点号前缀（sudoers 忽略含 "." 文件），避免跨卷 Rename 触发 EXDEV
	tmp, err := os.CreateTemp(sudoersDir, ".wireguard-net.tmp.*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0440); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chown(tmpPath, 0, 0); err != nil {
		return err
	}
	if res, err := sys.RunCmd(ctx, nil, nil, "/usr/sbin/visudo", "-cf", tmpPath); err != nil {
		return fmt.Errorf("visudo 校验失败：%v (%s)", err, strings.TrimSpace(res.Stderr))
	}
	if err := os.Rename(tmpPath, config.SudoersPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ensureKeypair(ctx context.Context, paths config.Paths) (priv string, pub string, err error) {
	if st, err := os.Stat(paths.PrivKeyFile()); err != nil || st.Size() == 0 {
		res, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "genkey")
		if err != nil {
			return "", "", fmt.Errorf("生成私钥失败：%w", err)
		}
		priv = strings.TrimSpace(res.Stdout)
		if err := sys.WriteFileAtomic(paths.PrivKeyFile(), []byte(priv+"\n"), 0600, 0, 0); err != nil {
			return "", "", err
		}
		_ = os.Remove(paths.PubKeyFile())
	} else {
		raw, err := os.ReadFile(paths.PrivKeyFile())
		if err != nil {
			return "", "", err
		}
		priv = strings.TrimSpace(string(raw))
	}

	if st, err := os.Stat(paths.PubKeyFile()); err != nil || st.Size() == 0 {
		res, err := sys.RunCmd(ctx, nil, strings.NewReader(priv+"\n"), paths.WGBin, "pubkey")
		if err != nil {
			return "", "", fmt.Errorf("派生公钥失败：%w", err)
		}
		pub = strings.TrimSpace(res.Stdout)
		if err := sys.WriteFileAtomic(paths.PubKeyFile(), []byte(pub+"\n"), 0644, 0, 0); err != nil {
			return "", "", err
		}
	} else {
		raw, err := os.ReadFile(paths.PubKeyFile())
		if err != nil {
			return "", "", err
		}
		pub = strings.TrimSpace(string(raw))
	}
	return priv, pub, nil
}

// RenderCoreWGConf 生成 core 侧 wg0.conf（withEndpoints=false 用于静态落盘，true 用于 syncconf 热同步）。
func RenderCoreWGConf(paths config.Paths, withEndpoints bool) (string, error) {
	rawPriv, err := os.ReadFile(paths.PrivKeyFile())
	if err != nil {
		return "", err
	}
	priv := strings.TrimSpace(string(rawPriv))
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n", priv)

	peers, err := config.LoadPeers(paths.PeersFile())
	if err == nil {
		for _, p := range peers {
			fmt.Fprintf(&b, "\n# %s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", p.Alias, p.PubKey, p.IP)
			if withEndpoints {
				if rawEP, err := os.ReadFile(filepath.Join(paths.EndpointsDir(), p.Alias)); err == nil {
					if ep := strings.TrimSpace(string(rawEP)); ep != "" {
						fmt.Fprintf(&b, "Endpoint = %s\nPersistentKeepalive = 25\n", ep)
					}
				}
			}
		}
	}
	return b.String(), nil
}

// RenderEdgeWGConf 生成 edge 侧 wg0.conf（首次初始化与升级变更统一复用）。
func RenderEdgeWGConf(priv string, listenPort int, corePub, coreWGIP string) string {
	if listenPort <= 0 {
		listenPort = config.DefaultEdgePort
	}
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
ListenPort = %d

[Peer]
PublicKey = %s
AllowedIPs = %s/32
`, priv, listenPort, corePub, coreWGIP)
}

func rewriteEdgeWGConf(paths config.Paths, env *config.Env) error {
	corePub, err := config.ReadWGConfValue(paths.WGConf(), "PublicKey")
	if err != nil {
		return err
	}
	var priv string
	if rawPriv, err := os.ReadFile(paths.PrivKeyFile()); err == nil && strings.TrimSpace(string(rawPriv)) != "" {
		priv = strings.TrimSpace(string(rawPriv))
	} else if priv, err = config.ReadWGConfValue(paths.WGConf(), "PrivateKey"); err != nil {
		return err
	}
	uid, gid := -1, -1
	if os.Geteuid() == 0 {
		uid, gid = 0, 0
	}
	conf := RenderEdgeWGConf(priv, env.EdgeListenPort, corePub, env.CoreWGIP)
	return sys.WriteFileAtomic(paths.WGConf(), []byte(conf), 0600, uid, gid)
}

func renderCorePlist(coreBin, logPath string) string {
	return sys.RenderLaunchdPlist(sys.LaunchdPlistOptions{
		Label:   config.CoreLabel,
		Program: coreBin,
		LogPath: config.LaunchdLogPath(logPath),
	})
}

func syncCoreLiveLocked(ctx context.Context, paths config.Paths) error {
	iface, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir)
	if !ok {
		return nil
	}

	conf, err := RenderCoreWGConf(paths, true)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(paths.ConfDir, ".wg0.sync.tmp.*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	_ = tmp.Chmod(0600)
	if _, err := tmp.WriteString(conf); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Close()

	if res, err := sys.RunCmd(ctx, nil, nil, paths.WGBin, "syncconf", iface, tmpPath); err != nil {
		return fmt.Errorf("wg syncconf 失败：%w (%s)", err, strings.TrimSpace(res.Stderr))
	}
	fmt.Printf("✓ 已热同步到运行中的接口：%s（现有连接不中断）\n", iface)
	return nil
}

func withCoreLock(paths config.Paths, fn func() int) int {
	lock, err := sys.AcquireLock(paths.CoreLockFile(), 5*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：获取状态锁超时（%s）：%v\n", paths.CoreLockFile(), err)
		return 1
	}
	defer lock.Release()
	return fn()
}

func writePeersAndSyncLocked(paths config.Paths, next []config.Peer, doneMsg string) int {
	if err := sys.WriteFileAtomic(paths.PeersFile(), []byte(config.FormatPeers(next)), 0600, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "错误：写入 %s 失败：%v\n", paths.PeersFile(), err)
		return 1
	}
	wgConf, err := RenderCoreWGConf(paths, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：生成 wg0.conf 失败：%v\n", err)
		return 1
	}
	if err := sys.WriteFileAtomic(paths.WGConf(), []byte(wgConf), 0600, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "错误：写入 %s 失败：%v\n", paths.WGConf(), err)
		return 1
	}

	fmt.Println(doneMsg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := syncCoreLiveLocked(ctx, paths); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}
	return 0
}

func cmdCore(paths config.Paths, args []string) int {
	wgSrc, wggoSrc, err := checkUpstreamDeps()
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}

	var (
		overrides []func(*config.Env)
		addrVal   string
		subnetSet bool
		userArg   string
	)
	rc := parseOptionFlags(args, map[string]func(string) error{
		"--relay-endpoint": optString("--relay-endpoint", true, config.IsValidIPv4Endpoint, func(v string) {
			overrides = append(overrides, func(e *config.Env) { e.WGRelayEndpoint = v })
		}),
		"--socks-port": func(v string) error {
			if v == "none" || v == "0" {
				overrides = append(overrides, func(e *config.Env) { e.SocksPort = 0 })
				return nil
			}
			p, err := strconv.Atoi(v)
			if err != nil || !config.IsValidPort(p) {
				return fmt.Errorf("非法 --socks-port %q", v)
			}
			overrides = append(overrides, func(e *config.Env) { e.SocksPort = p })
			return nil
		},
		"--idle-timeout": func(v string) error {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return fmt.Errorf("非法 --idle-timeout %q", v)
			}
			overrides = append(overrides, func(e *config.Env) { e.IdleTimeout = n })
			return nil
		},
		"--addr": optString("--addr", false, config.IsValidCIDR4, func(v string) {
			addrVal = v
			overrides = append(overrides, func(e *config.Env) { e.WGAddr = v })
		}),
		"--subnet": optString("--subnet", false, config.IsValidCIDR4, func(v string) {
			subnetSet = true
			overrides = append(overrides, func(e *config.Env) { e.WGSubnet = v })
		}),
		"--mtu":  optMTU(func(n int) { overrides = append(overrides, func(e *config.Env) { e.WGMTU = n }) }),
		"--user": func(v string) error { userArg = v; return nil },
	})
	if rc != 0 {
		return rc
	}

	if config.DetectRole(paths) == "edge" {
		fmt.Fprintln(os.Stderr, "错误：当前节点已初始化为 edge，请勿运行 install core")
		return 1
	}

	targetUser, _, _, _, err := resolveTargetUser(userArg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := os.MkdirAll(paths.ConfDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}
	if err := os.MkdirAll(paths.EndpointsDir(), 0700); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}
	if err := installSelfBinary(ctx, []string{"wireguard-net-core", "wireguard-net-register"}); err != nil {
		fmt.Fprintf(os.Stderr, "错误：安装二进制失败：%v\n", err)
		return 1
	}
	if err := installManagedWGBins(ctx, wgSrc, wggoSrc); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}

	sudoers := fmt.Sprintf("# 仅放行 wireguard-net core 端点注册入口（内置严格白名单校验）\n%s ALL=(root) NOPASSWD: NOSETENV: %s\n", targetUser, config.RegisterBin)
	if err := installSudoers(ctx, sudoers); err != nil {
		fmt.Fprintf(os.Stderr, "错误：写入 sudoers 失败：%v\n", err)
		return 1
	}

	plist := renderCorePlist(config.CoreBin, paths.CoreLog)
	if err := sys.WriteFileAtomic(paths.CorePlist, []byte(plist), 0644, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "错误：写入 LaunchDaemon plist 失败：%v\n", err)
		return 1
	}

	_, corePub, err := ensureKeypair(ctx, paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}

	env, err := config.LoadEnv(paths.EnvFile())
	if err != nil {
		env = &config.Env{IdleTimeout: config.DefaultIdleTimeout}
	}
	env.Role = "core"
	if env.WGAddr == "" {
		env.WGAddr = config.DefaultCoreIP + "/24"
	}
	if env.WGSubnet == "" {
		env.WGSubnet = config.DefaultSubnet
	}
	if env.WGMTU <= 0 {
		env.WGMTU = config.DefaultMTU
	}
	for _, apply := range overrides {
		apply(env)
	}
	if addrVal != "" && !subnetSet {
		if derived, err := config.SubnetFromCIDR4(addrVal); err == nil {
			env.WGSubnet = derived
		}
	}
	if env.SocksPort > 0 {
		socksSrc := config.FindMicrosocks(env.SocksBin)
		if socksSrc == "" || !config.IsExecutableFile(socksSrc) {
			fmt.Fprintln(os.Stderr, "错误：已启用 --socks-port 但未找到 microsocks，请先运行：brew install microsocks")
			return 1
		}
		if err := installManagedBinary(ctx, socksSrc, config.ManagedMicrosocksBin, config.MicrosocksCodeSignID); err != nil {
			fmt.Fprintf(os.Stderr, "错误：安装受管 microsocks 失败：%v\n", err)
			return 1
		}
	}

	if err := sys.WriteFileAtomic(paths.EnvFile(), []byte(config.FormatEnv(env)), 0644, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "错误：写入 %s 失败：%v\n", paths.EnvFile(), err)
		return 1
	}
	if _, err := os.Stat(paths.PeersFile()); os.IsNotExist(err) {
		if err := sys.WriteFileAtomic(paths.PeersFile(), []byte(config.FormatPeers(nil)), 0600, 0, 0); err != nil {
			fmt.Fprintf(os.Stderr, "错误：初始化 %s 失败：%v\n", paths.PeersFile(), err)
			return 1
		}
	}

	wgConf, err := RenderCoreWGConf(paths, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：生成 wg0.conf 失败：%v\n", err)
		return 1
	}
	if err := sys.WriteFileAtomic(paths.WGConf(), []byte(wgConf), 0600, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "错误：写入 %s 失败：%v\n", paths.WGConf(), err)
		return 1
	}

	// 屏蔽 SIGHUP，防止经现有 WireGuard SSH 远程升级时在停服务瞬间中断导致来不及 bootstrap
	signal.Ignore(syscall.SIGHUP)
	defer signal.Reset(syscall.SIGHUP)

	if err := sys.ReloadLaunchdService(ctx, "system", config.CoreLabel, paths.CorePlist); err != nil {
		fmt.Fprintf(os.Stderr, "错误：加载 system/%s 失败：%v\n", config.CoreLabel, err)
		return 1
	}

	fmt.Printf("✓ core 安装完成并已启动 system/%s\n", config.CoreLabel)
	fmt.Printf("core 公钥：%s\n", corePub)
	fmt.Printf("在 edge 节点初始化时执行（需附带信令参数）：\n  sudo wgn install edge --alias <别名> --ip <虚拟IP> --core-pub '%s' --signal-host <中转机> --signal-port <反连端口>\n", corePub)
	return 0
}

func cmdAddPeer(paths config.Paths, args []string) int {
	if err := checkManagedWG(paths); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}
	if len(args) != 3 {
		printUsage()
		return 2
	}
	alias, peerIP, peerPub := args[0], args[1], args[2]
	if !config.IsValidAlias(alias) {
		fmt.Fprintf(os.Stderr, "错误：非法别名 %q\n", alias)
		return 2
	}
	if !config.IsValidIPv4(peerIP) {
		fmt.Fprintf(os.Stderr, "错误：非法 IPv4 地址 %q\n", peerIP)
		return 2
	}
	if !config.IsValidPubKey(peerPub) {
		fmt.Fprintln(os.Stderr, "错误：公钥格式非法（应为 44 字符 base64 且末位为 =）")
		return 2
	}
	if config.DetectRole(paths) == "edge" {
		fmt.Fprintln(os.Stderr, "错误：当前节点为 edge，不能执行 add-peer（请在 core 节点运行）")
		return 1
	}
	if _, err := os.Stat(paths.PrivKeyFile()); err != nil {
		fmt.Fprintln(os.Stderr, "错误：当前机器尚未初始化为 core，请先运行 sudo wgn install core")
		return 1
	}
	if env, err := config.LoadEnv(paths.EnvFile()); err == nil && env.LocalIP() == peerIP {
		fmt.Fprintf(os.Stderr, "错误：IP %s 为 core 自身地址，不能分配给 peer\n", peerIP)
		return 2
	}
	if rawPub, err := os.ReadFile(paths.PubKeyFile()); err == nil && strings.TrimSpace(string(rawPub)) == peerPub {
		fmt.Fprintln(os.Stderr, "错误：peer 公钥不能与 core 自身公钥相同")
		return 2
	}

	return withCoreLock(paths, func() int {
		peers, err := config.LoadPeers(paths.PeersFile())
		if err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "错误：读取 %s 失败：%v\n", paths.PeersFile(), err)
			return 1
		}
		var next []config.Peer
		for _, p := range peers {
			if p.Alias == alias {
				continue
			}
			if p.IP == peerIP {
				fmt.Fprintf(os.Stderr, "错误：IP %s 已被 peer '%s' 占用\n", peerIP, p.Alias)
				return 2
			}
			if p.PubKey == peerPub {
				fmt.Fprintf(os.Stderr, "错误：公钥已被 peer '%s' 使用\n", p.Alias)
				return 2
			}
			next = append(next, p)
		}
		next = append(next, config.Peer{Alias: alias, IP: peerIP, PubKey: peerPub})
		return writePeersAndSyncLocked(paths, next, fmt.Sprintf("✓ 已登记 peer：%s (%s)", alias, peerIP))
	})
}

func cmdRemovePeer(paths config.Paths, args []string) int {
	if err := checkManagedWG(paths); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}
	if len(args) != 1 {
		printUsage()
		return 2
	}
	alias := args[0]
	if !config.IsValidAlias(alias) {
		fmt.Fprintf(os.Stderr, "错误：非法别名 %q\n", alias)
		return 2
	}
	if config.DetectRole(paths) == "edge" {
		fmt.Fprintln(os.Stderr, "错误：当前节点为 edge，不能执行 remove-peer")
		return 1
	}

	return withCoreLock(paths, func() int {
		peers, err := config.LoadPeers(paths.PeersFile())
		if err != nil {
			fmt.Fprintf(os.Stderr, "错误：读取 %s 失败：%v\n", paths.PeersFile(), err)
			return 1
		}
		var next []config.Peer
		for _, p := range peers {
			if p.Alias != alias {
				next = append(next, p)
			}
		}
		_ = os.Remove(filepath.Join(paths.EndpointsDir(), alias))
		return writePeersAndSyncLocked(paths, next, fmt.Sprintf("✓ 已移除 peer：%s", alias))
	})
}

type edgeFlags struct {
	alias       string
	edgeIP      string
	corePub     string
	coreWGIPSet bool
	userArg     string
	overrides   []func(*config.Env)
}

func parseEdgeFlags(args []string) (edgeFlags, int) {
	var f edgeFlags
	rc := parseOptionFlags(args, map[string]func(string) error{
		"--alias":    func(v string) error { f.alias = v; return nil },
		"--ip":       func(v string) error { f.edgeIP = v; return nil },
		"--core-pub": func(v string) error { f.corePub = v; return nil },
		"--subnet": optString("--subnet", false, config.IsValidCIDR4, func(v string) {
			f.overrides = append(f.overrides, func(e *config.Env) { e.WGSubnet = v })
		}),
		"--mtu": optMTU(func(n int) {
			f.overrides = append(f.overrides, func(e *config.Env) { e.WGMTU = n })
		}),
		"--core-ssh-host": optString("--core-ssh-host", false, config.IsSafeIdent, func(v string) {
			f.overrides = append(f.overrides, func(e *config.Env) { e.CoreSSHHost = v })
		}),
		"--core-wg-ip": optString("--core-wg-ip", false, config.IsValidIPv4, func(v string) {
			f.coreWGIPSet = true
			f.overrides = append(f.overrides, func(e *config.Env) { e.CoreWGIP = v })
		}),
		"--core-user": optString("--core-user", true, config.IsSafeIdent, func(v string) {
			f.overrides = append(f.overrides, func(e *config.Env) { e.CoreUser = v })
		}),
		"--signal-host": func(v string) error {
			if err := config.ValidateSignalHost(v); err != nil {
				return fmt.Errorf("--signal-host 无效：%w", err)
			}
			f.overrides = append(f.overrides, func(e *config.Env) { e.SignalHost = v })
			return nil
		},
		"--signal-port": optString("--signal-port", false, config.IsValidPortStr, func(v string) {
			f.overrides = append(f.overrides, func(e *config.Env) { e.SignalPort = v })
		}),
		"--relay-endpoint": optString("--relay-endpoint", true, config.IsValidIPv4Endpoint, func(v string) {
			f.overrides = append(f.overrides, func(e *config.Env) { e.WGRelayEndpoint = v })
		}),
		"--lan-v6-prefix": optString("--lan-v6-prefix", true, config.IsValidLANV6Prefixes, func(v string) {
			f.overrides = append(f.overrides, func(e *config.Env) { e.LANV6Prefix = v })
		}),
		"--lan-notify-hint": optString("--lan-notify-hint", true, nil, func(v string) {
			f.overrides = append(f.overrides, func(e *config.Env) { e.LANNotifyHint = v })
		}),
		"--edge-addr-dir": optString("--edge-addr-dir", true, config.IsValidRelDir, func(v string) {
			f.overrides = append(f.overrides, func(e *config.Env) { e.EdgeAddrDir = v })
		}),
		"--user": func(v string) error { f.userArg = v; return nil },
	})
	return f, rc
}

func cmdEdge(paths config.Paths, args []string) int {
	wgSrc, wggoSrc, err := checkUpstreamDeps()
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}

	flags, rc := parseEdgeFlags(args)
	if rc != 0 {
		return rc
	}
	alias, edgeIP, corePub := flags.alias, flags.edgeIP, flags.corePub
	coreWGIPSet, userArg, overrides := flags.coreWGIPSet, flags.userArg, flags.overrides

	if config.DetectRole(paths) == "core" {
		fmt.Fprintln(os.Stderr, "错误：检测到 core 配置，请勿在 core 节点运行 install edge")
		return 1
	}

	targetUser, uid, gid, userHome, err := resolveTargetUser(userArg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	applyOverrides := func(env *config.Env) {
		for _, fn := range overrides {
			fn(env)
		}
	}

	installEdgeCommon := func() error {
		if err := os.MkdirAll(paths.ConfDir, 0755); err != nil {
			return err
		}
		_ = sys.EnsureRunDirPerms(paths.RunDir, paths.NameFile())
		if err := installSelfBinary(ctx, []string{"wireguard-net-watcher", "wireguard-net-edge-ctl"}); err != nil {
			return err
		}
		if err := installManagedWGBins(ctx, wgSrc, wggoSrc); err != nil {
			return err
		}
		sudoers := fmt.Sprintf("# 仅放行 edge 侧四个固定字面量动作，不接收外部参数\n%s ALL=(root) NOPASSWD: NOSETENV: %s up, %s up-relay, %s down, %s status\n",
			targetUser, config.EdgeCtlBin, config.EdgeCtlBin, config.EdgeCtlBin, config.EdgeCtlBin)
		return installSudoers(ctx, sudoers)
	}

	reloadWatcherIfLoaded := func() {
		domain := fmt.Sprintf("gui/%d", uid)
		target := domain + "/" + config.WatcherLabel
		if !sys.LaunchdIsLoaded(ctx, target) {
			return
		}
		plistPath := filepath.Join(userHome, "Library", "LaunchAgents", config.WatcherLabel+".plist")
		logPath := filepath.Join(userHome, "Library", "Logs", "wireguard-net-watcher.log")
		content := edge.RenderWatcherPlist(config.WatcherBin, logPath)
		_ = os.MkdirAll(filepath.Dir(plistPath), 0755)
		_ = os.MkdirAll(filepath.Dir(logPath), 0755)
		_ = sys.WriteFileAtomic(plistPath, []byte(content), 0644, uid, gid)
		// 使用 bootout + bootstrap 替代 kickstart -k，彻底避免 macOS LWCR 签名失效 SIGKILL
		if err := sys.ReloadLoadedLaunchdService(ctx, domain, config.WatcherLabel, plistPath); err != nil {
			fmt.Fprintf(os.Stderr, "警告：平滑重载 %s 失败：%v（可重新运行 wgn up）\n", target, err)
		}
	}

	// 纯升级模式（未传初始化三元组）
	if alias == "" && edgeIP == "" && corePub == "" {
		if _, err := os.Stat(paths.WGConf()); err != nil {
			fmt.Fprintln(os.Stderr, "错误：首次初始化 edge 需提供 --alias <名> --ip <虚拟IP> --core-pub <core公钥> --signal-host <中转机> --signal-port <反连端口>")
			return 2
		}
		env, err := config.LoadEnv(paths.EnvFile())
		if err != nil || env.EdgeAlias == "" || env.WGAddr == "" {
			fmt.Fprintf(os.Stderr, "错误：%s 缺少 EDGE_ALIAS 或 WG_ADDR，请使用完整参数初始化\n", paths.EnvFile())
			return 2
		}
		env.Role = "edge"
		if env.CoreUser == "" {
			env.CoreUser = targetUser
		}
		applyOverrides(env)
		if err := env.ValidateEdge(); err != nil {
			fmt.Fprintf(os.Stderr, "错误：升级后 edge 配置无效：%v\n", err)
			return 2
		}
		prevWGGOHash, hadPrevWGGO := fileSHA256(config.ManagedWGGOBin)
		if err := installEdgeCommon(); err != nil {
			fmt.Fprintf(os.Stderr, "错误：%v\n", err)
			return 1
		}
		newWGGOHash, hasNewWGGO := fileSHA256(config.ManagedWGGOBin)
		if coreWGIPSet {
			if err := rewriteEdgeWGConf(paths, env); err != nil {
				fmt.Fprintf(os.Stderr, "错误：同步更新 %s 失败：%v\n", paths.WGConf(), err)
				return 1
			}
		}
		if err := sys.WriteFileAtomic(paths.EnvFile(), []byte(config.FormatEnv(env)), 0644, 0, 0); err != nil {
			fmt.Fprintf(os.Stderr, "错误：写入 %s 失败：%v\n", paths.EnvFile(), err)
			return 1
		}
		reloadWatcherIfLoaded()
		if coreWGIPSet {
			fmt.Println("✓ edge 二进制、sudoers、env 与 wg0.conf 已更新（保留现有密钥）")
		} else {
			fmt.Println("✓ edge 二进制、sudoers 与配置已更新（保留现有密钥与 wg0.conf）")
		}
		if hadPrevWGGO && hasNewWGGO && prevWGGOHash != newWGGOHash {
			if _, active := sys.ActiveUtun(paths.NameFile(), paths.RunDir); active {
				fmt.Println("提示：受管 wireguard-go 已更新，当前运行中的隧道仍沿用旧进程；如需立即切换请执行 wgn down && wgn up")
			}
		}
		return 0
	}

	// 首次初始化模式
	if alias == "" || edgeIP == "" || corePub == "" {
		fmt.Fprintln(os.Stderr, "错误：首次初始化 edge 需同时提供 --alias、--ip、--core-pub、--signal-host、--signal-port")
		return 2
	}
	if !config.IsValidAlias(alias) {
		fmt.Fprintf(os.Stderr, "错误：非法别名 %q\n", alias)
		return 2
	}
	if !config.IsValidPubKey(corePub) {
		fmt.Fprintln(os.Stderr, "错误：--core-pub 格式非法")
		return 2
	}

	ipOnly := edgeIP
	cidr := edgeIP + "/24"
	if strings.Contains(edgeIP, "/") {
		if !config.IsValidCIDR4(edgeIP) {
			fmt.Fprintf(os.Stderr, "错误：非法 CIDR %q\n", edgeIP)
			return 2
		}
		ipOnly = edgeIP[:strings.IndexByte(edgeIP, '/')]
		cidr = edgeIP
	} else if !config.IsValidIPv4(edgeIP) {
		fmt.Fprintf(os.Stderr, "错误：非法 IPv4 %q\n", edgeIP)
		return 2
	}

	derivedSubnet, err := config.SubnetFromCIDR4(cidr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 2
	}

	env := &config.Env{
		Role:           "edge",
		EdgeAlias:      alias,
		WGAddr:         cidr,
		WGSubnet:       derivedSubnet,
		WGMTU:          config.DefaultMTU,
		CoreWGIP:       config.DefaultCoreIP,
		CoreSSHHost:    config.DefaultCoreSSHHost,
		CoreUser:       targetUser,
		EdgeListenPort: config.DefaultEdgePort,
	}
	applyOverrides(env)
	if err := env.ValidateEdge(); err != nil {
		fmt.Fprintf(os.Stderr, "错误：edge 配置无效：%v\n", err)
		return 2
	}

	if err := installEdgeCommon(); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}

	edgePriv, edgePub, err := ensureKeypair(ctx, paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}
	if corePub == edgePub {
		fmt.Fprintln(os.Stderr, "错误：--core-pub 不能与当前 edge 自身公钥相同")
		return 2
	}

	wgConf := RenderEdgeWGConf(edgePriv, env.EdgeListenPort, corePub, env.CoreWGIP)
	if err := sys.WriteFileAtomic(paths.WGConf(), []byte(wgConf), 0600, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "错误：写入 %s 失败：%v\n", paths.WGConf(), err)
		return 1
	}
	if err := sys.WriteFileAtomic(paths.EnvFile(), []byte(config.FormatEnv(env)), 0644, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "错误：写入 %s 失败：%v\n", paths.EnvFile(), err)
		return 1
	}
	reloadWatcherIfLoaded()

	fmt.Printf("✓ edge (%s, %s) 安装并初始化完成（wgn up 开启自愈守护，wgn down 即停）\n", alias, ipOnly)
	fmt.Printf("下一步：在 core 上执行下方命令完成配对：\n  sudo wgn install add-peer %s %s '%s'\n", alias, ipOnly, edgePub)
	return 0
}

func cmdUninstall(paths config.Paths, args []string) int {
	purge := false
	userArg := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--purge":
			purge = true
		case "--user":
			if i+1 >= len(args) {
				printUsage()
				return 2
			}
			i++
			userArg = args[i]
		default:
			printUsage()
			return 2
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	_ = sys.StopLaunchdService(ctx, "system/"+config.CoreLabel)
	_ = os.Remove(paths.CorePlist)

	cleanUser := userArg
	if cleanUser == "" {
		cleanUser = os.Getenv("SUDO_USER")
	}
	if cleanUser != "" && cleanUser != "root" && config.IsSafeIdent(cleanUser) {
		if uid, _, home, err := sys.LookupUserUIDHome(cleanUser); err == nil {
			_ = sys.StopLaunchdService(ctx, fmt.Sprintf("gui/%d/%s", uid, config.WatcherLabel))
			if home != "" {
				_ = os.Remove(filepath.Join(home, ".ssh", "wireguard-net.conf"))
				_ = os.Remove(filepath.Join(home, "Library", "LaunchAgents", config.WatcherLabel+".plist"))
				_ = os.RemoveAll(filepath.Join(home, ".local", "state", "wireguard-net"))
			}
		}
	}

	subnet := config.DefaultSubnet
	if env, err := config.LoadEnv(paths.EnvFile()); err == nil && env.WGSubnet != "" {
		subnet = env.WGSubnet
	}
	_, _ = sys.RunCmd(ctx, nil, nil, "/sbin/route", "-q", "-n", "delete", "-inet", subnet)
	sys.TeardownUtun(ctx, paths.NameFile(), paths.RunDir, "")

	_ = os.Remove(config.SudoersPath)
	_ = os.RemoveAll(config.LibexecDir)

	if purge {
		_ = os.RemoveAll(paths.ConfDir)
		fmt.Printf("✓ wireguard-net 已完全卸载（含 %s 密钥与配置）\n", paths.ConfDir)
	} else {
		fmt.Printf("✓ wireguard-net 服务、系统二进制与 sudoers 已卸载（已保留 %s，如需清除加 --purge）\n", paths.ConfDir)
	}
	return 0
}
