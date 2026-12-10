package install

import (
	"context"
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

	cmd := args[0]
	rest := args[1:]
	switch cmd {
	case "core":
		return cmdCore(paths, rest)
	case "edge":
		return cmdEdge(paths, rest)
	case "add-peer":
		return cmdAddPeer(paths, rest)
	case "remove-peer":
		return cmdRemovePeer(paths, rest)
	case "uninstall":
		return cmdUninstall(paths, rest)
	default:
		fmt.Fprintf(os.Stderr, "错误：未知 install 子命令 %q\n", cmd)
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
    可选 / 原地升级可独立覆盖（传 none 清空可选项）：
      --core-ssh-host <别名>          写入 ~/.ssh/wireguard-net.conf 的 Host 别名（默认 wg-core）
      --core-wg-ip <ipv4>             core 虚拟 IPv4（默认 172.31.250.1）
      --core-user <用户名>            SSH 登录 core 的用户名
      --signal-host <别名|none>       反向 SSH 所在中转机别名
      --signal-port <port|none>       反向 SSH 端口
      --signal-jumps <列表|none>      空格分隔备用跳板别名
      --core-lan-ip <ipv4|none>       备用跳板转发目标 IP
      --relay-endpoint <ip:port|none> UDP 盲中继端点
      --lan-v6-prefix <前缀|none>     内网 IPv6 前缀（命中时拦截退 3）
      --lan-notify-hint <文案|none>   内网清理残留时的桌面通知文案
      --edge-addr-dir <相对目录|none> 注册成功后顺手清理 core 上对应目录/<alias>
      --user <用户名>                 授权 sudoers 与 watcher 的非 root 用户名

  sudo wireguard-net install uninstall [--purge] [--user <用户名>]
`)
}

func checkDeps(paths config.Paths) error {
	for _, bin := range []string{paths.WGBin, paths.WGGOBin} {
		st, err := os.Stat(bin)
		if err != nil || st.IsDir() || st.Mode()&0111 == 0 {
			return fmt.Errorf("缺少 wireguard-tools（未找到 %s），请先运行：brew install wireguard-tools", bin)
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

// installSelfBinary 将当前可执行文件复制到 root:wheel 0755 的 /usr/local/libexec/wireguard-net/wireguard-net，
// 执行固定 --identifier 签名，并为指定角色名原子创建硬链接。
func installSelfBinary(ctx context.Context, links []string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("获取当前可执行文件路径失败：%w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}

	if err := os.MkdirAll(config.LibexecDir, 0755); err != nil {
		return fmt.Errorf("创建 %s 失败：%w", config.LibexecDir, err)
	}
	_ = os.Chown(config.LibexecDir, 0, 0)
	_ = os.Chmod(config.LibexecDir, 0755)

	src, err := os.Open(exe)
	if err != nil {
		return fmt.Errorf("打开源二进制失败（%s）：%w", exe, err)
	}
	defer src.Close()

	tmp, err := os.CreateTemp(config.LibexecDir, ".wireguard-net.tmp.*")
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
		return fmt.Errorf("复制二进制失败：%w", err)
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
	if err := sys.CodeSignAdHoc(ctx, tmpPath, config.CodeSignID); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, config.InstalledBin); err != nil {
		return err
	}
	cleanup = false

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

func installSudoers(ctx context.Context, confDir, content string) error {
	if err := os.MkdirAll(confDir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(confDir, ".sudoers.tmp.*")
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

func renderCorePlist(coreBin, logPath string) string {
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
    <key>ProcessType</key>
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
`, config.CoreLabel, sys.XMLEscape(coreBin), sys.XMLEscape(logPath), sys.XMLEscape(logPath))
}

func syncCoreLive(ctx context.Context, paths config.Paths) error {
	iface, ok := sys.ActiveUtun(paths.NameFile(), paths.RunDir)
	if !ok {
		return nil
	}
	lock, err := sys.AcquireLock(paths.CoreLockFile(), 5*time.Second)
	if err != nil {
		return fmt.Errorf("获取状态锁超时（%s）：%w", paths.CoreLockFile(), err)
	}
	defer lock.Release()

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

func cmdCore(paths config.Paths, args []string) int {
	if err := checkDeps(paths); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}

	var (
		relayEP, relaySet     = "", false
		socksPort, socksSet   = 0, false
		idleTimeout, idleSet  = 0, false
		addr, addrSet         = "", false
		subnet, subnetSet     = "", false
		mtu, mtuSet           = 0, false
		userArg               = ""
	)

	for i := 0; i < len(args); i++ {
		needVal := func() (string, bool) {
			if i+1 >= len(args) {
				printUsage()
				return "", false
			}
			i++
			return args[i], true
		}
		switch args[i] {
		case "--relay-endpoint":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if v != "none" && !config.IsValidIPv4Endpoint(v) {
				fmt.Fprintf(os.Stderr, "错误：非法中继端点 %q\n", v)
				return 2
			}
			if v == "none" {
				v = ""
			}
			relayEP, relaySet = v, true
		case "--socks-port":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if v == "none" || v == "0" {
				socksPort, socksSet = 0, true
			} else {
				p, err := strconv.Atoi(v)
				if err != nil || !config.IsValidPort(p) {
					fmt.Fprintf(os.Stderr, "错误：非法 --socks-port %q\n", v)
					return 2
				}
				socksPort, socksSet = p, true
			}
		case "--idle-timeout":
			v, ok := needVal()
			if !ok {
				return 2
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				fmt.Fprintf(os.Stderr, "错误：非法 --idle-timeout %q\n", v)
				return 2
			}
			idleTimeout, idleSet = n, true
		case "--addr":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if !config.IsValidCIDR4(v) {
				fmt.Fprintf(os.Stderr, "错误：非法 --addr %q（需为 IPv4/前缀）\n", v)
				return 2
			}
			addr, addrSet = v, true
		case "--subnet":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if !config.IsValidCIDR4(v) {
				fmt.Fprintf(os.Stderr, "错误：非法 --subnet %q\n", v)
				return 2
			}
			subnet, subnetSet = v, true
		case "--mtu":
			v, ok := needVal()
			if !ok {
				return 2
			}
			n, err := strconv.Atoi(v)
			if err != nil || !config.IsValidMTU(n) {
				fmt.Fprintf(os.Stderr, "错误：非法 --mtu %q\n", v)
				return 2
			}
			mtu, mtuSet = n, true
		case "--user":
			v, ok := needVal()
			if !ok {
				return 2
			}
			userArg = v
		default:
			fmt.Fprintf(os.Stderr, "错误：未知参数 %q\n", args[i])
			printUsage()
			return 2
		}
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

	sudoers := fmt.Sprintf("# 仅放行 wireguard-net core 端点注册入口（内置严格白名单校验）\n%s ALL=(root) NOPASSWD: %s\n", targetUser, config.RegisterBin)
	if err := installSudoers(ctx, paths.ConfDir, sudoers); err != nil {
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
		env = &config.Env{
			Role:        "core",
			WGAddr:      config.DefaultCoreIP + "/24",
			WGSubnet:    config.DefaultSubnet,
			WGMTU:       config.DefaultMTU,
			IdleTimeout: config.DefaultIdleTimeout,
		}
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
	if relaySet {
		env.WGRelayEndpoint = relayEP
	}
	if socksSet {
		env.SocksPort = socksPort
	}
	if idleSet {
		env.IdleTimeout = idleTimeout
	}
	if addrSet {
		env.WGAddr = addr
	}
	if subnetSet {
		env.WGSubnet = subnet
	}
	if mtuSet {
		env.WGMTU = mtu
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
	fmt.Printf("在 edge 节点初始化时执行：\n  sudo wgn install edge --alias <别名> --ip <虚拟IP> --core-pub '%s'\n", corePub)
	return 0
}

func cmdAddPeer(paths config.Paths, args []string) int {
	if err := checkDeps(paths); err != nil {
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

	peers, _ := config.LoadPeers(paths.PeersFile())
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

	fmt.Printf("✓ 已登记 peer：%s (%s)\n", alias, peerIP)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := syncCoreLive(ctx, paths); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}
	return 0
}

func cmdRemovePeer(paths config.Paths, args []string) int {
	if err := checkDeps(paths); err != nil {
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
	if err := sys.WriteFileAtomic(paths.PeersFile(), []byte(config.FormatPeers(next)), 0600, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}
	_ = os.Remove(filepath.Join(paths.EndpointsDir(), alias))

	wgConf, err := RenderCoreWGConf(paths, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}
	if err := sys.WriteFileAtomic(paths.WGConf(), []byte(wgConf), 0600, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}

	fmt.Printf("✓ 已移除 peer：%s\n", alias)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := syncCoreLive(ctx, paths); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}
	return 0
}

func cmdEdge(paths config.Paths, args []string) int {
	if err := checkDeps(paths); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		return 1
	}

	var (
		alias, edgeIP, corePub           string
		coreSSHHost, coreSSHHostSet      = "", false
		coreWGIP, coreWGIPSet            = "", false
		coreUser, coreUserSet            = "", false
		signalHost, signalHostSet        = "", false
		signalPort, signalPortSet        = "", false
		signalJumps, signalJumpsSet      = "", false
		coreLANIP, coreLANIPSet          = "", false
		relayEP, relaySet                = "", false
		lanV6Prefix, lanV6Set            = "", false
		lanNotifyHint, lanNotifyHintSet  = "", false
		edgeAddrDir, edgeAddrDirSet      = "", false
		userArg                          = ""
	)

	for i := 0; i < len(args); i++ {
		needVal := func() (string, bool) {
			if i+1 >= len(args) {
				printUsage()
				return "", false
			}
			i++
			return args[i], true
		}
		switch args[i] {
		case "--alias":
			v, ok := needVal()
			if !ok {
				return 2
			}
			alias = v
		case "--ip":
			v, ok := needVal()
			if !ok {
				return 2
			}
			edgeIP = v
		case "--core-pub":
			v, ok := needVal()
			if !ok {
				return 2
			}
			corePub = v
		case "--core-ssh-host":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if !config.IsSafeIdent(v) {
				fmt.Fprintf(os.Stderr, "错误：非法 --core-ssh-host %q\n", v)
				return 2
			}
			coreSSHHost, coreSSHHostSet = v, true
		case "--core-wg-ip":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if !config.IsValidIPv4(v) {
				fmt.Fprintf(os.Stderr, "错误：非法 --core-wg-ip %q\n", v)
				return 2
			}
			coreWGIP, coreWGIPSet = v, true
		case "--core-user":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if v != "none" && !config.IsSafeIdent(v) {
				fmt.Fprintf(os.Stderr, "错误：非法 --core-user %q\n", v)
				return 2
			}
			if v == "none" {
				v = ""
			}
			coreUser, coreUserSet = v, true
		case "--signal-host":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if v != "none" && !config.IsSafeIdent(v) {
				fmt.Fprintf(os.Stderr, "错误：非法 --signal-host %q\n", v)
				return 2
			}
			if v == "none" {
				v = ""
			}
			signalHost, signalHostSet = v, true
		case "--signal-port":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if v != "none" && !config.IsValidPortStr(v) {
				fmt.Fprintf(os.Stderr, "错误：非法 --signal-port %q\n", v)
				return 2
			}
			signalPort, signalPortSet = v, true
		case "--signal-jumps":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if v != "none" && !config.IsValidSignalJumps(v) {
				fmt.Fprintf(os.Stderr, "错误：非法 --signal-jumps %q\n", v)
				return 2
			}
			if v == "none" {
				v = ""
			}
			signalJumps, signalJumpsSet = v, true
		case "--core-lan-ip":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if v != "none" && !config.IsValidIPv4(v) {
				fmt.Fprintf(os.Stderr, "错误：非法 --core-lan-ip %q\n", v)
				return 2
			}
			if v == "none" {
				v = ""
			}
			coreLANIP, coreLANIPSet = v, true
		case "--relay-endpoint":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if v != "none" && !config.IsValidIPv4Endpoint(v) {
				fmt.Fprintf(os.Stderr, "错误：非法 --relay-endpoint %q\n", v)
				return 2
			}
			if v == "none" {
				v = ""
			}
			relayEP, relaySet = v, true
		case "--lan-v6-prefix":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if v != "none" && !config.IsValidLANV6Prefixes(v) {
				fmt.Fprintf(os.Stderr, "错误：非法 --lan-v6-prefix %q\n", v)
				return 2
			}
			if v == "none" {
				v = ""
			}
			lanV6Prefix, lanV6Set = v, true
		case "--lan-notify-hint":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if v == "none" {
				v = ""
			}
			lanNotifyHint, lanNotifyHintSet = v, true
		case "--edge-addr-dir":
			v, ok := needVal()
			if !ok {
				return 2
			}
			if v != "none" && !config.IsValidRelDir(v) {
				fmt.Fprintf(os.Stderr, "错误：非法 --edge-addr-dir %q\n", v)
				return 2
			}
			if v == "none" {
				v = ""
			}
			edgeAddrDir, edgeAddrDirSet = v, true
		case "--user":
			v, ok := needVal()
			if !ok {
				return 2
			}
			userArg = v
		default:
			fmt.Fprintf(os.Stderr, "错误：未知参数 %q\n", args[i])
			printUsage()
			return 2
		}
	}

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
		if coreSSHHostSet {
			env.CoreSSHHost = coreSSHHost
		}
		if coreWGIPSet {
			env.CoreWGIP = coreWGIP
		}
		if coreUserSet {
			env.CoreUser = coreUser
		}
		if signalHostSet {
			env.SignalHost = signalHost
		}
		if signalPortSet {
			env.SignalPort = signalPort
		}
		if signalJumpsSet {
			env.SignalJumps = signalJumps
		}
		if coreLANIPSet {
			env.CoreLANIP = coreLANIP
		}
		if relaySet {
			env.WGRelayEndpoint = relayEP
		}
		if lanV6Set {
			env.LANV6Prefix = lanV6Prefix
		}
		if lanNotifyHintSet {
			env.LANNotifyHint = lanNotifyHint
		}
		if edgeAddrDirSet {
			env.EdgeAddrDir = edgeAddrDir
		}
	}

	installEdgeCommon := func() error {
		if err := os.MkdirAll(paths.ConfDir, 0755); err != nil {
			return err
		}
		if err := installSelfBinary(ctx, []string{"wireguard-net-watcher", "wireguard-net-edge-ctl"}); err != nil {
			return err
		}
		sudoers := fmt.Sprintf("# 仅放行 edge 侧四个固定字面量动作，不接收外部参数\n%s ALL=(root) NOPASSWD: %s up, %s up-relay, %s down, %s status\n",
			targetUser, config.EdgeCtlBin, config.EdgeCtlBin, config.EdgeCtlBin, config.EdgeCtlBin)
		return installSudoers(ctx, paths.ConfDir, sudoers)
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
		if err := sys.ReloadLaunchdService(ctx, domain, config.WatcherLabel, plistPath); err != nil {
			fmt.Fprintf(os.Stderr, "警告：平滑重载 %s 失败：%v（可重新运行 wgn up）\n", target, err)
		}
	}

	// 纯升级模式（未传初始化三元组）
	if alias == "" && edgeIP == "" && corePub == "" {
		if _, err := os.Stat(paths.WGConf()); err != nil {
			fmt.Fprintln(os.Stderr, "错误：首次初始化 edge 需提供 --alias <名> --ip <虚拟IP> --core-pub <core公钥>")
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

		if err := installEdgeCommon(); err != nil {
			fmt.Fprintf(os.Stderr, "错误：%v\n", err)
			return 1
		}
		if err := sys.WriteFileAtomic(paths.EnvFile(), []byte(config.FormatEnv(env)), 0644, 0, 0); err != nil {
			fmt.Fprintf(os.Stderr, "错误：写入 %s 失败：%v\n", paths.EnvFile(), err)
			return 1
		}
		reloadWatcherIfLoaded()
		fmt.Println("✓ edge 二进制、sudoers 与配置已更新（保留现有密钥与 wg0.conf）")
		return 0
	}

	// 首次初始化模式
	if alias == "" || edgeIP == "" || corePub == "" {
		fmt.Fprintln(os.Stderr, "错误：--alias、--ip、--core-pub 必须同时提供")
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

	cIP := config.DefaultCoreIP
	if coreWGIPSet {
		cIP = coreWGIP
	}
	if ipOnly == cIP {
		fmt.Fprintf(os.Stderr, "错误：edge IP (%s) 不能与 core IP (%s) 相同\n", ipOnly, cIP)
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

	wgConf := fmt.Sprintf(`[Interface]
PrivateKey = %s
ListenPort = %d

[Peer]
PublicKey = %s
AllowedIPs = %s/32
`, edgePriv, config.DefaultEdgePort, corePub, cIP)

	if err := sys.WriteFileAtomic(paths.WGConf(), []byte(wgConf), 0600, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "错误：写入 %s 失败：%v\n", paths.WGConf(), err)
		return 1
	}

	env := &config.Env{
		Role:           "edge",
		EdgeAlias:      alias,
		WGAddr:         cidr,
		WGSubnet:       config.DefaultSubnet,
		WGMTU:          config.DefaultMTU,
		CoreWGIP:       cIP,
		CoreSSHHost:    config.DefaultCoreSSHHost,
		CoreUser:       targetUser,
		EdgeListenPort: config.DefaultEdgePort,
	}
	applyOverrides(env)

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

	sys.StopLaunchdService(ctx, "system/"+config.CoreLabel)
	_ = os.Remove(paths.CorePlist)

	cleanUser := userArg
	if cleanUser == "" {
		cleanUser = os.Getenv("SUDO_USER")
	}
	if cleanUser != "" && cleanUser != "root" && config.IsSafeIdent(cleanUser) {
		if uid, _, home, err := sys.LookupUserUIDHome(cleanUser); err == nil {
			sys.StopLaunchdService(ctx, fmt.Sprintf("gui/%d/%s", uid, config.WatcherLabel))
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
