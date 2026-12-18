package config

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	DefaultConfDir = "/etc/wireguard-net"
	DefaultRunDir  = "/var/run/wireguard"

	LibexecDir     = "/usr/local/libexec/wireguard-net"
	InstalledBin   = LibexecDir + "/wireguard-net"
	CoreBin        = LibexecDir + "/wireguard-net-core"
	WatcherBin     = LibexecDir + "/wireguard-net-watcher"
	RegisterBin    = LibexecDir + "/wireguard-net-register"
	EdgeCtlBin     = LibexecDir + "/wireguard-net-edge-ctl"
	CodeSignID     = "local.wireguard-net"
	CoreLabel      = "local.wireguard-net-core"
	WatcherLabel   = "local.wireguard-net-watcher"
	CorePlistPath   = "/Library/LaunchDaemons/" + CoreLabel + ".plist"
	CoreLogPath          = "/var/log/wireguard-net-core.log"
	SudoersPath          = "/etc/sudoers.d/wireguard-net"
	ManagedWGBin         = LibexecDir + "/wg"
	ManagedWGGOBin       = LibexecDir + "/wireguard-go"
	ManagedMicrosocksBin = LibexecDir + "/microsocks"
	WGCodeSignID         = CodeSignID + ".wg"
	WGGOCodeSignID       = CodeSignID + ".wireguard-go"
	MicrosocksCodeSignID = CodeSignID + ".microsocks"
	DefaultWGBin          = "/opt/homebrew/bin/wg"
	DefaultBundledWGGOBin = "/opt/homebrew/opt/wireguard-net/libexec/wireguard-go"
	DefaultWGGOBin        = "/opt/homebrew/bin/wireguard-go"

	DefaultCoreIP      = "172.31.250.1"
	DefaultSubnet      = "172.31.250.0/24"
	DefaultMTU         = 1280
	DefaultEdgePort    = 51820
	DefaultIdleTimeout = 3600
	DefaultCoreSSHHost = "wg-core"
)

var (
	reUtun       = regexp.MustCompile(`^utun[0-9]+$`)
	reAlias      = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]*$`)
	reSafeIdent  = regexp.MustCompile(`^[a-zA-Z0-9._][a-zA-Z0-9._-]*$`)
	rePubKey     = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	reRelDirSafe = regexp.MustCompile(`^[a-zA-Z0-9._/-]+$`)
)

// Env 统一表示 /etc/wireguard-net/env 的所有配置项（core 与 edge 共享解析器）。
type Env struct {
	Role            string // core | edge
	EdgeAlias       string
	WGAddr          string
	WGSubnet        string
	WGMTU           int
	CoreWGIP        string
	CoreSSHHost     string
	CoreUser        string
	EdgeListenPort  int
	SignalHost      string
	SignalPort      string // 数字端口或 "none" 或 ""
	SignalJumps     string // 空格分隔跳板别名
	CoreLANIP       string
	WGRelayEndpoint string // IPv4:port
	IdleTimeout     int    // core 离线止损秒数（默认 3600）
	SocksPort       int    // core 可选 microsocks 监听端口（仅绑定 WG 本地 IP）
	SocksBin        string // core 可选自定义上游 microsocks 源路径（install core 复制至受管目录）
	LANV6Prefix     string // edge 可选内网 IPv6 前缀列表（空格或逗号分隔）
	LANNotifyHint   string // edge 命中内网前缀时桌面通知提示文案
	EdgeAddrDir     string // edge 注册后可选清理 core 上 $HOME/<EdgeAddrDir>/<alias>
}

// Peer 表示 peers.conf 中的一条对端记录。
type Peer struct {
	Alias  string
	IP     string
	PubKey string
}

// Paths 集中管理运行时路径，方便测试注入临时目录。
type Paths struct {
	ConfDir      string
	RunDir       string
	CorePlist    string
	CoreLog      string
	WGBin         string
	WGGOBin       string
	MicrosocksBin string
	EdgeCtlBin    string
	WatcherBin   string
	InstalledBin string
	SSHFrag      string
	SSHConfig    string
	StateDir     string
	WatcherPlist string
	WatcherLog   string
}

// DefaultPaths 返回固定系统路径集合（不接受环境变量覆写，杜绝路径劫持；单测直接构造 Paths 结构体）。
func DefaultPaths() Paths {
	home, _ := os.UserHomeDir()
	return Paths{
		ConfDir:      DefaultConfDir,
		RunDir:       DefaultRunDir,
		CorePlist:    CorePlistPath,
		CoreLog:      CoreLogPath,
		WGBin:         ManagedWGBin,
		WGGOBin:       ManagedWGGOBin,
		MicrosocksBin: ManagedMicrosocksBin,
		EdgeCtlBin:    EdgeCtlBin,
		WatcherBin:   WatcherBin,
		InstalledBin: InstalledBin,
		SSHFrag:      filepath.Join(home, ".ssh", "wireguard-net.conf"),
		SSHConfig:    filepath.Join(home, ".ssh", "config"),
		StateDir:     filepath.Join(home, ".local", "state", "wireguard-net"),
		WatcherPlist: filepath.Join(home, "Library", "LaunchAgents", WatcherLabel+".plist"),
		WatcherLog:   filepath.Join(home, "Library", "Logs", "wireguard-net-watcher.log"),
	}
}

// FindUpstreamWGBin 查找宿主机安装的上游 wg 二进制（供 install 复制到 root 受管目录）。
func FindUpstreamWGBin() string {
	return findBin(DefaultWGBin, DefaultWGBin, "/usr/local/bin/wg")
}

// FindUpstreamWGGOBin 查找随包或宿主机安装的 wireguard-go 二进制（供 install 复制到 root 受管目录）。
// 优先使用随 wireguard-net 一并分发的修复版（Homebrew libexec 或同目录），缺失时回退系统/Homebrew 版。
func FindUpstreamWGGOBin() string {
	exe, _ := os.Executable()
	return FindUpstreamWGGOBinForExe(exe)
}

// FindUpstreamWGGOBinForExe 按给定主程序路径查找 wireguard-go 上游源（便于单测注入临时布局）。
func FindUpstreamWGGOBinForExe(exePath string) string {
	var candidates []string
	if exePath != "" {
		if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
			exePath = resolved
		}
		exeDir := filepath.Dir(exePath)
		for _, c := range []string{
			filepath.Join(filepath.Dir(exeDir), "libexec", "wireguard-go"),
			filepath.Join(exeDir, "wireguard-go"),
		} {
			clean := filepath.Clean(c)
			if clean != ManagedWGGOBin {
				candidates = append(candidates, clean)
			}
		}
	}
	candidates = append(candidates,
		DefaultBundledWGGOBin,
		"/usr/local/opt/wireguard-net/libexec/wireguard-go",
		DefaultWGGOBin,
		"/usr/local/bin/wireguard-go",
	)
	return findBin(DefaultWGGOBin, candidates...)
}

// IsExecutableFile 判断路径指向常规可执行文件（非目录且含执行权限）。
func IsExecutableFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir() && st.Mode()&0111 != 0
}

// LaunchdLogPath 返回与进程内 RotatingWriter 分离的 launchd 启动捕获日志路径（幂等，统一落盘为 .launchd.log）。
func LaunchdLogPath(logPath string) string {
	if strings.HasSuffix(logPath, ".launchd.log") {
		return logPath
	}
	return strings.TrimSuffix(logPath, ".log") + ".launchd.log"
}

func findBin(fallback string, candidates ...string) string {
	for _, c := range candidates {
		if IsExecutableFile(c) {
			return c
		}
	}
	return fallback
}

// FindMicrosocks 查找可用的上游 microsocks 路径（供 install core 复制到 root 受管目录）。
func FindMicrosocks(custom string) string {
	if custom != "" {
		return custom
	}
	return findBin("", "/opt/homebrew/bin/microsocks", "/usr/local/bin/microsocks")
}

// ReadWGConfValue 从 wg0.conf 读取指定键的值（按严格键名比对，兼容等号两侧空白）。
func ReadWGConfValue(wgConfPath, key string) (string, error) {
	f, err := os.Open(wgConfPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v), nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("未在 %s 中找到 %s", wgConfPath, key)
}

func (p Paths) EnvFile() string      { return filepath.Join(p.ConfDir, "env") }
func (p Paths) WGConf() string       { return filepath.Join(p.ConfDir, "wg0.conf") }
func (p Paths) PeersFile() string    { return filepath.Join(p.ConfDir, "peers.conf") }
func (p Paths) EndpointsDir() string { return filepath.Join(p.ConfDir, "endpoints") }
func (p Paths) PrivKeyFile() string  { return filepath.Join(p.ConfDir, "private.key") }
func (p Paths) PubKeyFile() string   { return filepath.Join(p.ConfDir, "public.key") }
func (p Paths) NameFile() string        { return filepath.Join(p.RunDir, "wg0.name") }
func (p Paths) CoreLockFile() string    { return filepath.Join(p.RunDir, "wireguard-net.lock") }
func (p Paths) EdgeCtlLockFile() string { return filepath.Join(p.RunDir, "edge-ctl.lock") }

// 校验谓词

func IsValidUtun(s string) bool      { return reUtun.MatchString(s) }
func IsValidAlias(s string) bool     { return reAlias.MatchString(s) }
func IsSafeIdent(s string) bool      { return reSafeIdent.MatchString(s) }
func IsValidPubKey(s string) bool    { return rePubKey.MatchString(s) }
func IsValidPort(p int) bool         { return p >= 1 && p <= 65535 }
func IsValidPortStr(s string) bool   { p, err := parseStrictPort(s); return err == nil && IsValidPort(p) }
func IsValidMTU(m int) bool          { return m >= 576 && m <= 9000 }

func parseStrictPort(s string) (int, error) {
	if s == "" || s[0] < '1' || s[0] > '9' {
		return 0, errors.New("invalid port")
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 || v > 65535 {
		return 0, errors.New("invalid port")
	}
	return v, nil
}

func IsValidIPv4(s string) bool {
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.Is4()
}

func IsValidCIDR4(s string) bool {
	pfx, err := netip.ParsePrefix(s)
	return err == nil && pfx.Addr().Is4()
}

// SubnetFromCIDR4 从节点 IPv4 CIDR（如 10.99.0.2/24）推导对应网络子网（10.99.0.0/24）。
func SubnetFromCIDR4(s string) (string, error) {
	pfx, err := netip.ParsePrefix(s)
	if err != nil || !pfx.Addr().Is4() {
		return "", fmt.Errorf("非法 IPv4 CIDR：%q", s)
	}
	return pfx.Masked().String(), nil
}

func IsValidIPv4Endpoint(s string) bool {
	idx := strings.LastIndexByte(s, ':')
	if idx <= 0 || strings.Count(s, ":") != 1 {
		return false
	}
	return IsValidIPv4(s[:idx]) && IsValidPortStr(s[idx+1:])
}

// IsGlobalIPv6 校验合法的全局单播 IPv6 地址（2000::/3）。
func IsGlobalIPv6(s string) bool {
	if strings.ContainsAny(s, "\r\n\t %") {
		return false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return false
	}
	b := addr.As16()
	return b[0]&0xe0 == 0x20
}

// IsValidSignalJumps 校验空格分隔的跳板别名列表。
func IsValidSignalJumps(s string) bool {
	if s == "" || strings.ContainsAny(s, "\r\n\t") {
		return false
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		if !IsSafeIdent(f) {
			return false
		}
	}
	return true
}

// IsValidRelDir 校验相对安全子目录（禁止绝对路径、.. 与 shell 特殊字符）。
func IsValidRelDir(s string) bool {
	if s == "" || strings.HasPrefix(s, "/") || !reRelDirSafe.MatchString(s) {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// MatchLANV6Prefix 判断探测到的出站 IPv6 是否命中用户配置的内网前缀列表。
// 支持两种写法：标准 CIDR（如 fd00:abcd::/32）或十六进制前缀字面量（如 fd00:abcd:）。
func MatchLANV6Prefix(v6 string, prefixes string) bool {
	v6 = strings.TrimSpace(v6)
	prefixes = strings.TrimSpace(prefixes)
	if v6 == "" || prefixes == "" {
		return false
	}
	addr, err := netip.ParseAddr(v6)
	if err != nil || !addr.Is6() {
		return false
	}
	norm := strings.ToLower(addr.String())
	tokens := strings.FieldsFunc(prefixes, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	for _, tok := range tokens {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "/") {
			if pfx, err := netip.ParsePrefix(tok); err == nil && pfx.Addr().Is6() && pfx.Contains(addr) {
				return true
			}
			continue
		}
		if strings.HasPrefix(norm, tok) {
			return true
		}
	}
	return false
}

// IsValidLANV6Prefixes 校验 LAN_V6_PREFIX 格式（逗号/空格分隔的 CIDR 或冒号十六进制前缀）。
func IsValidLANV6Prefixes(s string) bool {
	tokens := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	if len(tokens) == 0 {
		return false
	}
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "/") {
			pfx, err := netip.ParsePrefix(tok)
			if err != nil || !pfx.Addr().Is6() {
				return false
			}
			continue
		}
		// 十六进制字符 + 冒号，至少含一个冒号
		if !strings.Contains(tok, ":") {
			return false
		}
		for _, ch := range tok {
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') || ch == ':') {
				return false
			}
		}
	}
	return true
}

// LocalIP 提取 CIDR 中的本地 IPv4 地址（如 172.31.250.1/24 -> 172.31.250.1）。
func (e *Env) LocalIP() string {
	if idx := strings.IndexByte(e.WGAddr, '/'); idx >= 0 {
		return e.WGAddr[:idx]
	}
	return e.WGAddr
}

// LoadEnv 读取 KEY="VALUE" 格式的 env 文件并填充默认值。
func LoadEnv(path string) (*Env, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	kv := make(map[string]string)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.TrimSpace(line[eq+1:])
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		kv[k] = v
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	env := &Env{
		Role:            kv["WG_ROLE"],
		EdgeAlias:       kv["EDGE_ALIAS"],
		WGAddr:          kv["WG_ADDR"],
		WGSubnet:        kv["WG_SUBNET"],
		CoreWGIP:        kv["CORE_WG_IP"],
		CoreSSHHost:     kv["CORE_SSH_HOST"],
		CoreUser:        kv["CORE_USER"],
		SignalHost:      kv["SIGNAL_HOST"],
		SignalPort:      kv["SIGNAL_PORT"],
		SignalJumps:     kv["SIGNAL_JUMPS"],
		CoreLANIP:       kv["CORE_LAN_IP"],
		WGRelayEndpoint: kv["WG_RELAY_ENDPOINT"],
		SocksBin:        kv["SOCKS_BIN"],
		LANV6Prefix:     kv["LAN_V6_PREFIX"],
		LANNotifyHint:   kv["LAN_NOTIFY_HINT"],
		EdgeAddrDir:     kv["EDGE_ADDR_DIR"],
		WGMTU:           DefaultMTU,
		EdgeListenPort:  DefaultEdgePort,
		IdleTimeout:     DefaultIdleTimeout,
	}

	if v := kv["WG_MTU"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil && IsValidMTU(n) {
			env.WGMTU = n
		}
	}
	if v := kv["EDGE_LISTEN_PORT"]; v != "" {
		if n, err := parseStrictPort(v); err == nil {
			env.EdgeListenPort = n
		}
	}
	if v := kv["WG_IDLE_TIMEOUT"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			env.IdleTimeout = n
		}
	}
	if v := kv["SOCKS_PORT"]; v != "" {
		if n, err := parseStrictPort(v); err == nil {
			env.SocksPort = n
		}
	}

	// 兼容旧字段名（平滑迁移时可直接承接）
	if env.SignalHost == "" && kv["RELAY_HOST"] != "" {
		env.SignalHost = kv["RELAY_HOST"]
	}
	if env.SignalPort == "" && kv["RELAY_PORT"] != "" {
		env.SignalPort = kv["RELAY_PORT"]
	}

	if env.WGSubnet == "" {
		env.WGSubnet = DefaultSubnet
	}
	if env.CoreWGIP == "" {
		env.CoreWGIP = DefaultCoreIP
	}
	if env.CoreSSHHost == "" {
		env.CoreSSHHost = DefaultCoreSSHHost
	}
	return env, nil
}

// FormatEnv 生成标准化的 env 文本（仅输出非空字段，单行双引号安全值）。
func FormatEnv(e *Env) string {
	var b strings.Builder
	writeKV := func(k, v string) {
		if v == "" {
			return
		}
		v = strings.ReplaceAll(v, `"`, "")
		v = strings.ReplaceAll(v, "\n", "")
		v = strings.ReplaceAll(v, "\r", "")
		fmt.Fprintf(&b, "%s=\"%s\"\n", k, v)
	}

	writeKV("WG_ROLE", e.Role)
	writeKV("EDGE_ALIAS", e.EdgeAlias)
	writeKV("WG_ADDR", e.WGAddr)
	writeKV("WG_SUBNET", e.WGSubnet)
	if e.WGMTU > 0 {
		writeKV("WG_MTU", strconv.Itoa(e.WGMTU))
	}
	if e.Role == "core" {
		writeKV("WG_RELAY_ENDPOINT", e.WGRelayEndpoint)
		writeKV("WG_IDLE_TIMEOUT", strconv.Itoa(e.IdleTimeout))
		if e.SocksPort > 0 {
			writeKV("SOCKS_PORT", strconv.Itoa(e.SocksPort))
		}
		writeKV("SOCKS_BIN", e.SocksBin)
		return b.String()
	}

	writeKV("CORE_WG_IP", e.CoreWGIP)
	writeKV("CORE_SSH_HOST", e.CoreSSHHost)
	writeKV("CORE_USER", e.CoreUser)
	if e.EdgeListenPort > 0 {
		writeKV("EDGE_LISTEN_PORT", strconv.Itoa(e.EdgeListenPort))
	}
	writeKV("SIGNAL_HOST", e.SignalHost)
	writeKV("SIGNAL_PORT", e.SignalPort)
	writeKV("SIGNAL_JUMPS", e.SignalJumps)
	writeKV("CORE_LAN_IP", e.CoreLANIP)
	writeKV("WG_RELAY_ENDPOINT", e.WGRelayEndpoint)
	writeKV("LAN_V6_PREFIX", e.LANV6Prefix)
	writeKV("LAN_NOTIFY_HINT", e.LANNotifyHint)
	writeKV("EDGE_ADDR_DIR", e.EdgeAddrDir)
	return b.String()
}

// ValidateEdge 校验 edge 必需字段与格式。
func (e *Env) ValidateEdge() error {
	if !IsValidAlias(e.EdgeAlias) {
		return fmt.Errorf("EDGE_ALIAS 非法：%q", e.EdgeAlias)
	}
	if !IsValidCIDR4(e.WGAddr) {
		return fmt.Errorf("WG_ADDR 非法：%q", e.WGAddr)
	}
	if !IsValidCIDR4(e.WGSubnet) {
		return fmt.Errorf("WG_SUBNET 非法：%q", e.WGSubnet)
	}
	if !IsValidIPv4(e.CoreWGIP) {
		return fmt.Errorf("CORE_WG_IP 非法：%q", e.CoreWGIP)
	}
	if e.LocalIP() == e.CoreWGIP {
		return fmt.Errorf("WG_ADDR (%s) 不能与 CORE_WG_IP (%s) 相同", e.LocalIP(), e.CoreWGIP)
	}
	if !IsSafeIdent(e.CoreSSHHost) {
		return fmt.Errorf("CORE_SSH_HOST 非法：%q", e.CoreSSHHost)
	}
	if e.CoreUser != "" && !IsSafeIdent(e.CoreUser) {
		return fmt.Errorf("CORE_USER 非法：%q", e.CoreUser)
	}
	if !IsValidPort(e.EdgeListenPort) {
		return fmt.Errorf("EDGE_LISTEN_PORT 非法：%d", e.EdgeListenPort)
	}
	if e.SignalHost != "" && !IsSafeIdent(e.SignalHost) {
		return fmt.Errorf("SIGNAL_HOST 非法：%q", e.SignalHost)
	}
	if e.SignalPort != "" && e.SignalPort != "none" && !IsValidPortStr(e.SignalPort) {
		return fmt.Errorf("SIGNAL_PORT 非法：%q", e.SignalPort)
	}
	if e.WGRelayEndpoint != "" && !IsValidIPv4Endpoint(e.WGRelayEndpoint) {
		return fmt.Errorf("WG_RELAY_ENDPOINT 非法：%q", e.WGRelayEndpoint)
	}
	if e.SignalJumps != "" && !IsValidSignalJumps(e.SignalJumps) {
		return fmt.Errorf("SIGNAL_JUMPS 非法：%q", e.SignalJumps)
	}
	if e.CoreLANIP != "" && !IsValidIPv4(e.CoreLANIP) {
		return fmt.Errorf("CORE_LAN_IP 非法：%q", e.CoreLANIP)
	}
	if e.LANV6Prefix != "" && !IsValidLANV6Prefixes(e.LANV6Prefix) {
		return fmt.Errorf("LAN_V6_PREFIX 非法：%q", e.LANV6Prefix)
	}
	if e.EdgeAddrDir != "" && !IsValidRelDir(e.EdgeAddrDir) {
		return fmt.Errorf("EDGE_ADDR_DIR 非法：%q", e.EdgeAddrDir)
	}
	hasReverseSignal := e.SignalHost != "" && e.SignalPort != "" && e.SignalPort != "none"
	hasJumpSignal := e.CoreLANIP != "" && e.SignalJumps != ""
	if !hasReverseSignal && !hasJumpSignal {
		return errors.New("缺少向 core 上报端点的信令路径（需配置 SIGNAL_HOST/SIGNAL_PORT 或 CORE_LAN_IP/SIGNAL_JUMPS）")
	}
	return nil
}

// DetectRole 判定当前节点角色（"core" | "edge" | ""）。
func DetectRole(p Paths) string {
	if env, err := LoadEnv(p.EnvFile()); err == nil {
		if env.Role == "core" || env.Role == "edge" {
			return env.Role
		}
		if env.EdgeAlias != "" {
			return "edge"
		}
	}
	if _, err := os.Stat(p.CorePlist); err == nil {
		return "core"
	}
	if _, err := os.Stat(p.PeersFile()); err == nil {
		return "core"
	}
	return ""
}

// LoadPeers 读取 peers.conf 全部合法记录。
func LoadPeers(path string) ([]Peer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var peers []Peer
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		peers = append(peers, Peer{
			Alias:  fields[0],
			IP:     fields[1],
			PubKey: fields[2],
		})
	}
	return peers, sc.Err()
}

// LookupPeer 在 peers.conf 中按别名精确查找对端。
func LookupPeer(path, alias string) (*Peer, error) {
	peers, err := LoadPeers(path)
	if err != nil {
		return nil, err
	}
	for i := range peers {
		if peers[i].Alias == alias {
			return &peers[i], nil
		}
	}
	return nil, os.ErrNotExist
}

// FormatPeers 生成 peers.conf 文本。
func FormatPeers(peers []Peer) string {
	var b strings.Builder
	b.WriteString("# 格式：<alias> <虚拟IPv4> <pubkey>（由 wireguard-net install add-peer / remove-peer 维护）\n")
	for _, p := range peers {
		fmt.Fprintf(&b, "%s %s %s\n", p.Alias, p.IP, p.PubKey)
	}
	return b.String()
}
