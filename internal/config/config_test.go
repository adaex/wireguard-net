package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidators(t *testing.T) {
	if !IsValidAlias("edge1") || !IsValidAlias("edge_01-a") {
		t.Fatal("expected valid alias")
	}
	if IsValidAlias("-bad") || IsValidAlias("BAD") || IsValidAlias("a;rm") || IsValidAlias("") {
		t.Fatal("expected invalid alias rejected")
	}

	if !IsGlobalIPv6("240e:3b3:1234::1") || !IsGlobalIPv6("2001:db8::1") {
		t.Fatal("expected global ipv6")
	}
	for _, bad := range []string{"fd00:abcd::1", "fe80::1", "::1", "1.2.3.4", "240e::1\nid", "240e::1%en0"} {
		if IsGlobalIPv6(bad) {
			t.Fatalf("expected non-global ipv6 rejected: %q", bad)
		}
	}

	if !IsValidIPv4Endpoint("203.0.113.10:13345") {
		t.Fatal("expected valid ipv4 endpoint")
	}
	for _, bad := range []string{"203.0.113.10:0", "203.0.113.10:70000", "203.0.113.10", "[::1]:13345"} {
		if IsValidIPv4Endpoint(bad) {
			t.Fatalf("expected invalid endpoint rejected: %q", bad)
		}
	}

	if !IsValidRelDir(".ssh/edge-addr") || IsValidRelDir("/abs/path") || IsValidRelDir("../escape") || IsValidRelDir("a;b") {
		t.Fatal("unexpected IsValidRelDir result")
	}
}

func TestMatchLANV6Prefix(t *testing.T) {
	if !MatchLANV6Prefix("fd00:abcd:ff:1234::5", "fd00:abcd:") {
		t.Fatal("expected colon prefix match")
	}
	if !MatchLANV6Prefix("fd00:abcd::5", "fd00:abcd::/32") {
		t.Fatal("expected cidr prefix match")
	}
	// 普通家用路由器广播的其他 ULA（fd12:）不应被内网前缀误杀
	if MatchLANV6Prefix("fd12:3456:789a::1", "fd00:abcd:") {
		t.Fatal("home ULA must not match office prefix")
	}
	if MatchLANV6Prefix("240e:3b3::1", "fd00:abcd:") {
		t.Fatal("global ipv6 must not match office prefix")
	}
	if MatchLANV6Prefix("fd00:abcd::1", "") {
		t.Fatal("empty prefix must not match")
	}
}

func TestEnvRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "env")

	coreEnv := &Env{
		Role:            "core",
		WGAddr:          "172.31.250.1/24",
		WGSubnet:        "172.31.250.0/24",
		WGMTU:           1280,
		WGRelayEndpoint: "203.0.113.10:13345",
		IdleTimeout:     0,
		SocksPort:       1090,
	}
	if err := os.WriteFile(p, []byte(FormatEnv(coreEnv)), 0644); err != nil {
		t.Fatal(err)
	}
	got, err := LoadEnv(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.Role != "core" || got.IdleTimeout != 0 || got.SocksPort != 1090 || got.WGRelayEndpoint != "203.0.113.10:13345" {
		t.Fatalf("core roundtrip mismatch: %+v", got)
	}

	edgeEnv := &Env{
		Role:            "edge",
		EdgeAlias:       "laptop1",
		WGAddr:          "172.31.250.3/24",
		WGSubnet:        "172.31.250.0/24",
		WGMTU:           1280,
		CoreWGIP:        "172.31.250.1",
		CoreSSHHost:     "home-core",
		CoreUser:        "alice",
		EdgeListenPort:  51820,
		SignalHost:      "relay-box",
		SignalPort:      "12022",
		WGRelayEndpoint: "203.0.113.10:13345",
		LANV6Prefix:     "fd00:abcd:",
		EdgeAddrDir:     ".ssh/edge-addr",
	}
	if err := edgeEnv.ValidateEdge(); err != nil {
		t.Fatalf("expected valid edge env: %v", err)
	}
	badSameIP := *edgeEnv
	badSameIP.CoreWGIP = "172.31.250.3"
	if err := badSameIP.ValidateEdge(); err == nil {
		t.Fatal("expected error when CoreWGIP equals edge LocalIP")
	}
	badPortNone := *edgeEnv
	badPortNone.SignalPort = "none"
	if err := badPortNone.ValidateEdge(); err == nil {
		t.Fatal("expected SignalPort=none rejected")
	}
	for _, sentinel := range []string{"none", "NONE", "None"} {
		badHostNone := *edgeEnv
		badHostNone.SignalHost = sentinel
		err := badHostNone.ValidateEdge()
		if err == nil || !strings.Contains(err.Error(), "none") {
			t.Fatalf("expected SignalHost=%q rejected with explicit none hint, got %v", sentinel, err)
		}
	}
	missingSignalHost := *edgeEnv
	missingSignalHost.SignalHost = ""
	if err := missingSignalHost.ValidateEdge(); err == nil {
		t.Fatal("expected missing SignalHost rejected")
	}
	missingSignalPort := *edgeEnv
	missingSignalPort.SignalPort = ""
	if err := missingSignalPort.ValidateEdge(); err == nil {
		t.Fatal("expected missing SignalPort rejected")
	}
	// 仅有旧 RELAY_HOST / RELAY_PORT（缺少 SIGNAL_HOST / SIGNAL_PORT）必须被拒绝且不落盘旧键
	legacyOnly := strings.Join([]string{
		`WG_ROLE="edge"`,
		`EDGE_ALIAS="laptop1"`,
		`WG_ADDR="172.31.250.3/24"`,
		`WG_SUBNET="172.31.250.0/24"`,
		`CORE_WG_IP="172.31.250.1"`,
		`CORE_SSH_HOST="home-core"`,
		`RELAY_HOST="old-relay"`,
		`RELAY_PORT="12022"`,
	}, "\n") + "\n"
	if err := os.WriteFile(p, []byte(legacyOnly), 0644); err != nil {
		t.Fatal(err)
	}
	gotLegacyOnly, err := LoadEnv(p)
	if err != nil {
		t.Fatal(err)
	}
	if gotLegacyOnly.SignalHost != "" || gotLegacyOnly.SignalPort != "" {
		t.Fatalf("legacy RELAY_* must not populate SIGNAL_*: %+v", gotLegacyOnly)
	}
	if err := gotLegacyOnly.ValidateEdge(); err == nil {
		t.Fatal("env with only legacy RELAY_HOST/RELAY_PORT must fail ValidateEdge")
	}
	// 旧字段与新字段并存时保留新值，并在 FormatEnv 后剥离全部旧键
	legacyMixed := FormatEnv(edgeEnv) +
		"RELAY_HOST=\"old-relay\"\nRELAY_PORT=\"22222\"\n" +
		"SIGNAL_JUMPS=\"jump1 jump2\"\nCORE_LAN_IP=\"10.0.0.10\"\n"
	if err := os.WriteFile(p, []byte(legacyMixed), 0644); err != nil {
		t.Fatal(err)
	}
	gotEdge, err := LoadEnv(p)
	if err != nil {
		t.Fatal(err)
	}
	if gotEdge.SignalHost != "relay-box" || gotEdge.SignalPort != "12022" {
		t.Fatalf("expected SIGNAL_* preserved over legacy RELAY_*, got host=%q port=%q", gotEdge.SignalHost, gotEdge.SignalPort)
	}
	if gotEdge.CoreSSHHost != "home-core" || gotEdge.LANV6Prefix != "fd00:abcd:" || gotEdge.EdgeAddrDir != ".ssh/edge-addr" {
		t.Fatalf("edge roundtrip mismatch: %+v", gotEdge)
	}
	if err := gotEdge.ValidateEdge(); err != nil {
		t.Fatalf("legacy extra keys must not break ValidateEdge: %v", err)
	}
	formatted := FormatEnv(gotEdge)
	for _, deprecated := range []string{"RELAY_HOST", "RELAY_PORT", "SIGNAL_JUMPS", "CORE_LAN_IP"} {
		if strings.Contains(formatted, deprecated) {
			t.Fatalf("deprecated key %s must be stripped by FormatEnv:\n%s", deprecated, formatted)
		}
	}
}

func TestPeersLookup(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "peers.conf")
	pub := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	content := FormatPeers([]Peer{{Alias: "node1", IP: "172.31.250.2", PubKey: pub}})
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	peer, err := LookupPeer(p, "node1")
	if err != nil {
		t.Fatal(err)
	}
	if peer.IP != "172.31.250.2" || peer.PubKey != pub {
		t.Fatalf("unexpected peer: %+v", peer)
	}
	if _, err := LookupPeer(p, "missing"); !os.IsNotExist(err) {
		t.Fatalf("expected ErrNotExist, got %v", err)
	}
}

func TestDefaultPathsFixedAndSubnetFromCIDR4(t *testing.T) {
	t.Setenv("WGN_WG_BIN", "/tmp/evil-wg")
	t.Setenv("WGN_CONF_DIR", "/tmp/evil-conf")

	p := DefaultPaths()
	if p.WGBin != ManagedWGBin || p.WGGOBin != ManagedWGGOBin {
		t.Fatalf("DefaultPaths must force managed bins, got %+v", p)
	}
	if p.ConfDir != DefaultConfDir || p.CoreLog != CoreLogPath {
		t.Fatalf("DefaultPaths must stay fixed, got %+v", p)
	}

	sub, err := SubnetFromCIDR4("10.99.0.2/24")
	if err != nil || sub != "10.99.0.0/24" {
		t.Fatalf("unexpected subnet: %q (%v)", sub, err)
	}
	if _, err := SubnetFromCIDR4("bad"); err == nil {
		t.Fatal("expected invalid cidr error")
	}
}

func TestLaunchdLogPathIdempotentAndReadWGConfValue(t *testing.T) {
	got := LaunchdLogPath("/var/log/wireguard-net-core.log")
	if got != "/var/log/wireguard-net-core.launchd.log" {
		t.Fatalf("unexpected launchd log path: %q", got)
	}
	if LaunchdLogPath(got) != got {
		t.Fatalf("LaunchdLogPath must be idempotent, got %q", LaunchdLogPath(got))
	}

	dir := t.TempDir()
	conf := filepath.Join(dir, "wg0.conf")
	body := "[Interface]\nPrivateKey = PRIV=\n\n[Peer]\nPublicKeyExtra = WRONG=\nPublicKey = PUB=\n"
	if err := os.WriteFile(conf, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if v, err := ReadWGConfValue(conf, "PublicKey"); err != nil || v != "PUB=" {
		t.Fatalf("expected exact PublicKey match PUB=, got %q (%v)", v, err)
	}
	if v, err := ReadWGConfValue(conf, "PrivateKey"); err != nil || v != "PRIV=" {
		t.Fatalf("expected exact PrivateKey match PRIV=, got %q (%v)", v, err)
	}
	if _, err := ReadWGConfValue(conf, "Missing"); err == nil {
		t.Fatal("expected error for missing key")
	}
}

func TestFindUpstreamWGGOBinForExe(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Homebrew Cellar 布局：bin/wireguard-net + libexec/wireguard-go，并通过 prefix/bin/wgn 软链调用
	cellarBinDir := filepath.Join(root, "Cellar", "wireguard-net", "6.12.6", "bin")
	cellarLibexecDir := filepath.Join(root, "Cellar", "wireguard-net", "6.12.6", "libexec")
	prefixBinDir := filepath.Join(root, "bin")
	for _, d := range []string{cellarBinDir, cellarLibexecDir, prefixBinDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	cellarExe := filepath.Join(cellarBinDir, "wireguard-net")
	bundledLibexec := filepath.Join(cellarLibexecDir, "wireguard-go")
	for _, f := range []string{cellarExe, bundledLibexec} {
		if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	wgnLink := filepath.Join(prefixBinDir, "wgn")
	if err := os.Symlink(cellarExe, wgnLink); err != nil {
		t.Fatal(err)
	}
	if got := FindUpstreamWGGOBinForExe(wgnLink); got != bundledLibexec {
		t.Fatalf("expected Homebrew libexec wireguard-go %q, got %q", bundledLibexec, got)
	}

	// 2. 扁平解压目录布局：同目录下并列 wireguard-net 与 wireguard-go
	flatDir := filepath.Join(root, "tarball")
	if err := os.MkdirAll(flatDir, 0755); err != nil {
		t.Fatal(err)
	}
	flatExe := filepath.Join(flatDir, "wireguard-net")
	flatWGGO := filepath.Join(flatDir, "wireguard-go")
	for _, f := range []string{flatExe, flatWGGO} {
		if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if got := FindUpstreamWGGOBinForExe(flatExe); got != flatWGGO {
		t.Fatalf("expected sibling wireguard-go %q, got %q", flatWGGO, got)
	}

	// 3. 无随包 wireguard-go 时回退默认路径（优先 Homebrew opt libexec，绝不返回受管安装目标本身）
	lonelyDir := filepath.Join(root, "lonely")
	if err := os.MkdirAll(lonelyDir, 0755); err != nil {
		t.Fatal(err)
	}
	lonelyExe := filepath.Join(lonelyDir, "wireguard-net")
	if err := os.WriteFile(lonelyExe, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	validFallbacks := map[string]bool{
		DefaultBundledWGGOBin:                              true,
		"/usr/local/opt/wireguard-net/libexec/wireguard-go": true,
		DefaultWGGOBin:                                     true,
		"/usr/local/bin/wireguard-go":                      true,
	}
	got := FindUpstreamWGGOBinForExe(lonelyExe)
	if got == ManagedWGGOBin || !validFallbacks[got] {
		t.Fatalf("expected fallback system/bundled wireguard-go, got %q", got)
	}
	if gotManaged := FindUpstreamWGGOBinForExe(InstalledBin); gotManaged == ManagedWGGOBin || !validFallbacks[gotManaged] {
		t.Fatalf("must not treat ManagedWGGOBin itself as upstream source: %q", gotManaged)
	}
}
