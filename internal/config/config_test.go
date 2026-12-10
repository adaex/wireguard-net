package config

import (
	"os"
	"path/filepath"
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
		SignalJumps:     "jump1 jump2",
		CoreLANIP:       "10.0.0.10",
		WGRelayEndpoint: "203.0.113.10:13345",
		LANV6Prefix:     "fd00:abcd:",
		EdgeAddrDir:     ".ssh/edge-addr",
	}
	if err := edgeEnv.ValidateEdge(); err != nil {
		t.Fatalf("expected valid edge env: %v", err)
	}
	if err := os.WriteFile(p, []byte(FormatEnv(edgeEnv)), 0644); err != nil {
		t.Fatal(err)
	}
	gotEdge, err := LoadEnv(p)
	if err != nil {
		t.Fatal(err)
	}
	if gotEdge.CoreSSHHost != "home-core" || gotEdge.LANV6Prefix != "fd00:abcd:" || gotEdge.EdgeAddrDir != ".ssh/edge-addr" {
		t.Fatalf("edge roundtrip mismatch: %+v", gotEdge)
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
