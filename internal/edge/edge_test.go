package edge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adaex/wireguard-net/internal/config"
)

func TestBuildSignalRoutes(t *testing.T) {
	env := &config.Env{
		SignalHost:  "relay1",
		SignalPort:  "12022",
		CoreLANIP:   "10.0.0.5",
		SignalJumps: "jump1 jump2",
	}
	pref := &SignalRoute{Hop: "jump1", DstHost: "10.0.0.5", DstPort: "22"}
	routes := BuildSignalRoutes(env, pref)
	if len(routes) != 3 {
		t.Fatalf("expected 3 unique routes, got %d: %+v", len(routes), routes)
	}
	if routes[0] != *pref || routes[1].Label() != "relay1:12022" || routes[2].Hop != "jump2" {
		t.Fatalf("unexpected route order: %+v", routes)
	}
}

func TestReadWGModeAndTopInclude(t *testing.T) {
	dir := t.TempDir()
	frag := filepath.Join(dir, "wireguard-net.conf")
	_ = os.WriteFile(frag, []byte("# wireguard-net-mode: direct\nHost wg-core\n"), 0600)
	if ReadWGMode(frag) != "direct" {
		t.Fatalf("expected direct mode")
	}

	cfg := filepath.Join(dir, "config")
	_ = os.WriteFile(cfg, []byte("# comment\nInclude ~/.ssh/wireguard-net.conf\nHost foo\n"), 0600)
	if !hasTopSSHInclude(cfg) {
		t.Fatal("expected top include detected")
	}
	_ = os.WriteFile(cfg, []byte("Host foo\nInclude ~/.ssh/wireguard-net.conf\n"), 0600)
	if hasTopSSHInclude(cfg) {
		t.Fatal("include after Host must not count as top include")
	}
}

func TestIsUtunOnlyDetailAndCooldown(t *testing.T) {
	if !isUtunOnlyDetail("utun6/IPv4") || !isUtunOnlyDetail("utun4/IPv4,utun6/IPv4") {
		t.Fatal("expected utun-only true")
	}
	if isUtunOnlyDetail("en0/IPv6,utun6/IPv4") || isUtunOnlyDetail("") {
		t.Fatal("expected utun-only false")
	}

	dir := t.TempDir()
	now := time.Unix(1700001000, 0)
	_ = os.WriteFile(filepath.Join(dir, "failed-direct-v6"), []byte("1700000500 240e::1\n"), 0600)
	if !inDirectCooldown(dir, "240e::1", now) {
		t.Fatal("expected within cooldown")
	}
	if inDirectCooldown(dir, "240e::2", now) {
		t.Fatal("different ipv6 must not be in cooldown")
	}
	if inDirectCooldown(dir, "240e::1", now.Add(2000*time.Second)) {
		t.Fatal("expired cooldown must return false")
	}
}

func TestRenderWatcherPlist(t *testing.T) {
	xml := RenderWatcherPlist("/usr/local/libexec/wireguard-net/wireguard-net-watcher", "/Users/u/Library/Logs/wireguard-net-watcher.log")
	if !strings.Contains(xml, "<string>local.wireguard-net-watcher</string>") ||
		!strings.Contains(xml, "<string>/usr/local/libexec/wireguard-net/wireguard-net-watcher</string>") ||
		!strings.Contains(xml, "<string>/Users/u/Library/Logs/wireguard-net-watcher.launchd.log</string>") ||
		strings.Contains(xml, "<string>/Users/u/Library/Logs/wireguard-net-watcher.log</string>") {
		t.Fatalf("unexpected plist:\n%s", xml)
	}
}

func TestParseManagedMicrosocksPS(t *testing.T) {
	bin := config.ManagedMicrosocksBin
	sample := "" +
		"root    1001 " + bin + " -q -i 172.31.250.1 -p 1090\n" +
		"nobody  1002 /opt/homebrew/bin/microsocks -q -i 172.31.250.1 -p 1090\n" +
		"nobody  1003 " + bin + " -q -i 172.31.250.10 -p 1090\n" +
		"nobody  1004 " + bin + " -q -i 172.31.250.1 -p 10900\n" +
		"nobody  57009 " + bin + " -q -i 172.31.250.1 -p 1090\n"

	pid, user, ok := parseManagedMicrosocksPS(sample, bin, "172.31.250.1", 1090)
	if !ok || pid != 57009 || user != "nobody" {
		t.Fatalf("expected pid=57009 user=nobody, got ok=%v pid=%d user=%q", ok, pid, user)
	}
	if _, _, ok := parseManagedMicrosocksPS(sample, bin, "172.31.250.1", 1091); ok {
		t.Fatal("must not match wrong port")
	}
	if _, _, ok := parseManagedMicrosocksPS("root 1001 "+bin+" -q -i 172.31.250.1 -p 1090\n", bin, "172.31.250.1", 1090); ok {
		t.Fatal("must not match root-owned microsocks")
	}
}
