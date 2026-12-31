package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adaex/wireguard-net/internal/config"
)

func TestRenderCoreWGConf(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "endpoints"), 0700)
	_ = os.WriteFile(filepath.Join(dir, "private.key"), []byte("PRIVKEY123=\n"), 0600)
	pub := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	peers := config.FormatPeers([]config.Peer{{Alias: "edge1", IP: "172.31.250.2", PubKey: pub}})
	_ = os.WriteFile(filepath.Join(dir, "peers.conf"), []byte(peers), 0600)
	_ = os.WriteFile(filepath.Join(dir, "endpoints", "edge1"), []byte("[240e::1]:51820\n"), 0600)

	paths := config.Paths{ConfDir: dir}
	staticConf, err := RenderCoreWGConf(paths, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(staticConf, "Endpoint =") || !strings.Contains(staticConf, "AllowedIPs = 172.31.250.2/32") {
		t.Fatalf("unexpected static conf:\n%s", staticConf)
	}

	liveConf, err := RenderCoreWGConf(paths, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(liveConf, "Endpoint = [240e::1]:51820") || !strings.Contains(liveConf, "PersistentKeepalive = 25") {
		t.Fatalf("unexpected live conf:\n%s", liveConf)
	}
}

func TestRewriteEdgeWGConfAndRenderCorePlist(t *testing.T) {
	dir := t.TempDir()
	paths := config.Paths{ConfDir: dir}
	orig := RenderEdgeWGConf("AAAA=", 51820, "BBBB=", "172.31.250.1")
	if err := os.WriteFile(paths.WGConf(), []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	if err := rewriteEdgeWGConf(paths, &config.Env{CoreWGIP: "10.99.0.1", EdgeListenPort: 51820}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(paths.WGConf())
	if !strings.Contains(string(got), "AllowedIPs = 10.99.0.1/32") || strings.Contains(string(got), "172.31.250.1/32") {
		t.Fatalf("unexpected updated wg0.conf:\n%s", string(got))
	}

	plist := renderCorePlist(config.CoreBin, "/var/log/wireguard-net-core.log")
	if !strings.Contains(plist, "/var/log/wireguard-net-core.launchd.log") ||
		strings.Contains(plist, "<string>/var/log/wireguard-net-core.log</string>") {
		t.Fatalf("expected separate launchd log path in plist:\n%s", plist)
	}
}

func TestParseEdgeFlagsSignalHostValidation(t *testing.T) {
	for _, sentinel := range []string{"none", "NONE", "None"} {
		if _, rc := parseEdgeFlags([]string{"--signal-host", sentinel}); rc != 2 {
			t.Fatalf("expected --signal-host %q rejected with rc=2, got %d", sentinel, rc)
		}
	}
	if _, rc := parseEdgeFlags([]string{"--signal-port", "none"}); rc != 2 {
		t.Fatalf("expected --signal-port none rejected with rc=2, got %d", rc)
	}
	flags, rc := parseEdgeFlags([]string{"--signal-host", "relay-box", "--signal-port", "12022"})
	if rc != 0 {
		t.Fatalf("expected valid signal flags accepted, got rc=%d", rc)
	}
	env := &config.Env{}
	for _, fn := range flags.overrides {
		fn(env)
	}
	if env.SignalHost != "relay-box" || env.SignalPort != "12022" {
		t.Fatalf("unexpected parsed signal env: %+v", env)
	}
}
