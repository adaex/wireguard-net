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
