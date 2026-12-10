#!/bin/bash
# 根据 GitHub Release 产物更新本地 ~/space/homebrew-tap 中的 Formula/wireguard-net.rb
# 用法：./scripts/update-tap.sh <v6.12.x> [tap_dir]
set -euo pipefail

VERSION=${1:?usage: update-tap.sh <v6.12.x> [tap_dir]}
TAP_DIR=${2:-"$HOME/space/homebrew-tap"}
VER_NO_V=${VERSION#v}
ASSET="wireguard-net_${VERSION}_darwin_arm64.tar.gz"
URL="https://github.com/adaex/wireguard-net/releases/download/${VERSION}/${ASSET}"

CHECKSUMS=$(gh release view "$VERSION" --repo adaex/wireguard-net --json assets -q '.assets[] | select(.name=="checksums.txt") | .url')
if [ -z "$CHECKSUMS" ]; then
    echo "错误：未在 adaex/wireguard-net ${VERSION} 找到 checksums.txt" >&2
    exit 1
fi

TMP_SUM=$(mktemp)
trap 'rm -f "$TMP_SUM"' EXIT
gh release download "$VERSION" --repo adaex/wireguard-net -p checksums.txt -O "$TMP_SUM" --clobber
SHA=$(awk -v a="$ASSET" '$2 == a { print $1 }' "$TMP_SUM")
if [ -z "$SHA" ]; then
    echo "错误：checksums.txt 中未找到 ${ASSET}" >&2
    exit 1
fi

mkdir -p "$TAP_DIR/Formula"
cat > "$TAP_DIR/Formula/wireguard-net.rb" <<EOF
class WireguardNet < Formula
  desc "Dynamic dual-stack WireGuard tunnel & macOS auto-healing daemon"
  homepage "https://github.com/adaex/wireguard-net"
  version "${VER_NO_V}"
  license "MIT"

  depends_on :macos
  depends_on arch: :arm64
  depends_on "wireguard-tools"

  url "${URL}"
  sha256 "${SHA}"

  def install
    bin.install "wireguard-net"
    bin.install_symlink "wireguard-net" => "wgn"
  end

  def caveats
    <<~EOS
      Homebrew 仅安装无特权 CLI（wireguard-net / wgn）。
      首次部署或升级系统级守护与 sudoers 时，请执行：
        core 节点：sudo wgn install core [选项]
        edge 节点：sudo wgn install edge [选项]
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/wireguard-net version")
  end
end
EOF

echo "✓ 已更新 ${TAP_DIR}/Formula/wireguard-net.rb (${VERSION}, sha256=${SHA})"
