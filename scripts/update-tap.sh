#!/bin/bash
# 根据 GitHub Release 产物更新本地 homebrew-tap 中的 Formula/wireguard-net.rb
# 用法：./scripts/update-tap.sh <v6.12.x> [tap_dir]
set -euo pipefail

VERSION=${1:?usage: update-tap.sh <v6.12.x> [tap_dir]}
if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
    echo "错误：非法版本号格式：${VERSION}（期望 vX.Y.Z）" >&2
    exit 2
fi

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PARENT_DIR=$(cd "$SCRIPT_DIR/../.." && pwd)
DEFAULT_TAP_DIR="${PARENT_DIR}/adaex--homebrew-tap"
if [ ! -d "$DEFAULT_TAP_DIR" ]; then
    DEFAULT_TAP_DIR="${PARENT_DIR}/homebrew-tap"
fi
TAP_DIR=${2:-${HOMEBREW_TAP_DIR:-"$DEFAULT_TAP_DIR"}}
if [ ! -d "$TAP_DIR/.git" ] && [ ! -d "$TAP_DIR/Formula" ]; then
    echo "错误：目标 homebrew-tap 目录不存在或不是有效的 tap 仓库：${TAP_DIR}（请传入 tap_dir 或设置 HOMEBREW_TAP_DIR）" >&2
    exit 1
fi
VER_NO_V=${VERSION#v}
ASSET="wireguard-net_${VERSION}_darwin_arm64.tar.gz"
URL="https://github.com/adaex/wireguard-net/releases/download/${VERSION}/${ASSET}"

TMP_SUM=$(mktemp)
TMP_RB=""
cleanup() {
    rm -f "$TMP_SUM"
    if [ -n "$TMP_RB" ]; then
        rm -f "$TMP_RB"
    fi
}
trap cleanup EXIT

gh release download "$VERSION" --repo adaex/wireguard-net -p checksums.txt -O "$TMP_SUM" --clobber
SHA=$(awk -v a="$ASSET" '$2 == a { print $1 }' "$TMP_SUM")
if [[ ! "$SHA" =~ ^[0-9a-f]{64}$ ]]; then
    echo "错误：checksums.txt 中 ${ASSET} 对应 sha256 非法：${SHA:-<空>}" >&2
    exit 1
fi

mkdir -p "$TAP_DIR/Formula"
TMP_RB=$(mktemp "$TAP_DIR/Formula/.wireguard-net.rb.tmp.XXXXXX")
cat > "$TMP_RB" <<EOF
class WireguardNet < Formula
  desc "Dynamic dual-stack WireGuard tunnel & macOS auto-healing daemon"
  homepage "https://github.com/adaex/wireguard-net"
  url "${URL}"
  version "${VER_NO_V}"
  sha256 "${SHA}"
  license "MIT"

  depends_on arch: :arm64
  depends_on :macos
  depends_on "wireguard-tools"

  def install
    bin.install "wireguard-net"
    bin.install_symlink "wireguard-net" => "wgn"
    libexec.install "wireguard-go" if File.exist?("wireguard-go")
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
    assert_match version.to_s, shell_output("#{bin}/wgn version")
    assert_match "wireguard-go", shell_output("#{libexec}/wireguard-go --version") if (libexec/"wireguard-go").exist?
  end
end
EOF
chmod 644 "$TMP_RB"
mv -f "$TMP_RB" "$TAP_DIR/Formula/wireguard-net.rb"
TMP_RB=""

echo "✓ 已更新 ${TAP_DIR}/Formula/wireguard-net.rb (${VERSION}, sha256=${SHA})"
