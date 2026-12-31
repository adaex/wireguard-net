#!/bin/bash
# 在本地 macOS arm64 上运行测试、构建签名产物、发布 GitHub Release（可选同步更新 Homebrew Tap）
# 用法：./scripts/release.sh <v6.12.x> [tap_dir]
set -euo pipefail

VERSION=${1:?usage: release.sh <v6.12.x> [tap_dir]}
TAP_DIR=${2:-}

if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
    echo "错误：非法版本号格式：${VERSION}（期望 vX.Y.Z）" >&2
    exit 2
fi

if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
    echo "错误：本地发版需在 macOS arm64 上执行（含 IOKit/SCDynamicStore CGO 与 codesign 签名）" >&2
    exit 1
fi

for cmd in git go codesign python3 gh shasum tar; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "错误：缺少依赖命令：$cmd" >&2
        exit 1
    fi
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

if [ -n "$(git status --porcelain)" ]; then
    echo "错误：工作树存在未提交改动，请先提交或清理后再发版" >&2
    exit 1
fi

if gh release view "$VERSION" >/dev/null 2>&1; then
    echo "错误：GitHub Release ${VERSION} 已存在" >&2
    exit 1
fi

if git rev-parse -q --verify "refs/tags/${VERSION}" >/dev/null 2>&1; then
    TAG_COMMIT=$(git rev-list -n 1 "$VERSION")
    HEAD_COMMIT=$(git rev-parse HEAD)
    if [ "$TAG_COMMIT" != "$HEAD_COMMIT" ]; then
        echo "错误：本地 tag ${VERSION} 指向 ${TAG_COMMIT}，与当前 HEAD (${HEAD_COMMIT}) 不一致" >&2
        exit 1
    fi
fi

echo "==> 1/5 运行全套测试..."
go test -count=1 -race ./...
go vet ./...
python3 relay/relay_test.py

DIST_DIR=$(mktemp -d)
cleanup() {
    rm -rf "$DIST_DIR"
}
trap cleanup EXIT

PKG_DIR="$DIST_DIR/pkg"
mkdir -p "$PKG_DIR"
ASSET="wireguard-net_${VERSION}_darwin_arm64.tar.gz"

echo "==> 2/5 编译并签名 wireguard-net (${VERSION}) 与补丁 wireguard-go..."
CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 \
    go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" \
    -o "$PKG_DIR/wireguard-net" ./cmd/wireguard-net
codesign --force --sign - --identifier local.wireguard-net "$PKG_DIR/wireguard-net"

GOT_VER=$("$PKG_DIR/wireguard-net" version)
if [ "$GOT_VER" != "$VERSION" ]; then
    echo "错误：编译产物的版本号为 ${GOT_VER}，与期望 ${VERSION} 不一致" >&2
    exit 1
fi

"$SCRIPT_DIR/build-wireguard-go.sh" "$PKG_DIR/wireguard-go"

echo "==> 3/5 打包并计算 SHA256..."
cp LICENSE README.md "$PKG_DIR/"
tar -C "$PKG_DIR" -czf "$DIST_DIR/$ASSET" wireguard-net wireguard-go LICENSE README.md
(cd "$DIST_DIR" && shasum -a 256 "$ASSET" > checksums.txt)
cat "$DIST_DIR/checksums.txt"

echo "==> 4/5 推送分支与标签 ${VERSION}..."
if ! git rev-parse -q --verify "refs/tags/${VERSION}" >/dev/null 2>&1; then
    git tag -a "$VERSION" -m "$VERSION"
fi
git push origin HEAD
git push origin "refs/tags/${VERSION}"

echo "==> 5/5 发布 GitHub Release ${VERSION}..."
gh release create "$VERSION" \
    "$DIST_DIR/$ASSET" \
    "$DIST_DIR/checksums.txt" \
    --title "$VERSION" \
    --generate-notes

echo "✓ GitHub Release ${VERSION} 已发布"

if [ -n "$TAP_DIR" ]; then
    "$SCRIPT_DIR/update-tap.sh" "$VERSION" "$TAP_DIR"
else
    echo "下一步：运行 ./scripts/update-tap.sh ${VERSION} [tap_dir] 更新 Homebrew Tap"
fi
