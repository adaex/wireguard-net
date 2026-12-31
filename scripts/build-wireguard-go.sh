#!/bin/bash
# 从固定上游 commit 构建带双栈 udpAddrPool 修复补丁的 wireguard-go（darwin/arm64）
# 用法：./scripts/build-wireguard-go.sh <output_path>
set -euo pipefail

OUT_BIN=${1:?usage: build-wireguard-go.sh <output_path>}
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
PATCH_FILE="$REPO_ROOT/patches/wireguard-go-dualstack-pool.patch"

WG_GO_REPO="https://github.com/WireGuard/wireguard-go.git"
WG_GO_COMMIT="b3bc704ef0ee21a36298601a9e1e5ff90377ac52"

if [ ! -f "$PATCH_FILE" ]; then
    echo "错误：补丁文件不存在：$PATCH_FILE" >&2
    exit 1
fi

OUT_DIR=$(dirname "$OUT_BIN")
mkdir -p "$OUT_DIR"
OUT_ABS="$(cd "$OUT_DIR" && pwd)/$(basename "$OUT_BIN")"

WORK_DIR=$(mktemp -d)
cleanup() {
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

git init -q "$WORK_DIR/src"
git -C "$WORK_DIR/src" remote add origin "$WG_GO_REPO"
git -C "$WORK_DIR/src" fetch --depth 1 origin "$WG_GO_COMMIT"
git -C "$WORK_DIR/src" checkout -q FETCH_HEAD

git -C "$WORK_DIR/src" apply --check "$PATCH_FILE"
git -C "$WORK_DIR/src" apply "$PATCH_FILE"

(
    cd "$WORK_DIR/src"
    go test -v -race -run TestStdNetBindSendIPv6AfterIPv4 ./conn
    if [ "$(uname -s)" = "Darwin" ]; then
        CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 \
            go build -trimpath -ldflags "-s -w" -o "$OUT_ABS" .
    else
        CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 \
            go build -trimpath -ldflags "-s -w" -o "$OUT_ABS" .
    fi
)

if [ "$(uname -s)" = "Darwin" ]; then
    codesign --force --sign - --identifier local.wireguard-net.wireguard-go "$OUT_ABS"
    "$OUT_ABS" --version | head -n 1
fi
