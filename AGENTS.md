# AGENTS.md

`wireguard-net`（`wgn`）为公开工具仓，负责 macOS 动态双栈 WireGuard 隧道与 Linux L4 UDP 盲中继

## 安全与脱敏红线

- 公开仓严禁写入任何私钥、真实公网/内网 IP、个人主机别名、公司名称或特定办公网前缀；所有环境差异必须通过 `/etc/wireguard-net/env` 与命令行参数注入
- `relay/wireguard-net-relay.c` 保持无密钥 L4 盲中继，仅以 `nobody` 运行，不引入密钥或私网路由
- `microsocks` 仅允许在 core 侧以 `nobody` 降权绑定到 WireGuard 本地私网 IP，严禁监听 `0.0.0.0`
- `sudoers` 仅放行 `/usr/local/libexec/wireguard-net/` 下 root 实体二进制的最小白名单动作，绝不放行 `/opt/homebrew/bin/` 下用户可写路径
- 更新系统二进制后必须固定 `codesign --force --sign - --identifier local.wireguard-net`，且所有 LaunchAgent/LaunchDaemon 升级使用 `bootout` + `bootstrap`（禁止 `kickstart -k`）

## 开发与测试

- `go.mod` 保持零第三方依赖，仅使用 Go 标准库与 macOS 系统框架（CoreFoundation / IOKit / SystemConfiguration）
- 修改 Go 代码后运行 `go test -v -race ./...`
- 修改 `relay/wireguard-net-relay.c` 后运行 `python3 relay/relay_test.py`
- 测试必须使用临时目录与 mock 替身，严禁污染真实 `/etc/wireguard-net`、`/var/run/wireguard` 或真实 launchd 服务

## 发布

1. 日常 CI 仅在 `ubuntu-latest` 运行跨平台测试、构建与 C 盲中继单测（不依赖云端 macOS runner）
2. 发版在本地 macOS arm64 上运行 `./scripts/release.sh v6.12.x [tap_dir]`：自动执行全套 `-race` 与 C 盲中继测试、编译并固定签名 `wireguard-net` 与补丁版 `wireguard-go`、推送 tag、发布 GitHub Release（含 `checksums.txt`），传入 `tap_dir` 时同步更新 Homebrew Tap Formula
3. 核对并提交推送 Homebrew Tap 后，各机执行 `brew upgrade wireguard-net` 与 `sudo wgn install <core|edge>` 原地重载验收
