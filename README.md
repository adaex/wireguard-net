# wireguard-net

面向 macOS 的动态双栈 WireGuard 隧道与自愈守护工具（命令：`wireguard-net`，短别名：`wgn`），配套 Linux 极简 L4 UDP 盲中继（`relay/wireguard-net-relay.c`）

## 架构特点

- **单 Go 二进制（零第三方依赖）**：统一承担 CLI、core 守护、edge 唤醒/换网自愈守护（`IOKit` + `SCDynamicStore`）、提权控制与安装配对；按 `argv[0]` 分发锁死最小权限边界
- **优先 IPv6 直连，自动降级盲中继**：使用内核无发包 UDP6 `connect`（RFC 6724）精准取当前出站公网 IPv6；无公网 IPv6 或直连被拦时无缝切至 L4 UDP 盲中继
- **零密钥盲中继**：`relay/wireguard-net-relay.c` 纯 C99 实现，仅按 WireGuard 帧头索引单播转发密文包，中转机不持有任何密钥、不加入私网，常驻内存低于 100 KB
- **安全提权隔离**：Homebrew 仅提供用户态 CLI（`/opt/homebrew/bin/{wireguard-net,wgn}`）与随包修复版 `wireguard-go`（`libexec/wireguard-go`，修复上游双栈 `udpAddrPool` IPv6 截断缺陷）；`sudo wgn install` 将受管二进制复制到 `root:wheel 0755` 的 `/usr/local/libexec/wireguard-net/` 并执行固定 `codesign --identifier local.wireguard-net*`，`sudoers` 仅放行 root 实体硬链接的最小白名单动作
- **macOS 友好与自愈**：
  - `IORegisterForSystemPower` 仅响应真实唤醒（过滤合盖 DarkWake），唤醒 1s 去抖快速恢复（最多顺延至 2s），换网 3s 去抖防振荡
  - `SCDynamicStore` 同时监听 `Global/IPv4`、`Global/IPv6`、`Interface/en[0-9]+/IPv6`、`Interface/utun[0-9]+/IPv4`
  - LaunchAgent/LaunchDaemon 升级统一采用 `bootout` + `bootstrap`（避免 macOS LWCR 签名失效崩溃）
  - 内置 1 MiB 实时滚动日志
  - core 侧支持 `nobody` 降权托管 `microsocks`（严格仅绑定 WireGuard 私网 IP）与可配置对端离线止损（默认 3600s）
  - edge 侧支持通过 `LAN_V6_PREFIX` 精准识别指定内网前缀（清理残留隧道并退 `3`），普通家用 ULA 不误杀、直接切盲中继

## 安装

```bash
brew tap adaex/tap
brew install wireguard-net
```

安装后同时提供全称 `wireguard-net` 与短别名 `wgn`，并自动安装依赖 `wireguard-tools`

## 快速部署

### 1. 部署 core 节点（常驻主机）

```bash
sudo wgn install core \
  --relay-endpoint <中继IP:端口> \
  --socks-port 1090 \
  --idle-timeout 3600
```

服务注册为系统级 LaunchDaemon `local.wireguard-net-core`，日志位于 `/var/log/wireguard-net-core.log`

### 2. 部署 edge 节点（笔记本）

```bash
sudo wgn install edge \
  --alias laptop1 \
  --ip 172.31.250.2 \
  --core-pub '<core公钥>' \
  --core-ssh-host wg-core \
  --signal-host <信令中转别名> \
  --signal-port 12022 \
  --relay-endpoint <中继IP:端口>
```

`--signal-host` 与 `--signal-port` 为 edge 向 core 上报端点的必填信令参数（不可传 `none`）。若从旧版本原地升级且 `/etc/wireguard-net/env` 缺少信令字段，可先一次性补齐参数（保留现有密钥与 `wg0.conf`，无需重新配对）：

```bash
sudo wgn install edge \
  --user <用户名> \
  --signal-host <信令中转别名> \
  --signal-port 12022
```

在 core 上完成配对：

```bash
sudo wgn install add-peer laptop1 172.31.250.2 '<edge公钥>'
```

在 `~/.ssh/config` 顶部（所有 `Host`/`Match` 块之前）加入：

```sshconfig
Include ~/.ssh/wireguard-net.conf
```

### 3. 日常使用

```bash
wgn up       # 拉起隧道并启用 local.wireguard-net-watcher 自愈守护
wgn status   # 查看状态、模式、IPv6、SSH 路由与连通实测
wgn down     # 关闭隧道、停止自愈守护并通知 core 清理保活
```

### 4. 部署 Linux UDP 盲中继（可选）

```bash
sudo ./relay/install-relay.sh install --port 13345
```

服务注册为 `wireguard-net-relay.service`（`User=nobody`，`MemoryMax=16M`）

## 开发与测试

```bash
go test -v -race ./...
python3 relay/relay_test.py
```

## 版本约定

版本号采用 `v<年>.<月>.<序列号>`（年份从 2020 起算，如 2026 年 12 月首版为 `v6.12.1`）
