# ZZDesk Server

> **项目来源 / Upstream attribution**
>
> ZZDesk Server 是基于 [RustDesk Server](https://github.com/rustdesk/rustdesk-server) 开发并独立维护的开源衍生项目，并非 RustDesk 官方服务端，也不代表原项目的认可或支持。感谢原项目及其所有贡献者。上游代码版权归原权利人所有，第三方组件遵循各自的许可证和版权声明。
>
> 本项目已对上游代码进行修改，包括 TLS/WSS 接入、签名连接协调、直连安全策略及部署配置等。版本 1.0.3（2026-12-30）的修改记录见 [CHANGELOG-1.0.3](docs/CHANGELOG-1.0.3.md)。ZZDesk Server 依照 [GNU AGPL-3.0](LICENSE) 分发；对应客户端源码见 [ZZDesk](https://github.com/EMPTYKs/zzdesk)。
>
> ZZDesk Server is an independently maintained fork of RustDesk Server, not an official RustDesk release or an endorsed product. We thank the upstream authors and contributors. Upstream copyrights and applicable third-party licenses remain in effect. See the linked changelog and license for modification history and distribution terms.

TLS / WSS / WebRTC：[部署、证书续期及客户端接入](docs/tls-webrtc-deployment.md) · [签名协议](docs/rtc-control-v1.md) · [服务端公钥迁移](docs/key-migration.md) · [UDP/IPv6 安全打洞](docs/udp-punch-security.md)（新部署使用 deploy/tls 示例，现有安装增量适配）。

ZZDesk Server 为自建远程桌面提供设备注册、连接协调和流量中继。两台设备通过 ID 建立连接时，服务端会协助它们尝试直连。直连失败时，会话可通过中继服务器转发。

[快速部署](#快速部署) · [端口与防火墙](#端口与防火墙) · [客户端配置](#客户端配置) · [运行维护](#运行维护) · [源码构建](#源码构建) · [发布与升级](docs/plan_deploy_release.md)

| 组件 | 职责 |
| --- | --- |
| `hbbs` | 注册设备 ID，协调连接，向客户端提供中继地址 |
| `hbbr` | 在需要中继时转发会话流量 |
| `zzdesk-utils` | 提供密钥对校验等命令行工具 |

## 快速部署

以下示例使用 Linux、Docker Compose 和 [s6 一体化模板](docker-compose.example.yml)。一个容器同时运行 ID 服务和中继服务。请准备一个两端设备都能访问的服务器地址，并按下表配置防火墙和云安全组。

### 1. 准备配置

在仓库根目录执行以下命令。示例将部署文件放在独立目录，方便升级和备份。

```bash
mkdir -p ~/zzdesk-server/data
cp docker-compose.example.yml ~/zzdesk-server/compose.yml
cd ~/zzdesk-server
chmod 700 data
```

编辑 `compose.yml`，将 `RELAY=YOUR_SERVER_IP:31117` 改为实际中继地址，例如 `RELAY=relay.example.com:31117`。如果两项服务共用一台服务器，填写该服务器的域名或 IP。公网访问时，使用客户端可访问的公网地址。

### 2. 启动并检查

```bash
docker compose config -q
docker compose up -d
docker compose ps
docker compose logs --tail=80
```

确认容器持续运行，日志中能看到两个服务的监听端口。若镜像包为私有，请先通过 `docker login ghcr.io` 登录有拉取权限的账户。

### 3. 获取公钥

默认配置下，首次启动时 `hbbs` 会在数据目录生成密钥对。查看公钥并复制完整内容。

```bash
sudo cat ./data/id_ed25519.pub
```

将公钥提供给客户端用户。私钥 `id_ed25519` 仅保存在服务器和受保护的备份中。已有密钥对时，可在首次启动前将两个文件放入 `data/`，或按[配置参考](docs/environment-variables.md)使用 Docker secrets。

## 端口与防火墙

| 端口 | 协议 | 服务 | 用途 |
| --- | --- | --- | --- |
| 31115 | TCP | hbbs | NAT 类型检测 |
| 31116 | TCP、UDP | hbbs | ID 注册、连接协调和打洞 |
| 31117 | TCP | hbbr | 会话中继 |
| 31118 | TCP | hbbs | WebSocket 连接协调 |
| 31119 | TCP | hbbr | WebSocket 中继 |

原生客户端使用前三项。使用 WebSocket 时还需开放后两项。服务器位于路由器后方时，按相同协议配置端口转发。特别检查 `31116/udp`，TCP 连通性测试只能验证同端口的 TCP 服务。

## 客户端配置

在两台 ZZDesk 设备上打开「设置 → 网络 → ID/中继服务器」，填写同一套配置。

| 字段 | 示例 | 填写规则 |
| --- | --- | --- |
| ID 服务器 | `id.example.com:31116` | 填写实际的 hbbs 地址 |
| 中继服务器 | `relay.example.com:31117` | 填写实际的 hbbr 地址，与 `RELAY` 一致 |
| Key | `id_ed25519.pub` 的内容 | 粘贴完整公钥，避免多余空格 |

保存后，确认两台设备均已就绪。在控制端输入对方 ID，完成授权并检查远程画面。再用强制中继方式建立一次连接，在服务端日志中核对中继活动。

## 运行维护

在包含 `compose.yml` 的目录执行下列命令。

| 操作 | 命令 |
| --- | --- |
| 查看状态 | `docker compose ps` |
| 跟踪日志 | `docker compose logs -f --tail=100` |
| 应用配置修改 | `docker compose up -d` |
| 停止服务 | `docker compose stop` |
| 恢复服务 | `docker compose start` |

默认数据目录为宿主机的 `./data`，在 s6 容器中挂载到 `/data`。升级前安排维护窗口，停止服务并备份整个目录，包括数据库、密钥及配置。详细步骤见[发布、升级与回滚](docs/plan_deploy_release.md)。

### 常用配置

| 配置项 | 用途 |
| --- | --- |
| `RELAY` | s6 镜像传给 `hbbs -r` 的中继地址 |
| `ENCRYPTED_ONLY=1` | s6 为两个服务追加 `-k _`，启用中继密钥校验 |
| `ALWAYS_USE_RELAY=Y` | 由 hbbs 强制会话使用中继，会增加服务器带宽消耗 |
| `RUST_LOG=info` | 设置日志级别，需在进程启动前设置 |
| `DB_URL` | hbbs 的 SQLite 数据库路径，默认 `./db_v2.sqlite3` |

默认情况下，hbbs 加载或生成密钥对，hbbr 的密钥校验默认关闭。双容器部署需要校验中继密钥时，为 hbbr 指定 `-k _` 并让两项服务读取同一套密钥。完整参数、优先级和带宽限制见[配置与环境变量](docs/environment-variables.md)。

### 常见问题

- **设备离线**时，检查 ID 地址、`31116/tcp` 和 `31116/udp` 是否可达，核对两端公钥。
- **直连正常但中继失败**时，检查 `RELAY` 是否指向客户端可访问的地址，并核对 `31117/tcp` 和 hbbr 日志。
- **重建后提示密钥不匹配**时，检查数据卷挂载路径，确认当前公钥与部署前的备份一致。
- **容器反复重启**时，检查端口占用、目录权限和密钥文件是否成对存在。

## 源码构建

安装 Rust 稳定版工具链和平台所需的编译工具，在仓库根目录执行以下命令。

```bash
cargo build --release --locked
cargo test --locked
```

构建产物位于 `target/release/`。在 Linux 上可用 `./target/release/hbbs --help` 和 `./target/release/hbbr --help` 查看参数。两项服务的工作目录决定默认数据库和密钥文件的位置。

## 镜像与发布

| 镜像 | 部署方式 |
| --- | --- |
| `ghcr.io/emptyks/zzdesk-server-s6` | 单容器，数据目录 `/data` |
| `ghcr.io/emptyks/zzdesk-server` | 两个容器分别运行 `hbbs` 和 `hbbr`，共享数据目录 `/root` |

[构建工作流](.github/workflows/build.yaml) 在推送版本标签时构建二进制文件并向 GHCR 发布镜像。两种镜像均支持 Linux amd64、arm64 和 arm/v7，s6 还支持 386。双容器示例和版本切换步骤见[发布指南](docs/plan_deploy_release.md)。

## 许可与反馈

ZZDesk Server 采用 GNU Affero General Public License v3.0（AGPL-3.0），详见 [LICENSE](LICENSE)。问题反馈请提交至 [GitHub Issues](https://github.com/EMPTYKs/zzdesk-server/issues)，附上版本、部署方式及脱敏后的日志。


## 诊断日志（1.0.4）

[服务端日志规范与排查方法](docs/transport-diagnostics.md) · [1.0.4 更新说明](docs/CHANGELOG-1.0.4.md)
