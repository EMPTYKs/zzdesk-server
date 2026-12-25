# ZZDesk 服务端（Server）

> 自建你的 ZZDesk 服务器，免费且开源。

ZZDesk 服务端包含 ID/中继服务器，用于自托管远程桌面服务：

- **hbbs** — ZZDesk 的 ID/rendezvous（会合）服务器
- **hbbr** — ZZDesk 的中继（relay）服务器
- **zzdesk-utils** — ZZDesk 命令行工具

[**配置与环境变量文档**](docs/environment-variables.md)

---

## 手动构建

```bash
cargo build --release
```

构建完成后，会在 `target/release` 目录下生成三个可执行文件：

- `hbbs` — ZZDesk ID/会合服务器
- `hbbr` — ZZDesk 中继服务器
- `zzdesk-utils` — ZZDesk 命令行工具

---

## Docker 镜像部署（GHCR）

镜像由 GitHub Actions 在推送版本 tag（如 `v1.0.2`）时自动构建并发布到 GitHub Container Registry，多架构支持 `linux/amd64`、`linux/arm64`、`linux/arm/v7`（s6 镜像另含 `linux/386`）：

- `ghcr.io/emptyks/zzdesk-server-s6` — **推荐**，s6 一体化镜像，一个容器同时运行 `hbbs` + `hbbr`
- `ghcr.io/emptyks/zzdesk-server` — classic 极简镜像（scratch），`hbbs`、`hbbr` 需分别运行两个容器

> 若 GHCR 包为私有，需要先 `docker login ghcr.io`；设为 Public 后任何人可直接 `docker pull`。

### 方式一：s6 一体化镜像（推荐）

1. 复制 `docker-compose.example.yml`，把 `RELAY` 中的 `YOUR_SERVER_IP` 改成你服务器的公网 IP 或域名（端口固定 `31117`）。
2. 启动：

```bash
docker compose -f docker-compose.example.yml up -d
```

或不用 compose 直接运行：

```bash
docker run -d --name zzdesk-server \
  -e RELAY=YOUR_SERVER_IP:31117 \
  -e RUST_LOG=info \
  -p 31115:31115 \
  -p 31116:31116 \
  -p 31116:31116/udp \
  -p 31117:31117 \
  -p 31118:31118 \
  -p 31119:31119 \
  -v ./data:/data \
  --restart unless-stopped \
  ghcr.io/emptyks/zzdesk-server-s6:latest
```

### 方式二：classic 双容器镜像

```yaml
services:
  hbbs:
    image: ghcr.io/emptyks/zzdesk-server:latest
    container_name: zzdesk-hbbs
    command: hbbs -r YOUR_SERVER_IP:31117
    ports:
      - "31115:31115"
      - "31116:31116"
      - "31116:31116/udp"
      - "31118:31118"
    volumes:
      - ./data:/root
    depends_on:
      - hbbr
    restart: unless-stopped

  hbbr:
    image: ghcr.io/emptyks/zzdesk-server:latest
    container_name: zzdesk-hbbr
    command: hbbr
    ports:
      - "31117:31117"
      - "31119:31119"
    volumes:
      - ./data:/root
    restart: unless-stopped
```

### 端口与防火墙

| 端口 | 协议 | 服务 | 说明 |
| --- | --- | --- | --- |
| 31115 | TCP | hbbs | NAT 类型测试 |
| 31116 | TCP + UDP | hbbs | ID 注册 / 打洞（UDP 必须放行） |
| 31117 | TCP | hbbr | 中继 |
| 31118 | TCP | hbbs | WebSocket rendezvous |
| 31119 | TCP | hbbr | WebSocket 中继 |

### 密钥说明

- 首次启动会在数据目录（s6 镜像 `/data`，classic 镜像 `/root`）自动生成 `id_ed25519`（私钥）与 `id_ed25519.pub`（公钥）。
- 客户端连接自建服务器时需要配置与服务端匹配的 Key：
  - 读取 `data/id_ed25519.pub` 的内容，填入客户端设置中的 Key / 公钥；
  - 或通过 s6 镜像的 `KEY_PUB` / `KEY_PRIV` 环境变量提供自己的密钥对（必须同时提供）；
  - 若客户端未填 Key，会使用内置默认公钥，此时服务端需使用与之配对的密钥对。
- `ENCRYPTED_ONLY=1`（s6 镜像）会给 hbbs、hbbr 追加 `-k _`，从数据目录加载密钥对并启用校验。

### 发布新镜像

推送版本 tag 即触发 CI 构建并发布（无需配置任何 Secrets，使用内置 `GITHUB_TOKEN`）：

```bash
git tag v1.0.2
git push origin v1.0.2
```

发布完成后，在 GitHub 仓库的 Packages 页面确认 `zzdesk-server-s6` / `zzdesk-server` 的可见性（供他人直接拉取需设为 Public）。

---

## 配置

`hbbs` 与 `hbbr` 可以通过命令行参数、环境变量或 `.env` / 配置文件进行配置。运行 `hbbs --help` 或 `hbbr --help` 查看全部可用参数。

### 常用配置项

| 配置项 | 参数 | 环境变量 | 适用对象 | 说明 |
| --- | --- | --- | --- | --- |
| Key | `-k` | `KEY` | hbbs、hbbr | `hbbs` 默认自动加载/生成一个 |
| 监听地址 | `-b` | `BIND` | hbbs、hbbr | 本地监听 IP 地址（默认所有网卡；需 1.1.17+） |
| 端口 | `-p` | `PORT` | hbbs、hbbr | 监听端口（hbbs `31116`，hbbr `31117`） |
| 中继服务器 | `-r` | `RELAY-SERVERS` | hbbs | 中继使用不同地址或非标准端口时覆盖 |
| 强制中继 | — | `ALWAYS_USE_RELAY` | hbbs | `Y` 表示禁用直连 |
| 日志级别 | — | `RUST_LOG` | hbbs、hbbr | 例如 `debug`（默认 `info`） |

完整的变量列表、文件/参数/环境变量优先级、数据库与中继带宽调优、Docker 镜像变量及示例，请参阅 **[docs/environment-variables.md](docs/environment-variables.md)**。

---

## 安装

