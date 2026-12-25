# ZZDesk Server 发布、升级与回滚

本指南适用于通过 GitHub Actions 发布镜像，以及使用 Docker Compose 管理的 ZZDesk 服务。首次部署请先阅读[服务端指南](../README.md)。

## 发布版本

1. 核对 [Cargo.toml](../Cargo.toml) 中的版本号和本次变更，运行 `cargo test --locked` 和 `cargo build --release --locked`。
2. 确认待发布提交和标签名称。下例以 `v1.0.2` 为例，请替换为本次尚未使用的版本号。

   ```bash
   git tag -a v1.0.2 -m "ZZDesk Server v1.0.2"
   git push origin refs/tags/v1.0.2
   ```

3. 在 [Actions](https://github.com/EMPTYKs/zzdesk-server/actions) 中检查 [build 工作流](../.github/workflows/build.yaml)。Linux amd64 构建产物 `binaries-linux-amd64` 包含 `hbbs`、`hbbr` 和 `zzdesk-utils`。
4. 核对 GHCR 上的两个镜像及其架构清单。工作流使用内置 `GITHUB_TOKEN` 和 `packages: write` 权限发布版本标签、主版本标签和 `latest`。

   ```bash
   docker buildx imagetools inspect ghcr.io/emptyks/zzdesk-server-s6:v1.0.2
   docker buildx imagetools inspect ghcr.io/emptyks/zzdesk-server:v1.0.2
   ```

生产环境建议固定版本标签或镜像摘要，便于确定回滚目标。

## 双容器部署示例

使用 classic 镜像时，两个服务共享 `./data`。下例使用默认端口和密钥文件模式。将 `relay.example.com` 替换为客户端可访问的中继地址，并按需替换镜像版本。

```yaml
services:
  hbbs:
    image: ghcr.io/emptyks/zzdesk-server:v1.0.2
    command: ["hbbs", "-r", "relay.example.com:31117", "-k", "_"]
    ports:
      - "31115:31115"
      - "31116:31116"
      - "31116:31116/udp"
      - "31118:31118"
    volumes:
      - ./data:/root
    restart: unless-stopped
  hbbr:
    image: ghcr.io/emptyks/zzdesk-server:v1.0.2
    command: ["hbbr", "-k", "_"]
    ports:
      - "31117:31117"
      - "31119:31119"
    volumes:
      - ./data:/root
    restart: unless-stopped
```

首次启动时，先运行 `docker compose up -d hbbs`，确认 `data/id_ed25519.pub` 已生成，再运行 `docker compose up -d hbbr`。这样两项服务会使用同一套密钥。已有部署请沿用当前的密钥配置和数据卷路径。

## 升级现有部署

以下命令以 `compose.yml` 和 `./data` 为例。若使用其他文件名或挂载路径，先替换对应路径。重建容器会中断正在使用的中继会话，请安排维护窗口。

1. 在部署目录记录当前镜像和配置。若使用 `latest`，先记录实际镜像摘要，确保旧版本仍可用。

   ```bash
   docker compose images
   docker compose ps
   cp compose.yml compose.yml.pre-upgrade
   ```

2. 修改 `compose.yml` 中的镜像版本。双容器部署应同时更新两个服务。先校验配置并拉取镜像。

   ```bash
   docker compose config -q
   docker compose pull
   ```

3. 停止服务并备份数据。确认备份成功后再启动新版本。

   ```bash
   docker compose stop
   sudo tar -czf "zzdesk-data-$(date +%Y%m%d-%H%M%S).tar.gz" data
   docker compose up -d
   docker compose ps
   docker compose logs --tail=100
   ```

4. 检查两项服务的监听端口和中继地址。使用原有客户端验证 ID 注册、直连和强制中继，确认远程画面和输入正常。

## 回滚

先确认旧版本能读取当前数据库。若新版本修改了数据库结构，先停止服务并保留当前数据副本，再从升级前备份恢复到独立目录。恢复旧数据会丢失备份之后的写入。

使用升级前的配置，将镜像固定为之前记录的版本或摘要。核对挂载路径和密钥配置后，重新创建容器。

```bash
docker compose -f compose.yml.pre-upgrade config -q
docker compose -f compose.yml.pre-upgrade up -d --force-recreate
docker compose -f compose.yml.pre-upgrade ps
```

重复升级后的连接验证，并将正式配置文件同步到已验证的版本。
