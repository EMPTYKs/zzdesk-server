# Plan: 打包正式版并部署到 101 服务器

## 1. Context

**背景**：ZZDesk 服务端（fork 自 rustdesk-server）需要将当前源码打包为正式版部署到 101 服务器（101.132.158.66）。

**目标**：

- 构建 `hbbs` / `hbbr` / `zzdesk-utils` 三个 Linux 二进制（x86_64-unknown-linux-musl 静态链接，可放入 scratch 镜像）。
- 部署到 101 服务器，复用现有 `/opt/rustdesk` 部署（host 网络 + `./data:/root` 数据卷 + 现有 `id_ed25519` 密钥对），尽量不破坏正在运行的连接。

**关键现状**：

| 项 | 现状 |
|---|---|
| 本地环境 | Windows，仅 `x86_64-pc-windows-msvc` 工具链，无 Docker / zig / WSL |
| 101 服务器 | Alibaba Cloud Linux 3 x86_64，**无 cargo/rustc**，有 Docker Buildx v0.14，内存 1.8G+2G swap，2 核 |
| 现有部署 | `/opt/rustdesk/compose.yml`：`rustdesk-hbbs`/`rustdesk-hbbr` 容器（官方 rustdesk 镜像，5 个月前构建），`network_mode: host`，`-k _`，数据卷内有 `id_ed25519` 密钥对 + `db_v2.sqlite3` |
| GitHub 仓库 | `EMPTYKs/zzdesk-server`（私有），有 CI workflow，**未配置任何 Secrets**（Docker 推送步骤无法运行，build job 不受影响） |
| 未提交改动 | `libs/hbb_common/src/config.rs` 中 `RS_PUB_KEY` 已改为空字符串（keyless 模式），尚未部署 |

## 2. 涉及文件清单

### 新建文件

- `docs/plan_deploy_release.md` — 本计划文件

### 修改文件

- `libs/hbb_common/src/config.rs` — `RS_PUB_KEY` 置空（已改，待提交）
- `docker-classic/Dockerfile` — 无需改动（scratch 镜像，只 COPY hbbs/hbbr）

### 服务器端操作（不改仓库）

- `/opt/rustdesk/compose.yml` — 将 `image` 替换为本地构建镜像 `zzdesk-server:1.0.1`
- 服务器 `/opt/rustdesk/data/` 数据卷 — 保留（密钥、数据库不动）

## 3. 详细设计

### 3.1 构建流程（GitHub Actions）

1. 提交代码并打 tag（`v1.0.1`，匹配 CI tag 规则 `v[0-9]+.[0-9]+.[0-9]+`）。
2. 触发 `.github/workflows/build.yaml` 的 `build` job：
   - runner：ubuntu-22.04
   - target：`x86_64-unknown-linux-musl`
   - 命令：`cargo build --release --all-features --target=x86_64-unknown-linux-musl`（use-cross）
   - 产物：`target/x86_64-unknown-linux-musl/release/{hbbs,hbbr,zzdesk-utils}`
   - artifact 名：`binaries-linux-amd64`
3. 通过 GitHub API 下载 artifact。

> **注意**：CI 的 `docker` / `docker-manifest` / `docker-classic` job 因缺少 Docker Hub Secrets 会失败，可忽略，不影响 build job 产物。

### 3.2 镜像构建（服务器上执行）

用 `docker-classic/Dockerfile`（scratch）构建本地镜像：

```dockerfile
FROM scratch
COPY hbbs /usr/bin/hbbs
COPY hbbr /usr/bin/hbbr
WORKDIR /root
ENV HOME=/root
```

```bash
docker buildx build -t zzdesk-server:1.0.1 .
```

### 3.3 部署（替换容器，保留数据卷）

当前 compose.yml 使用的 image 为官方 rustdesk 镜像；替换为 `zzdesk-server:1.0.1`，其余不变：

```yaml
services:
  hbbs:
    image: zzdesk-server:1.0.1
    container_name: rustdesk-hbbs
    command: ["hbbs", "-r", "101.132.158.66:21117", "-k", "_"]
    volumes:
      - ./data:/root
    network_mode: host
    depends_on:
      - hbbr
    restart: unless-stopped
  hbbr:
    image: zzdesk-server:1.0.1
    container_name: rustdesk-hbbr
    command: ["hbbr", "-k", "_"]
    volumes:
      - ./data:/root
    network_mode: host
    restart: unless-stopped
```

替换步骤（先起 hbbr 再 hbbs，尽量缩短中断）：

```bash
docker compose pull   # 不需要
docker compose up -d --force-recreate hbbr
docker compose up -d --force-recreate hbbs
```

**密钥兼容性**：新 hbbs 以 `-k _` 启动，会加载 `/root/id_ed25519`（已有），不重新生成；客户端连接密钥保持不变。

**数据库兼容性**：服务器 `/opt/rustdesk/data/db_v2.sqlite3` 保留；新源码 schema 与之兼容（本地仓库根目录的 `db_v2.sqlite3` 与服务器上为同源）。

### 3.4 端口与防火墙

host 网络模式，端口与现有一致（Alibaba Cloud 安全组应已放行）：

| 端口 | 协议 | 用途 |
|---|---|---|
| 21115 | TCP | hbbs NAT 类型测试 |
| 21116 | TCP+UDP | hbbs 主端口 |
| 21117 | TCP | hbbr 中继 |
| 21118 | TCP | hbbs WebSocket |
| 21119 | TCP | hbbr WebSocket |

## 4. 复用组件

- `.github/workflows/build.yaml` — 复用现有 CI 构建流程，无需新增 workflow。
- `docker-classic/Dockerfile` — 复用现有 scratch 镜像定义。
- 服务器 `/opt/rustdesk/compose.yml` — 复用现有部署结构，仅替换 image。
- 服务器 `/opt/rustdesk/data/` — 复用现有密钥对与数据库。

## 5. 实现完成状态

| 步骤 | 状态 |
|---|---|
| 提交 `RS_PUB_KEY` 改动并打 tag | ⬜ 待执行 |
| GitHub Actions build job 产出 Linux 二进制 | ⬜ 待执行 |
| 下载 artifact 并上传 101 服务器 | ⬜ 待执行 |
| 服务器构建 `zzdesk-server:1.0.1` 镜像 | ⬜ 待执行 |
| 替换容器（hbbr 先、hbbs 后） | ⬜ 待执行 |
| 验证端口监听与服务健康 | ⬜ 待执行 |
| 验证客户端连接 / 数据保持 | ⬜ 待执行 |

## 6. 验证方式

1. **服务健康**：`docker ps` 显示 `rustdesk-hbbs`/`rustdesk-hbbr` `Up`，无重启循环；`docker logs` 无 panic。
2. **端口监听**：`ss -lntup | grep 2111` 显示 21115/21116(TCP+UDP)/21117/21118/21119 均在监听。
3. **密钥未变**：`ls -la /opt/rustdesk/data/id_ed25519*` 时间戳无变化；客户端无需重新配置密钥即可连接。
4. **数据库未变**：`/opt/rustdesk/data/db_v2.sqlite3` 时间戳无变化。
5. **功能验证**：使用 ZZDesk 客户端连接 101 服务器，验证 ID 注册、直连/中继连接、远控画面正常。
6. **回滚方案**：如异常，`docker compose up -d --force-recreate` 换回原镜像（保留 compose.yml.bak 或记录原 image digest）即可。
