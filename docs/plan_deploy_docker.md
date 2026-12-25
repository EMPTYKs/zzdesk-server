# ZZDesk Docker 双容器部署记录

## 1. 部署环境

2026-12-25 在 Alibaba Cloud Linux 3 x86_64 上部署 ZZDesk 1.0.1。使用 Docker Compose 管理 ID 服务和中继服务。通用步骤见[服务端指南](../README.md)。

| 项目 | ZZDesk 配置 |
|---|---|
| 部署目录 | `/opt/zzdesk` |
| 编排文件 | `/opt/zzdesk/compose.yml` |
| 镜像 | `zzdesk/zzdesk-server:1.0.1` |
| 容器名 | `zzdesk-hbbs` / `zzdesk-hbbr` |
| 网络 | 独立 bridge 网络 `zzdesk_zzdesk-net` + 端口映射 |
| 数据目录 | `/opt/zzdesk/data` → 容器 `/root` |
| 端口 | 31115、31116(TCP+UDP)、31117、31118、31119 |
| 密钥参数 | `-k` 指定客户端使用的服务器公钥 |

## 2. 涉及文件清单

### 仓库新增

- `docs/plan_deploy_docker.md` — 本方案与部署记录

### 本机构建产物（已有，未改动）

- `docker-classic/Dockerfile`、`docker-classic/hbbs`、`docker-classic/hbbr`（新端口 Linux musl 静态二进制）
- 镜像 `zzdesk/zzdesk-server:1.0.1`（由 `docker-classic/` 构建，scratch 镜像，11.9MB）

### 服务器上新建（已完成）

| 路径 | 说明 |
|---|---|
| `/opt/zzdesk/compose.yml` | ZZDesk 独立 compose（hbbs + hbbr，bridge 网络 + 端口映射） |
| `/opt/zzdesk/data/` | 容器数据卷（db_v2.sqlite3、.config），root:root 700 |
| Docker 镜像 `zzdesk/zzdesk-server:1.0.1` | 由本机 `docker save` 导出后 `docker load` 导入 |
| Docker 网络 `zzdesk_zzdesk-net` | compose 自动创建的独立 bridge 网络 |

### 服务器上已清理（原原生部署）

- `zzdesk-hbbs.service` / `zzdesk-hbbr.service` 已 disable 并删除，`zzdesk` 系统用户已删除
- `/opt/zzdesk/bin` 已删除（二进制由容器镜像提供）
- `/tmp/zzdesk-deploy`、`/tmp/zzdesk-server-1.0.1.tar` 已清理

## 3. 详细设计

### 3.1 容器拓扑

```text
101.132.158.66
└── zzdesk（独立 compose 项目 /opt/zzdesk，bridge 网络 zzdesk_zzdesk-net）
    ├── zzdesk-hbbs  31115→31115/tcp, 31116→31116/tcp+udp, 31118→31118/tcp
    └── zzdesk-hbbr  31117→31117/tcp, 31119→31119/tcp
```


### 3.2 镜像

- 镜像基础：`docker-classic/Dockerfile`（`FROM scratch`，包含 `/usr/bin/hbbs`、`/usr/bin/hbbr`，`WORKDIR /root`，`ENV HOME=/root`）。
- 二进制为新端口版本（`31115-31119`），静态 musl 链接，无动态库依赖。
- 本机构建/导出/传输：

```powershell
# 如需重新构建
docker build -t zzdesk/zzdesk-server:1.0.1 docker-classic

# 导出镜像并上传
docker save -o $env:TEMP\zzdesk-server-1.0.1.tar zzdesk/zzdesk-server:1.0.1
scp $env:TEMP\zzdesk-server-1.0.1.tar myserver:/tmp/zzdesk-server-1.0.1.tar
```

```bash
# 101 服务器导入
docker load -i /tmp/zzdesk-server-1.0.1.tar
rm -f /tmp/zzdesk-server-1.0.1.tar
```

### 3.3 `/opt/zzdesk/compose.yml`（实际内容）

```yaml
services:
  hbbr:
    image: zzdesk/zzdesk-server:1.0.1
    container_name: zzdesk-hbbr
    command: hbbr -k OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=
    ports:
      - "31117:31117"
      - "31119:31119"
    volumes:
      - ./data:/root
    networks:
      - zzdesk-net
    restart: unless-stopped

  hbbs:
    image: zzdesk/zzdesk-server:1.0.1
    container_name: zzdesk-hbbs
    command: hbbs -r 101.132.158.66:31117 -k OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=
    ports:
      - "31115:31115"
      - "31116:31116"
      - "31116:31116/udp"
      - "31118:31118"
    volumes:
      - ./data:/root
    networks:
      - zzdesk-net
    depends_on:
      - hbbr
    restart: unless-stopped

networks:
  zzdesk-net:
    external: false
```

说明：
- 镜像为 scratch 无 shell/ENTRYPOINT，compose 的 `command` 字符串按 exec 形式直接执行 `/usr/bin/hbbs`、`/usr/bin/hbbr`。
- `-r 101.132.158.66:31117` 下发 ZZDesk 中继地址；客户端自动推导 WS 中继端口 `31119`。
- `-k` 指定公钥校验模式，公钥与 ZZDesk 客户端内置值一致。
- 数据卷 `./data:/root` → `/opt/zzdesk/data`；镜像 `ENV HOME=/root`，hbbs 的 `ZZDesk.toml`、`db_v2.sqlite3` 均落在该目录。
- 使用 bridge 网络，31116 同时映射 TCP 和 UDP。
- 日志通过 `docker logs -f zzdesk-hbbs` / `zzdesk-hbbr` 查看。

### 3.4 网络与防火墙

| 端口 | 协议 | 服务 | 用途 |
|---|---|---|---|
| 31115 | TCP | hbbs | NAT 类型测试（`PORT-1`） |
| 31116 | TCP + UDP | hbbs | ID 注册 / rendezvous / 打洞（`PORT`） |
| 31117 | TCP | hbbr | 中继（`RELAY_PORT`） |
| 31118 | TCP | hbbs | WebSocket rendezvous（`PORT+2`） |
| 31119 | TCP | hbbr | WebSocket 中继（`RELAY_PORT+2`） |

- 阿里云安全组入方向已放行以上端口（用户确认，公网 TCP 测试已通过）。
- 服务器本机 firewalld 未启用、iptables INPUT 默认 ACCEPT，无需额外配置。
- `31114`（API 推导端口）未监听，无需放行。

### 3.5 部署步骤（已完成）

```bash
# 1. 清理原生部署（保留 /opt/zzdesk/data 给容器使用）
systemctl disable --now zzdesk-hbbs.service zzdesk-hbbr.service
rm -f /etc/systemd/system/zzdesk-hbbs.service /etc/systemd/system/zzdesk-hbbr.service
systemctl daemon-reload
rm -rf /opt/zzdesk/bin
userdel zzdesk
chown -R root:root /opt/zzdesk/data && chmod 700 /opt/zzdesk/data

# 2. 导入镜像
docker load -i /tmp/zzdesk-server-1.0.1.tar

# 3. 启动容器
cd /opt/zzdesk && docker compose up -d
```

### 3.6 启停与版本回滚

版本回滚见[发布与回滚指南](plan_deploy_release.md)。

```bash
# 停止/启动/重建
cd /opt/zzdesk
docker compose stop
docker compose start
docker compose down          # 移除容器和独立网络，保留 /opt/zzdesk/data
docker compose up -d --force-recreate

# 停止容器并保留数据目录
cd /opt/zzdesk && docker compose down
```


### 3.7 风险与注意事项

1. **升级镜像**：新镜像需 `docker save` → `scp` → `docker load` → `cd /opt/zzdesk && docker compose up -d`（或 `--force-recreate`）；数据目录保留。
2. **密钥一致性**：客户端内置 `RS_PUB_KEY` 必须与 compose 中 `-k` 一致（当前均为 `OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=`）。
3. **端口占用**：启动前检查宿主机的 31115–31119 端口。
4. **UDP 31116**：需安全组放行 UDP，最终以客户端连接验证。
5. **日志中的 `Failed to get machine uid`**：scratch 镜像无 `/etc/machine-id` 的非致命日志，不影响服务。
6. **`zzdesk-utils doctor` 的 API 项**：`31114` 未部署 API 服务，该项失败属预期。
7. **客户端配置**：使用 ZZDesk 的 ID 端口 31116 和中继端口 31117。

## 4. 复用组件

- `docker-classic/Dockerfile` — scratch 镜像定义（只含 hbbs、hbbr）。
- `docker-classic/hbbs`、`docker-classic/hbbr` — 新端口 Linux musl 静态二进制。
- 本机镜像 `zzdesk/zzdesk-server:1.0.1`（与 `:latest` 同一镜像）。
- `docs/environment-variables.md` — `-k`、`PORT`、`RELAY-SERVERS`、`RUST_LOG` 等配置说明。

## 5. 实现完成状态

| 步骤 | 状态 |
|---|---|
| 服务端代码端口改为 3 开头（31114-31119）与 `allow-https-31114` 键名 | ✅ 已完成 |
| 本机编译新端口 musl 二进制并构建镜像 `zzdesk/zzdesk-server:1.0.1` | ✅ 已完成 |
| 清理 101 上此前原生 systemd 部署（服务、units、二进制、用户） | ✅ 已完成 |
| 导出/上传/导入镜像到 101 | ✅ 已完成 |
| 创建 `/opt/zzdesk/compose.yml` 并启动 `zzdesk-hbbs` / `zzdesk-hbbr` 容器 | ✅ 已完成 |
| 容器日志验证（Key/relay-servers/监听端口/Start） | ✅ 已完成 |
| ZZDesk 容器端口映射验证 | ✅ 已完成 |
| 安全组放行 `31115-31119` 与公网 TCP 连通性验证 | ✅ 已完成 |
| 公网 UDP 31116 实测 | ⬜ 未在本机实测（本机 Clash Meta TUN 接管 UDP；需客户端或其他网络验证） |
| 客户端连接/远控验证 | ⬜ 待执行 |

### 实际部署记录（2026-12-25）

- 原生 systemd 部署已撤除：`zzdesk-hbbs` / `zzdesk-hbbr` units 删除、`zzdesk` 用户删除、`/opt/zzdesk/bin` 删除、端口 `31115-31119` 释放。
- 镜像导入：`Loaded image: zzdesk/zzdesk-server:1.0.1`（11.9MB）。
- 容器状态（`docker ps`）：
  - `zzdesk-hbbs` Up：`31115-31116->31115-31116/tcp, 31118->31118/tcp, 31116->31116/udp`
  - `zzdesk-hbbr` Up：`31117->31117/tcp, 31119->31119/tcp`
- 日志关键行：
  - zzdesk-hbbs：`Key: OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=`、`DB_URL=./db_v2.sqlite3`、
    `relay-servers=["101.132.158.66:31117"]`、`Listening on tcp/udp [::]:31116`、
    `Listening on tcp [::]:31115, extra port for NAT test`、`Listening on websocket [::]:31118`、`Start`
  - zzdesk-hbbr：`Key: OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=`、`Listening on tcp :31117`、
    `Listening on websocket :31119`、`Start`
- 端口检查（`ss -lntup`）：Docker 已映射 31115–31119，包含 UDP 31116。
- 公网 TCP 测试（本机 `Test-NetConnection 101.132.158.66`）：`31115`、`31116`、`31117`、`31118`、`31119` 全部 OPEN。
- 数据目录 `/opt/zzdesk/data`：`db_v2.sqlite3`、`.config/zzdesk/ZZDesk.toml` 正常生成/使用（root:root 700）。

## 6. 验证方式

### 6.1 容器与进程

```bash
cd /opt/zzdesk && docker compose ps -a
# 期望：zzdesk-hbbs / zzdesk-hbbr 均为 Up，端口映射 31115-31119

docker ps --filter name=zzdesk --format "{{.Names}} {{.Status}} {{.Ports}}"
```

### 6.2 容器日志

```bash
docker logs zzdesk-hbbr 2>&1 | grep -E 'Key:|Listening|Start'
# 期望：Key: OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=
#       Listening on tcp :31117
#       Listening on websocket :31119
#       Start

docker logs zzdesk-hbbs 2>&1 | grep -E 'Key:|DB_URL|relay-servers|Listening|Start'
# 期望：Key: OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=
#       DB_URL=./db_v2.sqlite3
#       relay-servers=["101.132.158.66:31117"]
#       Listening on tcp/udp [::]:31116
#       Listening on tcp [::]:31115, extra port for NAT test
#       Listening on websocket [::]:31118
#       Start
```

### 6.3 端口检查

```bash
ss -lntup | grep -E ':(3111[5-9])\b'
```

预期监听端口如下。
- zzdesk：`31115`、`31116`（TCP+UDP）、`31117`、`31118`、`31119`（docker-proxy）

### 6.4 公网连通性

```powershell
foreach ($p in 31115,31116,31117,31118,31119) {
  Test-NetConnection 101.132.158.66 -Port $p -InformationLevel Quiet
}
# 期望全部 True；UDP 31116 由客户端连接验证
```

### 6.5 客户端功能验证

1. 安装新版 ZZDesk 客户端（端口 `31116/31117`，默认服务器 `101.132.158.66`，默认 key 为内置 `OeVu...`）。
2. 注册 ID 成功（`docker logs zzdesk-hbbs` 可见对应连接）。
3. 两台设备互连：直连与强制中继（`/r`）均正常，中继流量走 `101.132.158.66:31117`（`docker logs zzdesk-hbbr` 可见）。
