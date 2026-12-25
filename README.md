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

