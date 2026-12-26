# TLS / WSS / WebRTC 部署与接入

本方案用于 Linux 自建 ZZDesk 服务端，沿用原始 ID、设备密码、TCP/UDP 中继及 NAT 打洞。HTTPS/WSS 仅提供受信任的传输入口，WebRTC 还要求服务端签名的设备身份和双方 DTLS 指纹验证；两者不是同一功能。现有部署请按本文逐项增量迁移，不要直接覆盖运行中的 Compose、数据库、密钥或其它站点。

## 1. 拓扑与端口

| 端口 | 协议 | 用途 |
|---|---|---|
| 80 | TCP | HTTP-01 ACME 挑战（其他路径 404） |
| 443 | TCP/TLS | WSS：/ws/id、/ws/relay、/ws/rtc |
| 31115 | TCP | NAT 类型检测 |
| 31116 | TCP、UDP | 原 ID 注册、协调、安全 UDP 打洞 |
| 31117 | TCP | 原生数据中继 |
| 31118 | TCP | ID WebSocket 上游，建议宿主 loopback |
| 31119 | TCP | 中继 WebSocket 上游，建议宿主 loopback |
| 31120 | TCP | 独立 RTC 签名信令，仅 HBBS 内部 Docker 网络；**禁止宿主端口映射及公网防火墙开放** |

生产代理在宿主网络，三个精确 WSS 路径对应 127.0.0.1:31118、127.0.0.1:31119 和内部网 172.30.249.2:31120；不得使用任意路径转发、不得信任请求伪造的 X-Forwarded-For/X-Real-IP。RTC 入口按真实 TCP 来源限速和限制并发，保留正常中继的长连接超时。内部网示例 172.30.249.0/29 必须先检查与现有 Docker/主机/VPN 路由无冲突。若改内部 IP，Compose 的 RTC_BIND 与 Nginx upstream 必须一起改。旧版本 Docker 的 loopback 发布行为可能有局域网可达性差异，请用外部防火墙验证仅暴露必要端口；RTC 后端绝不可 publish。

验明新的 HBBS 双网卡仍使用原有 native bridge 的默认外连路由，不让 internal bridge 替换默认出口。若已有 Nginx 或其他系统占用 80/443，只在经批准的现有 TLS 站点新增上述精确代理路径与 rate zones，不新建冲突的 default server，不停止无关站点。

## 2. 新部署准备

下列服务器文件操作在管理员 root shell 执行。需要 Docker Engine、Compose、systemd、可正常访问 CA 的网络、公开可路由 IP、TCP 80/443 可用，以及已经验证的 classic HBBS/HBbr 镜像（推荐固定到镜像 digest，避免 latest 自动变化）。

模板位于 [deploy/tls](../deploy/tls)。分别安装 native 与 TLS 配置，避免把证书私钥挂载进 HBBS/HBbr：

```sh
sudo install -d -m 0700 /opt/zzdesk /opt/zzdesk/data /opt/zzdesk-tls
# 在自己审核过的仓库目录执行；现有部署切勿覆盖文件。
sudo cp deploy/tls/compose.example.yml /opt/zzdesk/compose.yml
sudo cp deploy/tls/.env.example /opt/zzdesk/.env
sudo cp deploy/tls/nginx-compose.example.yml /opt/zzdesk-tls/compose.yml
sudo cp deploy/tls/.env.example /opt/zzdesk-tls/.env
sudo cp deploy/tls/issue-ip-cert.sh deploy/tls/renew.sh /opt/zzdesk-tls/
sudo install -d -m 0755 /opt/zzdesk-tls/nginx /opt/zzdesk-tls/webroot
sudo install -d -m 0700 /opt/zzdesk-tls/letsencrypt
sudo cp deploy/tls/nginx/http-only.conf /opt/zzdesk-tls/nginx/default.conf
sudo cp deploy/tls/nginx/tls.conf /opt/zzdesk-tls/nginx/tls.candidate.conf
sudo chmod 0600 /opt/zzdesk/.env /opt/zzdesk-tls/.env
```

编辑两份独立 .env，填入自己的公开地址、管理员邮箱、已验证镜像及正确 public pin。示例使用文档地址 203.0.113.10，不可直接用于证书申请。不要将真实 .env、证书、SQLite、私钥、备份或日志提交至 Git。按网络实际情况验证并创建仅内部的专网：

```sh
ip route
docker network ls
docker network create --driver bridge --internal --subnet 172.30.249.0/29 zzdesk-rtc-internal
docker network inspect zzdesk-rtc-internal --format '{{json .IPAM.Config}} internal={{.Internal}}'
cd /opt/zzdesk
docker compose -p zzdesk -f compose.yml config -q
docker compose -p zzdesk -f compose.yml up -d hbbs
```

HBBS `-k -` 使用规范 Ed25519 文件；新部署首次创建，现有部署读取已授权保留的密钥，不能随意重建。首次建立 HBBS 后仅读取 `data/id_ed25519.pub`，将公钥填入 native .env 的 ZZDESK_PUBLIC_KEY，再启动 HBbr（不需要把私钥挂载给 HBbr）。见[身份迁移](key-migration.md)。

```sh
sudo cat /opt/zzdesk/data/id_ed25519.pub
sudo stat -c '%a %U' /opt/zzdesk/data/id_ed25519
docker compose -p zzdesk -f compose.yml up -d hbbr
cd /opt/zzdesk-tls
docker compose -p zzdesk-tls -f compose.yml config -q
docker compose -p zzdesk-tls -f compose.yml up -d
```

## 3. 公开 IP TLS 证书、续期与验证

Let's Encrypt 提供公开 IP SAN 短期证书，必须使用支持 `--ip-address`、`--preferred-profile shortlived` 的 Certbot 5.4+。另外可使用受信任域名证书，但证书 SAN 必须覆盖客户端实际连接的域名/IP；不允许关闭校验或用自签名生产证书蒙混。

- [Let's Encrypt IP certificates](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability/)
- [Certbot short-lived certificates](https://letsencrypt.org/2026/03/11/shorter-certs-certbot/)

先由外部网络验证 HTTP-01 webroot 测试文件可读取、80/443 未被其他站点抢占；测试文件不能包含秘密。选择并明确拉取已审核的 Certbot 版本/镜像 digest 后，脚本均使用 --pull never，不自动改变版本。staging 与正式证书存储目录完全不同：

```sh
cd /opt/zzdesk-tls
# 明确审核并拉取 .env 指定的镜像，再运行相应镜像的 --version
sudo sh issue-ip-cert.sh --staging
# staging 验证成功后，确认 CA 限额和 IP 正确才签发真实证书
sudo sh issue-ip-cert.sh --production
sudo openssl x509 -in letsencrypt/live/zzdesk-ip/fullchain.pem -noout -issuer -dates -ext subjectAltName
# 先备份 active config；不覆盖其它站点。
sudo cp nginx/default.conf nginx/default.http-only.backup
sudo sh -c 'cat nginx/tls.candidate.conf > nginx/default.conf'
if sudo docker exec zzdesk-tls-nginx nginx -t; then
    sudo docker exec zzdesk-tls-nginx nginx -s reload
else
    sudo sh -c 'cat nginx/default.http-only.backup > nginx/default.conf'
    sudo docker exec zzdesk-tls-nginx nginx -t
    exit 1
fi
```

证书必须是公网信任链（不是 staging 或自签名），IP 短期证书有效期约 160 小时，续期必须自动化。保留 80 HTTP-01，使用提供的 renew.sh 和 systemd 服务/定时器；每日 02:00/14:00 检查并随机延迟最多 20 分钟，续期成功后按上次成功加载的公开证书指纹判断是否需要测试配置、平滑 reload；首次或重载曾失败时下次自动重试，避免已续期但服务仍提供旧证书。绝不停止 HBBS/HBbr。TLS 私钥仅 Certbot/Nginx 需要访问，目录 0700。

```sh
sudo install -m 0644 deploy/tls/zzdesk-tls-renew.service /etc/systemd/system/
sudo install -m 0644 deploy/tls/zzdesk-tls-renew.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now zzdesk-tls-renew.timer
sudo systemctl start zzdesk-tls-renew.service
sudo systemctl list-timers zzdesk-tls-renew.timer
sudo systemctl status zzdesk-tls-renew.service
```

首次还要使用同一 Certbot 镜像、相同 webroot/letsencrypt 挂载执行 `renew --dry-run --cert-name zzdesk-ip`，验证 CA staging 续期，不重载 staging 证书。监控定时器失败和证书剩余有效时间。不要为了续期临时关闭证书验证。

## 4. 客户端接入与功能验证

原 ID 服务地址保留真实公开主机:31116，中继:31117，Key 为 server public pin；开启 UDP、IPv6、WebRTC/WSS 等按实际网络与注册能力选择。自建域名或 IP 需要被证书 SAN 覆盖。新版客户端的严格 WSS 使用 443（可显式配置受信任端点），/ws/id 和 /ws/relay 为控制/中继，/ws/rtc 是独立签名 WebRTC 信令。默认普通中继回退等待仍为 **2.5 秒**；旧协议 RTC 协商边界为 10 秒；仅双方支持签名时限扩展且用户显式增加设置时才允许较长协商，绝对上限 60 秒，不强制改默认。

外部检查公开 IP SAN 和握手升级（不使用 -k）：

```sh
# 在客户端网络执行，将 PUBLIC_HOST 替换为真实主机地址
for route in /ws/id /ws/relay /ws/rtc; do
  curl --http1.1 --max-time 3 -sS -o /dev/null -D - \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' \
    -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    -w 'ssl_verify_result=%{ssl_verify_result}\n' "https://PUBLIC_HOST$route"
done
```

空连接为 HTTP101 后可能等到 curl 超时退出；检验的是 HTTP101 与 ssl_verify_result=0，不代表设备已通过签名认证或建立直连。还需验证 TCP/UDP 31116、31117 中继、宿主和外部不存在 31120，实测两台授权设备原 ID 连接、权限认证、视频帧和真实传输标识。WebRTC 只在签名信令及直接 ICE/DTLS 成功时显示直连；双端 NAT、运营商 CGNAT、防火墙或网络不允许时可以安全回退中继，不承诺所有网络必然直连。仅作主控的已登记设备不必开启入站屏幕服务，但未知身份不能自签注册。

## 5. 现有服务增量升级及回滚

先读取 Compose 及容器元数据，记录正在运行的 HBBS/HBbr/nginx 镜像 digest、容器 ID、数据卷、网络和端口，确认无活动用户会话并协调维护窗（持久信令连接不等于远程桌面会话；P2P 数据会话可能不经过服务器）。不要重建 HBbr 或 nginx，只在确有必要时变更。证书、服务签名键和 SQLite 是不同数据；私钥绝不出服务器或提交 Git。

- 根用户专用备份目录 0700，原 Compose 0600；利用 SQLite 官方在线 backup（含 WAL 一致性），备份后 `pragma quick_check` 应返回 ok。
- 新候选镜像导入并校验 SHA256，保存旧镜像；先 `docker compose config -q`，逐行确认仅计划中的镜像/独立 RTC 网络改动，不覆盖现有环境或默认路由。
- 首次启用 RTC，另建内部 bridge /29，HBBS 绑定内部固定 IP；测试 private upstream；Nginx 仅添加精确路径、限速并 `nginx -t` 后 reload，原 80/443、证书和其他业务路径保持。
- 后续仅 HBBS 修复可 `docker compose up -d --no-deps --force-recreate hbbs`；不要执行 destroy、orphan 删除、全量 down 或清理卷。
- 复查当前 HBBS 镜像/二进制、私钥权限及公开指纹未变化、HBbr/nginx 原容器 ID 与原生/UDP/WSS 健康；检查续期状态和实际授权连接。
- 若验证失败，恢复备份中的原 Compose、原 HBBS 镜像并仅 recreate hbbs；若动过 Nginx 恢复旧配置并测试/reload。通常不需还原 DB；只有数据损坏且有明确授权时才恢复一致性备份，避免覆盖后续设备登记。保留旧密钥/数据及专网，无需删除不相关网络。

相关：[认证 RTC 协议](rtc-control-v1.md) · [身份迁移](key-migration.md) · [UDP/IPv6 验证](udp-punch-security.md) · [一般发布与回滚](plan_deploy_release.md)。
