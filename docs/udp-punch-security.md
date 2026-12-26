# UDP 打洞兼容与安全验证

## 原因及修复范围

原上游的 TCP NAT 测试与 UDP 注册并不等同于 UDP 打洞支持。
服务端 UDP handler 未响应普通 TestNatRequest，并且有意禁止 UDP
PunchHoleRequest、PunchHoleSent、LocalAddr，以避免 UDP 反射/放大。
保留这些限制，不给旧的无身份探测增加回复。

新客户端和新 HBBS 使用带版本阶段字段的 NAT 测试扩展：

- 控制端在原始 TCP 控制连接上请求一次性票据，绑定该连接及已在线的目标 ID。
- UDP 客户端使用实际将来打洞的 socket 送预留长度票据请求；
  HBBS 只向真实收到的 UDP 源 IP/端口回送一次随机 challenge，
  回复编码长度不大于请求编码长度；只有同一 UDP socket 返回正确 challenge
  才确认地址。UDP echo 不产生回复。
- 原始 TCP 查询获得验证后的端口。控制端发 PunchHoleRequest 时，HBBS
  消费验证过且绑定正确目标及 TCP 会话的票据，以观察到的映射覆盖用户填报端口。
- 被控端在服务器发出的打洞通知中收到第二张一次性票据，在实际 UDP socket
  完成同样的 challenge/echo，再在相同的原始 TCP 查询连接上提交完成报告。
  HBBS 核对已注册目标 ID、当前注册来源 IP、验证后的 UDP 地址及绑定 TCP，
  且只向保存的控制端 TCP sink 发送 is_udp=true 的回应，不使用被控端报告中的自报地址。
- WebSocket 源 IP 可受代理头影响，不开启本扩展。无票据、旧版本、验证失败、
  资源耗尽、超时、强制中继或网络条件不支持打洞时，保留原 TCP/中继流程。

## 安全边界

- 票据为 32 字节（两枚独立随机 UUIDv4），仅保存 20 秒。
- 同一来源 IP 最多 8 张现存票据；每个 30 秒限速窗口最多发 8 张；
  全局最多维护 1024 张票据、4096 个来源 IP 限速记录。
  到期状态在发票时清理；校验时过期状态不可使用。
- challenge 一次下发、echo 一次验证、票据一次消费；TCP 关闭撤销相关票据。
- 这是 UDP 返回路径和会话能力验证，不替代远程控制登录/审批身份验证。
  原开源 raw TCP 控制通道没有加密身份保护；不能宣称可防所有在途攻击。
- TCP NAT2 分类并不自动否定独立验证后的 UDP 映射；显式强制中继、服务端强制中继和 LAN 边界策略仍禁止该 UDP 候选。
- 只有双方 NAT 与网络路径允许时可建立直连 UDP；协议正常不等于所有设备
  都能 P2P 直连。对称 NAT、UDP 禁止、网络代理等仍可能回退中继。

## 本地验证命令

在服务端仓库根目录执行（不接触生产服务器）：

```powershell
cargo test --offline --locked --lib --jobs 4
cargo test --offline --locked --test udp_ticket_integration --jobs 4 -- --nocapture
```

本轮服务端全部库测试通过 18/18，包含 6 个 UDP 状态测试。
真实本地 HBBS 集成测试通过：注册合成对端、验证双方独立 UDP 映射，
用观察端口替代虚假端口、产生 is_udp=true，并进行双向合成 UDP 数据交换。
这不是两台公网真机经过 NAT 的远控会话测试，不能据此承诺任意 NAT 组合成功。

Linux x86_64-musl 发布产物可按既有 cargo-zigbuild 方式构建，输出在忽略目录：

```powershell
cargo zigbuild --offline --locked --release --target x86_64-unknown-linux-musl --target-dir target-zig --bin hbbs --bin hbbr --jobs 4
```

需要可用的 Zig 工具链及对应 Rust target（本机原有 Zig 0.13.0，可将其目录仅加入构建进程的 PATH）。构建后先核对二进制文件、架构和哈希，
不要直接覆盖现有部署二进制或生产镜像。线上升级、回滚和验证需另行安排，
部署状态请以实际候选审核、已运行服务和真机日志为准。


## IPv6 direct candidate (family 6)

The existing IPv4/legacy family 0 wire fields and TCP/LAN behavior remain unchanged. A new
client issues a separate family 6 UDP return-routability ticket over its existing TCP
rendezvous connection. Stage 1, challenge, echo and query all carry family 6; a ticket
cannot be reused across families. The candidate must originate from a nonzero-port,
unscoped global-unicast IPv6 socket in 2000::/3. The observed source address and port are
authoritative, not any client-supplied address field. A reply never exceeds its request
size and is emitted at most once per ticket.

The 20-second expiry, 1,024-ticket cap, 8-per-control-IP rate cap, connection/peer/registered
IP checks, nonce and exact UDP source checks are shared with family 0. Only fully proved
controller/controlled endpoints can enable the IPv6 direct data path. A forced relay or
server relay policy never forwards a candidate. The independent IPv6 leg is direct-only;
ordinary legacy/IPv4 still owns relay fallback and the original LocalAddr path. An old
peer receives udp_port=0 with the new family and cannot mistakenly use a v4 candidate.

A reachable IPv6 rendezvous UDP endpoint on the configured hostname's AAAA record (or
configured IPv6 literal) is required to prove these addresses. A public IPv4-only server
does not establish IPv6 reachability merely by listening on a dual-stack wildcard; the
new client must fall back without inventing another server or bypassing security. This
feature does not modify remote desktop login/authentication or server identity keys.

The directly exposed HBBS and HBbr WebSocket listeners use the actual TCP peer address;
untrusted X-Real-IP and X-Forwarded-For headers are ignored. No trusted reverse proxy
option is added or enabled. An installation behind a reverse proxy will see the proxy
TCP address unless a separate, explicitly trusted proxy design is implemented.

IPv6 tests assign documentation-only addresses only in a disposable, isolated Linux
network namespace. No production server, router, ISP configuration or public route is
changed by these tests. Deployment and public Internet end-to-end IPv6 remain separate.
