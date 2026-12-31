# ZZDesk 1.0.4 服务端诊断日志

- 现有 stdout / Docker logs，默认 INFO，统一前缀 `ZZ_DIAG v=1 source=server`。每行时间由现有 logger 带时区输出；按 UTC 时间、协议、角色、阶段和计数与客户端 JSONL 对照。示例：`docker logs --since 10m zzdesk-hbbs 2>&1 | grep 'ZZ_DIAG'`，中继用 `zzdesk-hbbr`。
- `trace` 为独立128位随机诊断 ID（32位十六进制），不使用鉴权 nonce、session UUID、设备 ID、端点地址或密钥；仅在签名与注册身份重新校验通过后创建 RTC 通道 trace，只有双端邀请入队才创建可记录的会话 trace。HBBr 在两条通过现有 relay key 策略的连接配对后生成随机 trace。HBBr 配对并不等于设备身份认证。
- `transport`：Rtc、RtcHandover、InitialQuic、RelayTcp、RelayWs、RelayMixed；`role`：controller / controlled / pair；`reason`：固定可枚举类别，拒绝输出原始错误。
- 通道 ChannelReady / ChannelClosed / OpenRejected / SignalRejected；协商 Scheduled / OfferForwarded / AnswerForwarded / CandidateFirst / CandidateEnd / PeerReadyMarker / CoordinationClosed。最后记录双方候选计数和对端报告的就绪情况。Scheduled 包含双方独立通道诊断 trace，便于服务器内部精确关联。
- RelayPaired / RelayClosed 是 HBBr 层配对/生命周期，不等于客户端应用画面一定选用该路由。LegacyAggregate 记录原生登记、信令、等待中继、拒绝、降速等固定匿名计数，注册地址变化不含旧/新地址；未认证 RTC 失败仅 UnauthenticatedAggregate，涵盖 handshake/hello/identity/proof/enrollment 等阶段。
- 每个 trace 最多32行，全局每进程最多256条 trace 事件/秒，下一窗口 RateLimited 表示抑制量。匿名聚合按固定数组每类最多每60秒输出一次：首事件立即输出，余量随下一次同类事件输出，不后台轮询，不保存不受信任的标识。
- 所有服务端会话记录标注 `data_route_confirmed=false`；候选、就绪和服务器转发不能证明实际直连。客户端才知道已提交的协议和回退。未变更线协议，因此客户端与服务端独立随机 trace 不能逐条精确关联，只能用时间段/角色/协议及阶段，尤其多人同时使用时不要猜测归属。
- 记录无需新增端口、服务、DB 或日志上传。保护现有 Docker 日志目录与保留策略，历史版本日志中的历史敏感字段不由本次升级主动删除。不要公开个人设备原始日志；仅用于已授权故障排查。

## ZZLink 独立 TCP 直连协商（CAP16）

独立 TCP 策略已合入 1.0.4 源码，与原 WebRTC、QUIC、原生连接及中继逻辑共存。运维开关保持向后兼容：服务端默认关闭；在已有 RTC 控制监听配置、身份登记策略和原生信令端口保留的前提下，显式设置 ZZDESK_TCP_REFLECT_EXPERIMENT=1 与 ZZDESK_TCP_REFLECT_QA_MODE=open 才启用 OPEN 模式（不可同时设置 ZZDESK_TCP_REFLECT_TEST_PAIRS）。这里的 OPEN 仅指允许双方已登记、已证明持久身份密钥且明确支持 CAP16 的合法连接协商；不是测试认证旁路。没有新增服务、端口或数据库权限，旧客户端及其他路由不受影响。可选 scoped 模式仅允许配置中绑定的有向身份公钥对；错误或混用配置时安全关闭。原 101 的已授权配置无需修改。该策略仍无法保证运营商 CGNAT 或严格对称 NAT 下的公网直连；失败后保留正常路由和中继。

新的结构化 INFO 日志沿用现有 ZZ_DIAG v=1 source=server，包含 transport=TcpReflect：Scheduled、OfferForwarded、AnswerForwarded、GrantIssued、NativeBegin、ObservedChallenge、SourceVerified、PairObserved、TicketSent、ReflectorAck、NativeFinished、NativeRejected、RuntimeRetired、RuntimeExpired、GrantWindowExpired、CoordinationClosed。NativeRejected 仅关联已通过授权的握手，以固定 last_stage/reason 分类，未认证事件继续匿名聚合且无逐连接标识。所有服务端协商日志始终 data_route_confirmed=false；即使 NativeFinished 也不等于实际应用流量直连成功。应结合用户本机两端的已确认路由日志验收。每个随机诊断 trace 限 32 条，全局每秒最多 256 条，服务端不会记录设备 ID、实际地址、授权令牌、公私钥、票据、业务载荷或屏幕内容。
