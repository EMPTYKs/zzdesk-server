# Authenticated WebRTC control v1

## Scope and deployment boundary

Native TCP/UDP, IPv6, LAN and relay remain available. The new RtcControl oneof tag 30 is independent of legacy SDP/ICE signaling. Enable a separate private listener only with explicit ZZDESK_RTC_PORT and ZZDESK_RTC_BIND, a valid server signing identity, and compatible relay policy. Never publish the private port or use wildcard/public bind. Nginx with publicly trusted TLS proxies exact /ws/rtc from 443 to the dedicated private network. Existing /ws/id and /ws/relay remain independent. No untrusted proxy header controls peer routing.

See [TLS and deployment guide](tls-webrtc-deployment.md) and [identity migration](key-migration.md). Signaling authorization is not remote-control authorization: application authentication, user consent, permissions, allowlist and actual peer identity checks remain required.

## Wire format and authentication

Fields are defined in libs/hbb_common/protos/rendezvous.proto. Integer fields are 4-byte big endian except capabilities (8 bytes); strings are UTF-8. Canonical signature input: ASCII ZZDesk/RtcControl/v1 followed by NUL, then 4-byte big-endian length prefix and bytes for each field in order: version, kind, peer_id, target_id, nonce, channel, challenge, session, role, seq, payload, peer_pk, capabilities, reason, other_channel, signed_id_pk. Signature excluded. Roles: 1 controller, 2 controlled listener.

- HELLO(1): existing own ID, role, random nonce32, version 1. Existing client capabilities 0; duration-capable client requests bit 2. Unrecognized capability values rejected. No registration side effect.
- CHALLENGE(2): server-signed nonce, random channel32/challenge32, own canonical registered public key, role; legacy CAP1, requested duration CAP3 (bits 1 and 2). Strict WSS and pinned Ed25519 signature required.
- PROVE(3): sign exact challenge with existing registered device key after changing kind. READY(4): same transcript signed by server; ownership proof is mandatory.
- Controller-only identity: read the existing canonical registered GUID/public key scoped by exact ID and reject disabled/inconsistent cached enrollment. No writes to native peer map or database, no online advertisement, no HELLO self-registration. Controlled listeners and OPEN target must remain native-registered and recent (<30s). Unknown/wrong key rejected before READY.
- OPEN(5): own channel, peer/target ID, nonce32, monotonic control seq, signed. Controller channel allows one OPEN; controlled listener max one pending invite; global max 256 sessions. No permission bypass, alternate ID/server or token/switch context; dynamic forced relay policy may reject new RTC.
- INVITE(6): separately server-signed for each endpoint, binds both IDs/roles/channels, OPEN nonce, random session32, other's public key and signed existing IdPk. Each endpoint validates the signed invitation before SDP/ICE.

## Signed duration extension

Default ordinary client relay fallback wait remains 2.5s. Legacy peer/server RTC negotiation default is 10s. Explicitly configured larger timeout is allowed only if both peers authenticate CAP2 support; OPEN payload is empty for default, or exactly 4-byte big endian milliseconds from 10,000 to 60,000. Server signs agreed duration in INVITE payload for CAP2 recipients; legacy recipients always get empty payload. When either peer is legacy, agreed duration is 10s; malformed/oversized/overflow duration and legacy nonempty request rejected. New client may retry legacy HELLO0 once within its bounded initial authentication deadline, with the same strict identity proof. Never accept unsigned timing changes. Controller absolute cap 60s; server pending session TTL 60s from OPEN. Mixed-mode native direct can win; fallback never forces all users to wait 60s. Signed heartbeat keeps channels alive during long negotiation.

## Session signals and resource bounds

OFFER(7), ANSWER(8), ICE(9), CLOSE(10): each sender signs exact session, roles, IDs, channels and monotonic sequence. Only controller OFFER then controlled ANSWER; at most 64 candidates per direction, max 2KiB each; SDP max16KiB and exactly one application data channel with SHA-256 fingerprint, no embedded candidates. Direct UDP component1 host/srflx/prflx only; reject relay, loopback, link-local, multicast, unspecified, low-port/invalid IP; no candidate-supplied routing. A data path is reported direct only after actual nominated ICE pair, DTLS fingerprint and existing encrypted application handshake.

ERROR(11) signed channel/session bound; unauthenticated malformed requests close without an unsigned advertised authorization. PING(12) uses separate monotonic control sequence and server-signed exact echo; minimum 1s spacing, heartbeat 15–20s, idle limit 60s. Bounded queues and global 512 authenticated channels; limited handshake headroom for full-ledger reconnect.

Fresh ownership-proven controlled listener of the exact same ID/public key can atomically replace a half-open older WSS generation. Random channel IDs distinguish generations; old pending sessions removed, old task notified, stale messages and delayed old cleanup cannot remove new channel. Controller role remains separately bounded. Already established authenticated application data is independent and not forcibly disconnected by signal cleanup.

## Verification

Use ephemeral private/public keys and SQLite in a disposable local environment; actual users' secrets or production database are not test fixtures. Full server library tests and native UDP ticket integration cover authentication, wrong keys, unknown/expired controlled roles, canonical controller-only persisted identity and cache mismatch, reconnect generation/pending session, capacity, signed durations and old/new compatibility, policy, candidate/fingerprint, native routing and replay. Combined client/server tests must use actual strict TLS, actual ICE/DTLS direct data channel and existing encrypted application handshake with bidirectional payload; also verify legacy fallback, delayed invite and bounded explicit longer wait. Synthetic loopback direct success does not prove public NAT traversal. Test real authorized devices separately and distinguish a WSS HTTP101 upgrade from signed READY, ICE/DTLS and successful data connection.

## Optional signed handover capability

CAP_HANDOVER=4 is valid only with CAP_DURATION=2. Both identity-authenticated peers must explicitly advertise it. A distinct signed OPEN payload uses ASCII ZZL1 (4 bytes), unsigned big-endian duration milliseconds (4 bytes, 10000..60000), and an opaque nonzero route hint (32 bytes). The server validates the full exact length, duration, negotiated capability and existing policy, and signs purpose-bearing INVITE payloads. It never downgrades an invalid/unsupported handover into an ordinary invitation. The hint is routing metadata, not authentication; the controlled client independently verifies a live authorized session and candidate binding before attachment. Existing normal signaling and old peers remain unchanged. An image-only rollback does not require changing the original keys or data.

For deployments, tag exact currently running HBBS/HBBR image IDs with timestamped rollback labels, back up Compose and consistent SQLite data under restrictive permissions, build a timestamped image, replace only the affected service, then validate native listeners and authenticated TLS/WebSocket entrypoints. On failure, restore backed-up Compose and recreate only the changed service. Never prune the rollback images, rotate identity or overwrite the database during ordinary image rollback.

## Listener continuity on cancelled negotiations

A controlled channel remains authenticated when an individual negotiation is cancelled, expires, or loses the controller queue. Keep a bounded, 60-second retired-session ledger (512 entries; at most 68 late frames per entry) for the same authenticated controlled generation. Delayed ANSWER, ICE or CLOSE must match the exact original session, IDs, channels, signature and frame shape; they are consumed without forwarding or reopening a session. Unknown, malformed, cross-generation and over-budget frames still fail closed. The normal signed ERROR, active-session admission, TLS and peer authorization are unchanged. This also tolerates redundant CLOSE generated by older clients. Tests reproduce cancellation followed by queued frames and a second successful signed OPEN/INVITE on the same socket.
