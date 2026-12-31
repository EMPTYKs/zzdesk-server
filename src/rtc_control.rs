use crate::peer::PeerMap;
use crate::transport_diagnostics::{self as diag, Purpose as DiagPurpose, Reason, Stage, Trace};
use super::tcp_reflect_ledger::{Purpose,CurrentAuthority,OpenPurpose,CAP_TCP_REFLECT,Id};
use super::tcp_reflect_runtime::Runtime as TcpReflectRuntime;
use hbb_common::{
    bail,
    bytes::Bytes,
    futures_util::{SinkExt, StreamExt},
    log,
    protobuf::Message as _,
    rendezvous_proto::{rendezvous_message, RendezvousMessage, RtcControl},
    tokio, ResultType,
};
use sodiumoxide::{crypto::sign, randombytes};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, Mutex, Notify, Semaphore},
    time::timeout,
};
use tokio_tungstenite::{accept_hdr_async_with_config, WebSocketStream};
use tungstenite::{
    handshake::server::{ErrorResponse, Request, Response},
    Message,
};

/// An explicitly selected private interface is required for the dedicated
/// signaling listener. Never fall back to a wildcard or publicly routed IP.
pub(crate) fn parse_private_bind(value: &str) -> ResultType<IpAddr> {
    let ip: IpAddr = value.parse()?;
    let private = match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback(),
        IpAddr::V6(v) => v.is_unique_local() || v.is_loopback(),
    };
    if !private || ip.is_unspecified() || ip.is_multicast() {
        bail!("RTC bind must be explicit private interface")
    }
    Ok(ip)
}
const VERSION: u32 = 1;
const CAP: u64 = 1;
const CAP_DURATION: u64 = 2;
// Optional, separately signed purpose. Never downgrade a handover OPEN into a
// normal desktop invitation. Both endpoints must explicitly advertise support.
const CAP_HANDOVER: u64 = 4;
#[path="rtc_initial_quic.rs"]
mod initial_quic;
const CAP_INITIAL_QUIC:u64=initial_quic::CAP;


const MAX_TCP_RETIRED_SESSIONS:usize=128;
fn purpose_for_caps(caps:u64)->Purpose {
    if caps&CAP_TCP_REFLECT!=0 {Purpose::TcpReflect}
    else if caps&CAP_INITIAL_QUIC!=0 {Purpose::InitialQuic}else{Purpose::Rtc}
}
fn valid_tcp_signal(payload:&[u8],kind:u32)->bool{
    payload.len()==68 && match kind {
        OFFER=>payload.starts_with(b"ZZTO"),ANSWER=>payload.starts_with(b"ZZTA"),_=>false
    } && payload[4..36]!=[0;32] && payload[36..68]!=[0;32]
}
const HANDOVER_MAGIC: &[u8; 4] = b"ZZL1";
const HANDOVER_LEN: usize = 4 + 4 + 32;
fn valid_hello_capabilities(caps: u64) -> bool {
    caps & !(CAP_DURATION | CAP_HANDOVER | CAP_INITIAL_QUIC) == 0
        && (caps & (CAP_HANDOVER | CAP_INITIAL_QUIC) == 0 || caps & CAP_DURATION != 0)
        && (caps & CAP_INITIAL_QUIC == 0 || caps & CAP_HANDOVER == 0)
}

const DEFAULT_ATTEMPT_MS: u32 = 10_000;
const MAX_ATTEMPT_MS: u32 = 60_000;
const HELLO: u32 = 1;
const CHALLENGE: u32 = 2;
const PROVE: u32 = 3;
const READY: u32 = 4;
const OPEN: u32 = 5;
const INVITE: u32 = 6;
const OFFER: u32 = 7;
const ANSWER: u32 = 8;
const ICE: u32 = 9;
const CLOSE: u32 = 10;
const ERROR: u32 = 11;
const PING: u32 = 12;
// Independent signed enrollment, strictly before normal CHALLENGE/PROVE.
// No additional HELLO flags: a registered client follows the unchanged path.
const ENROLL_CHALLENGE: u32 = 20;
const ENROLL_PROVE: u32 = 21;
const ENROLL_READY: u32 = 22;
const ENROLL_PURPOSE: &[u8; 4] = b"ZRE1";
const ENROLL_TIMEOUT: Duration = Duration::from_secs(3);
fn mobile_auto_id(id: &str) -> bool {
    id.len() == 10 && id.bytes().all(|c| c.is_ascii_digit())
        && id.parse::<u32>().is_ok_and(|v| (1_000_000_000..2_000_000_000).contains(&v))
}
#[derive(Default)]
struct EnrollmentBudget {
    attempts: VecDeque<(Instant, String)>,
}
impl EnrollmentBudget {
    fn allow(&mut self, id: &str, now: Instant) -> bool {
        self.attempts.retain(|(at, _)| now.saturating_duration_since(*at)<Duration::from_secs(86400));
        // The existing private WSS listener sees the reverse proxy, not a trustworthy public
        // source address. Never trust caller X-Forwarded-For. A strict shared budget bounds
        // requests and persistent rows even if identifiers and source networks are rotated.
        if self.attempts.len()>=256
            || self.attempts.iter().filter(|(at,_)|now.saturating_duration_since(*at)<Duration::from_secs(60)).count()>=16
            || self.attempts.iter().any(|(at,prior)|prior==id && now.saturating_duration_since(*at)<Duration::from_secs(5)) {
            return false;
        }
        self.attempts.push_back((now,id.to_owned()));
        true
    }
}
const CONTROLLER: u32 = 1;
const CONTROLLED: u32 = 2;
const MAX_CHANNELS: usize = 512;
// New opt-in listeners have their own bounded budget; they must not consume
// the pre-existing RTC channel/session/retired ledger allowance.
const MAX_INITIAL_CHANNELS: usize = 128;
const MAX_INITIAL_SESSIONS: usize = 64;
const MAX_INITIAL_RETIRED_SESSIONS: usize = MAX_INITIAL_SESSIONS * 2;
// Keep bounded handshake headroom so a full ledger can accept a proven replacement.
const MAX_HANDSHAKES: usize = 16;
const MAX_SESSIONS: usize = 256;
// Bounded inert records only for ended sessions of a still-live controlled
// listener. These never consume active-session quota or route a packet.
const MAX_RETIRED_SESSIONS: usize = MAX_SESSIONS * 2;
const RETIRED_LATE_BUDGET: usize = MAX_CANDIDATES + 4;
const MAX_INBOUND: usize = 1;
const MAX_SDP: usize = 16384;
const MAX_ICE: usize = 2048;
const MAX_CANDIDATES: usize = 64;
const MAX_FRAME: usize = 24576;
const SESSION_TTL: Duration = Duration::from_secs(60);
const IDLE: Duration = Duration::from_secs(60);
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
type Ws = WebSocketStream<TcpStream>;

fn put(out: &mut Vec<u8>, field: &[u8]) {
    out.extend((field.len() as u32).to_be_bytes());
    out.extend(field);
}
pub(crate) fn signing_bytes(m: &RtcControl) -> Vec<u8> {
    let mut out = b"ZZDesk/RtcControl/v1\0".to_vec();
    for field in [
        &m.version.to_be_bytes()[..],
        &m.kind.to_be_bytes(),
        m.peer_id.as_bytes(),
        m.target_id.as_bytes(),
        m.nonce.as_ref(),
        m.channel.as_ref(),
        m.challenge.as_ref(),
        m.session.as_ref(),
        &m.role.to_be_bytes(),
        &m.seq.to_be_bytes(),
        m.payload.as_ref(),
        m.peer_pk.as_ref(),
        &m.capabilities.to_be_bytes(),
        m.reason.as_bytes(),
        m.other_channel.as_ref(),
        m.signed_id_pk.as_ref(),
    ] {
        put(&mut out, field);
    }
    out
}
fn signed(mut m: RtcControl, sk: &sign::SecretKey) -> RtcControl {
    m.signature = sign::sign_detached(&signing_bytes(&m), sk)
        .to_bytes()
        .to_vec()
        .into();
    m
}
fn verify(m: &RtcControl, pk: &sign::PublicKey) -> bool {
    sign::Signature::from_bytes(&m.signature)
        .ok()
        .map_or(false, |sig| {
            sign::verify_detached(&sig, &signing_bytes(m), pk)
        })
}
fn random_id() -> Bytes {
    randombytes::randombytes(32).into()
}
pub(super) fn valid_id(s: &str) -> bool {
    s.len() >= 6
        && s.len() <= 253
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
fn valid_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.octets()[0] != 0
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_unspecified()
                && !v.is_multicast()
                && !v.is_broadcast()
        }
        IpAddr::V6(v) => {
            v.to_ipv4().is_none()
                && !v.is_loopback()
                && !v.is_unspecified()
                && !v.is_multicast()
                && !v.is_unicast_link_local()
        }
    }
}
fn valid_ice(payload: &[u8]) -> bool {
    if payload.len() > MAX_ICE {
        return false;
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    let Some(candidate) = v.get("candidate").and_then(|v| v.as_str()) else {
        return false;
    };
    let t: Vec<_> = candidate.split_ascii_whitespace().collect();
    if t.len() < 8
        || !t[0].starts_with("candidate:")
        || t[1] != "1"
        || !t[2].eq_ignore_ascii_case("udp")
        || t[6] != "typ"
        || !matches!(t[7], "host" | "srflx" | "prflx")
    {
        return false;
    }
    if t[3].parse::<u32>().is_err() || t[5].parse::<u16>().map_or(true, |p| p < 1024) {
        return false;
    }
    t[4].parse::<IpAddr>().map_or(false, valid_ip)
}
fn valid_sdp(payload: &[u8], kind: u32) -> bool {
    if payload.len() > MAX_SDP {
        return false;
    }
    let Ok(txt) = std::str::from_utf8(payload) else {
        return false;
    };
    let Some(encoded) = txt.strip_prefix("webrtc://") else {
        return false;
    };
    let Ok(decoded) = base64::decode(encoded) else {
        return false;
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&decoded) else {
        return false;
    };
    let expected = if kind == OFFER { "offer" } else { "answer" };
    if v.get("type").and_then(|v| v.as_str()) != Some(expected) {
        return false;
    }
    let Some(sdp) = v.get("sdp").and_then(|v| v.as_str()) else {
        return false;
    };
    // Only trickled, independently signed candidate JSON may carry target addresses.
    !sdp.lines().any(|l| {
        l.trim_start()
            .to_ascii_lowercase()
            .starts_with("a=candidate:")
            || l.trim_start()
                .to_ascii_lowercase()
                .starts_with("a=end-of-candidates")
            || l.trim_start()
                .to_ascii_lowercase()
                .starts_with("a=remote-candidates:")
    }) && sdp.lines().any(|l| l.starts_with("a=fingerprint:sha-256 "))
        && sdp.lines().filter(|l| l.starts_with("m=")).count() == 1
        && sdp.lines().any(|l| l.starts_with("m=application "))
}
fn identity_blob(id: &str, pk: &sign::PublicKey, sk: &sign::SecretKey) -> ResultType<Bytes> {
    let data = hbb_common::message_proto::IdPk {
        id: id.to_owned(),
        pk: pk.as_ref().to_vec().into(),
        ..Default::default()
    }
    .write_to_bytes()?;
    Ok(sign::sign(&data, sk).into())
}
#[derive(Clone)]
struct Channel {
    diag: Trace,
    id: String,
    role: u32,
    capabilities: u64,
    pk: sign::PublicKey,
    tx: mpsc::Sender<RtcControl>,
    cancel: Arc<Notify>,
    next: u32,
    opened: bool,
    last_ping: Option<Instant>,
}
struct Session {
    diag: Trace,
    diagnostic_purpose: DiagPurpose,
    channel: [Bytes; 2],
    ids: [String; 2],
    seq: [u32; 2],
    ice: [usize; 2],
    offer: bool,
    answer: bool,
    purpose:Purpose,
    quic_end:[bool;2],
    quic_ready:[bool;2],
    deadline: Instant,
}
struct RetiredSession {
    channel: [Bytes; 2],
    ids: [String; 2],
    saw_offer: bool,
    purpose:Purpose,
    expires: Instant,
    remaining: usize,
}
#[derive(Default)]
struct Ledger {
    channels: HashMap<Bytes, Channel>,
    sessions: HashMap<Bytes, Session>,
    retired: HashMap<Bytes, RetiredSession>,
    tcp_runtime: Option<Arc<TcpReflectRuntime>>,
}
struct Hub {
    sk: sign::SecretKey,
    pm: PeerMap,
    ledger: Mutex<Ledger>,
    enrollment_enabled: bool,
    enrollment_budget: Mutex<EnrollmentBudget>,
}
impl Ledger {
    fn error(&self, channel: &Bytes, session: Bytes, reason: &str, sk: &sign::SecretKey) {
        if let Some(c) = self.channels.get(channel) {
            let _ = c.tx.try_send(signed(
                RtcControl {
                    version: VERSION,
                    kind: ERROR,
                    channel: channel.clone(),
                    peer_id: c.id.clone(),
                    role: c.role,
                    session,
                    reason: reason.to_owned(),
                    ..Default::default()
                },
                sk,
            ));
        }
    }
    fn retire_session(&mut self,id:&Bytes,reason:Reason)->Option<Session>{
        let session=self.sessions.remove(id)?;
        session.diag.summary(session.diagnostic_purpose,reason,session.offer,session.answer,session.ice,session.quic_ready);
        if session.purpose==Purpose::TcpReflect {
            if let Some(tcp)=&self.tcp_runtime{tcp.retire(id,reason);}
        }
        if self.channels.contains_key(&session.channel[1]){
            let now=Instant::now();
            self.retired.retain(|_,old|old.expires>now);
            let max=match session.purpose{Purpose::InitialQuic=>MAX_INITIAL_RETIRED_SESSIONS,Purpose::TcpReflect=>MAX_TCP_RETIRED_SESSIONS,Purpose::Rtc=>MAX_RETIRED_SESSIONS};
            if self.retired.values().filter(|v|v.purpose==session.purpose).count()>=max{
                if let Some(oldest)=self.retired.iter().filter(|(_,v)|v.purpose==session.purpose)
                    .min_by_key(|(_,v)|v.expires).map(|(k,_)|k.clone()){
                    self.retired.remove(&oldest);
                }
            }
            self.retired.insert(id.clone(),RetiredSession{
                channel:session.channel.clone(),ids:session.ids.clone(),saw_offer:session.offer,purpose:session.purpose,
                expires:now+SESSION_TTL,remaining:RETIRED_LATE_BUDGET,
            });
        }
        Some(session)
    }
    // The caller already verified the current channel's registered identity
    // and signature. Only exactly bound, well-formed late messages from the
    // original controlled generation can be ignored. They are NEVER sent to
    // a peer, counted as ICE, or allowed to recreate a session.
    fn ignore_retired_signal(&mut self,m:&RtcControl)->ResultType<()>{
        let Some(old)=self.retired.get_mut(&m.session) else{bail!("unknown session")};
        if m.role!=CONTROLLED || m.channel!=old.channel[1] || m.other_channel!=old.channel[0]
            || m.peer_id!=old.ids[1] || m.target_id!=old.ids[0] || Instant::now()>=old.expires
            || old.remaining==0 || !m.nonce.is_empty() || !m.challenge.is_empty()
            || !m.peer_pk.is_empty() || !m.signed_id_pk.is_empty() || m.capabilities!=0 || !m.reason.is_empty(){
            bail!("retired signal binding")
        }
        let valid=match m.kind{
            ANSWER=>old.saw_offer && m.seq==0 && match old.purpose{Purpose::TcpReflect=>valid_tcp_signal(&m.payload,ANSWER),Purpose::InitialQuic=>initial_quic::hello(&m.payload,2),Purpose::Rtc=>valid_sdp(&m.payload,ANSWER)},
            ICE=>old.saw_offer && m.seq>=1 && match old.purpose{Purpose::InitialQuic=>m.seq<=initial_quic::MAX_CANDIDATES as u32+2 && initial_quic::ice(&m.payload).is_some(),Purpose::Rtc=>m.seq<=MAX_CANDIDATES as u32 && valid_ice(&m.payload),Purpose::TcpReflect=>false},
            CLOSE=>m.seq<=MAX_CANDIDATES as u32+1 && m.payload.is_empty(),
            _=>false,
        };
        if !valid{bail!("invalid retired signal")}
        old.remaining-=1;
        Ok(())
    }
    fn remove_session(&mut self, id: &Bytes, reason: &str, sk: &sign::SecretKey) {
        let diagnostic_reason=match reason {"expired"=>Reason::Expired,"queue closed"=>Reason::Queue,_=>Reason::Closed};
        if let Some(s) = self.retire_session(id,diagnostic_reason) {
            for c in &s.channel {
                self.error(c, id.clone(), reason, sk);
            }
        }
    }
    fn cleanup(&mut self, sk: &sign::SecretKey) {
        if let Some(tcp)=&self.tcp_runtime{tcp.cleanup();}
        let now=Instant::now();
        self.retired.retain(|_,old|old.expires>now);
        let expired: Vec<_> = self
            .sessions
            .iter()
            .filter(|(_, s)| Instant::now() >= s.deadline)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            self.remove_session(&id, "expired", sk)
        }
    }
    fn disconnect(&mut self, ch: &Bytes, sk: &sign::SecretKey) {
        self.channels.remove(ch);
        self.retired.retain(|_,old|&old.channel[1]!=ch);
        let remove: Vec<_> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.channel.contains(ch))
            .map(|(id, _)| id.clone())
            .collect();
        for id in remove {
            self.remove_session(&id, "closed", sk)
        }
    }
    fn register(&mut self, ch: Bytes, c: Channel, sk: &sign::SecretKey) -> bool {
        if self.channels.contains_key(&ch) {
            return false;
        }
        let duplicate = self.channels.iter()
            .find(|(_, old)| old.role == c.role && old.id == c.id
                && purpose_for_caps(old.capabilities)==purpose_for_caps(c.capabilities))
            .map(|(id, old)| (id.clone(), old.pk, old.cancel.clone()));
        if let Some((old_ch, old_pk, cancel)) = duplicate {
            // Only a fresh possession-proven controlled listener of exactly
            // the same registered key may replace its half-open predecessor.
            // Random channel IDs are generations: old cleanup cannot touch
            // the new entry. Pending signaling is retired; established data
            // connections have already detached from this control ledger.
            if c.role != CONTROLLED || old_pk != c.pk {
                return false;
            }
            self.disconnect(&old_ch, sk);
            cancel.notify_one(); // permit survives before the old task starts selecting
        } else {
            let purpose=purpose_for_caps(c.capabilities);
            if purpose==Purpose::TcpReflect&&self.tcp_runtime.is_none(){return false;}
            let max=match purpose{Purpose::Rtc=>MAX_CHANNELS,Purpose::InitialQuic=>MAX_INITIAL_CHANNELS,Purpose::TcpReflect=>self.tcp_runtime.as_ref().map_or(0,|r|r.channel_limit())};
            if self.channels.values().filter(|old|purpose_for_caps(old.capabilities)==purpose).count()>=max{return false;}
        }
        self.channels.insert(ch, c);
        true
    }
    fn open(&mut self, m: &RtcControl, sk: &sign::SecretKey) -> ResultType<()> {
        self.open_with_policy(
            m,
            sk,
            super::ALWAYS_USE_RELAY.load(std::sync::atomic::Ordering::SeqCst),
        )
    }
    fn open_with_policy(
        &mut self,
        m: &RtcControl,
        sk: &sign::SecretKey,
        force_relay: bool,
    ) -> ResultType<()> {
        // Admin may enable relay-only after listener startup. Existing data
        // connections are independent; new RTC sessions fail closed.
        if force_relay {
            bail!("RTC forbidden by current relay policy");
        }
        let Some(c) = self.channels.get(&m.channel).cloned() else {
            bail!("channel absent")
        };
        if c.role != CONTROLLER
            || m.peer_id == m.target_id
            || !valid_id(&m.target_id)
            || m.nonce.len() != 32
            || !m.session.is_empty()
            || !m.challenge.is_empty()
            || !m.other_channel.is_empty()
            || !m.peer_pk.is_empty()
            || !m.signed_id_pk.is_empty()
            || m.capabilities != 0
            || !m.reason.is_empty()
        {
            bail!("invalid open")
        }
        let initial=initial_quic::purpose(&m.payload);
        let tcp=m.payload.starts_with(b"ZZT1");
        let purpose=if tcp {Purpose::TcpReflect}else if initial{Purpose::InitialQuic}else{Purpose::Rtc};
        let max=match purpose{Purpose::Rtc=>MAX_SESSIONS,Purpose::InitialQuic=>MAX_INITIAL_SESSIONS,Purpose::TcpReflect=>self.tcp_runtime.as_ref().map_or(0,|r|r.session_limit())};
        if self.sessions.values().filter(|s|s.purpose==purpose).count() >= max
            || self.sessions.values().any(|s| s.channel[0] == m.channel)
        {
            bail!("session capacity")
        }
        // Separate possession-proven signaling channel for QUIC means the
        // existing RTC listener remains independently eligible, not replaced.
        if purpose_for_caps(c.capabilities)!=purpose{bail!("signed channel purpose mismatch");}
        let Some((other_ch, other)) = self
            .channels
            .iter()
            .find(|(_, x)| x.role == CONTROLLED && x.id == m.target_id
                && purpose_for_caps(x.capabilities)==purpose)
            .map(|(k, v)| (k.clone(), v.clone()))
        else {
            bail!("target unavailable")
        };
        if self
            .sessions
            .values()
            .filter(|s| s.channel[1] == other_ch)
            .count()
            >= MAX_INBOUND
        {
            bail!("target busy")
        }
        // This public route hint is not a credential or application session
        // secret. A controlled endpoint must independently look it up in its
        // live authorized-session registry before accepting a candidate.
        let handover = m.payload.starts_with(HANDOVER_MAGIC);
        let requested = if tcp{
            let required=CAP_DURATION|CAP_TCP_REFLECT;
            if self.tcp_runtime.is_none()||c.capabilities&other.capabilities&required!=required{
                bail!("TCP reflection capability unavailable");
            }
            OpenPurpose::parse(&m.payload).map_err(|_|hbb_common::anyhow::anyhow!("invalid TCP reflection purpose"))?.requested_ms
        }else if initial{
            let required=CAP_DURATION|CAP_INITIAL_QUIC;
            if c.capabilities&other.capabilities&required!=required{bail!("initial QUIC capability unavailable");}
            initial_quic::duration(&m.payload).ok_or_else(||hbb_common::anyhow::anyhow!("invalid initial QUIC duration"))?
        }else if handover {
            let required = CAP_DURATION | CAP_HANDOVER;
            if m.payload.len() != HANDOVER_LEN
                || c.capabilities & other.capabilities & required != required
                || m.payload[8..] == [0u8; 32]
            {
                bail!("unsupported or invalid RTC handover");
            }
            let value = u32::from_be_bytes(m.payload[4..8].try_into()?);
            if !(DEFAULT_ATTEMPT_MS..=MAX_ATTEMPT_MS).contains(&value) {
                bail!("invalid RTC handover duration");
            }
            value
        } else if m.payload.is_empty() {
            DEFAULT_ATTEMPT_MS
        } else {
            if c.capabilities & CAP_DURATION == 0 || m.payload.len() != 4 {
                bail!("unsupported RTC duration");
            }
            let value = u32::from_be_bytes(m.payload.as_ref().try_into()?);
            if !(DEFAULT_ATTEMPT_MS..=MAX_ATTEMPT_MS).contains(&value) {
                bail!("invalid RTC duration");
            }
            value
        };
        let agreed = if c.capabilities & other.capabilities & CAP_DURATION != 0 {
            requested
        } else {
            DEFAULT_ATTEMPT_MS
        };
        let duration_payload = |caps: u64| -> Bytes {
            if handover || initial || tcp {
                // Both peers have the same negotiated capability, duration
                // and purpose; the canonical frame signs the complete payload.
                m.payload.clone()
            } else if caps & CAP_DURATION != 0 { agreed.to_be_bytes().to_vec().into() }
            else { Bytes::new() }
        };
        let session = random_id();
        let common = RtcControl {
            version: VERSION,
            kind: INVITE,
            peer_id: c.id.clone(),
            target_id: other.id.clone(),
            nonce: m.nonce.clone(),
            session: session.clone(),
            ..Default::default()
        };
        let a = signed(
            RtcControl {
                channel: m.channel.clone(),
                other_channel: other_ch.clone(),
                role: CONTROLLER,
                payload: duration_payload(c.capabilities),
                peer_pk: other.pk.as_ref().to_vec().into(),
                signed_id_pk: identity_blob(&other.id, &other.pk, sk)?,
                ..common.clone()
            },
            sk,
        );
        let b = signed(
            RtcControl {
                channel: other_ch.clone(),
                other_channel: m.channel.clone(),
                role: CONTROLLED,
                payload: duration_payload(other.capabilities),
                peer_pk: c.pk.as_ref().to_vec().into(),
                signed_id_pk: identity_blob(&c.id, &c.pk, sk)?,
                ..common
            },
            sk,
        );
        // Reserve both queue slots before enqueueing either invitation.
        let pa =
            c.tx.try_reserve()
                .map_err(|_| hbb_common::anyhow::anyhow!("controller queue full"))?;
        let pb = other
            .tx
            .try_reserve()
            .map_err(|_| hbb_common::anyhow::anyhow!("target queue full"))?;
        let trace=Trace::new();
        let diagnostic_purpose=if tcp {DiagPurpose::TcpReflect} else if initial {DiagPurpose::InitialQuic} else if handover {DiagPurpose::RtcHandover} else {DiagPurpose::Rtc};
        let deadline=Instant::now()+SESSION_TTL;
        if tcp {
            let op=OpenPurpose::parse(&m.payload).map_err(|_|hbb_common::anyhow::anyhow!("invalid TCP OPEN"))?;
            let id32=|v:&[u8]|Id::try_from(v).map_err(|_|hbb_common::anyhow::anyhow!("TCP control id"));
            let auth=CurrentAuthority{session:id32(&session)?,attempt:id32(&m.nonce)?,owner_hint:op.owner_hint,
                channels:[id32(&m.channel)?,id32(&other_ch)?],ids:[c.id.clone(),other.id.clone()],
                keys:[c.pk.0,other.pk.0],caps:[c.capabilities,other.capabilities],valid_until:deadline,enabled:true};
            self.tcp_runtime.as_ref().ok_or_else(||hbb_common::anyhow::anyhow!("TCP runtime unavailable"))?.open(auth,&a,&b,trace.clone())?;
        }
        self.sessions.insert(
            session,
            Session {
                diag:trace.clone(),
                diagnostic_purpose,
                channel: [m.channel.clone(), other_ch],
                ids: [c.id, other.id],
                seq: [0, 0],
                ice: [0, 0],
                offer: false,
                answer: false,
                purpose,
                quic_end:[false;2],
                quic_ready:[false;2],
                deadline,
            },
        );
        pa.send(a);
        pb.send(b);
        trace.paired(diagnostic_purpose,&c.diag,&other.diag);
        Ok(())
    }
    fn signal(&mut self, m: &RtcControl, sk: &sign::SecretKey) -> ResultType<()> {
        let session_id = m.session.clone();
        let Some(s) = self.sessions.get_mut(&session_id) else {
            return self.ignore_retired_signal(m);
        };
        let i = match m.role {
            CONTROLLER => 0,
            CONTROLLED => 1,
            _ => bail!("bad role"),
        };
        if Instant::now() >= s.deadline
            || m.channel != s.channel[i]
            || m.other_channel != s.channel[1 - i]
            || m.peer_id != s.ids[i]
            || m.target_id != s.ids[1 - i]
            || m.seq != s.seq[i]
            || !m.nonce.is_empty()
            || !m.challenge.is_empty()
            || !m.peer_pk.is_empty()
            || !m.signed_id_pk.is_empty()
            || m.capabilities != 0
            || !m.reason.is_empty()
        {
            bail!("signal binding")
        }
        if s.purpose==Purpose::TcpReflect{return self.signal_tcp(m,sk);}
        match m.kind {
            OFFER => {
                if i != 0 || s.offer || !(if s.purpose==Purpose::InitialQuic{initial_quic::hello(&m.payload,1)}else{valid_sdp(&m.payload,OFFER)}) {
                    bail!("bad offer")
                }
                s.offer = true
            }
            ANSWER => {
                if i != 1 || !s.offer || s.answer || !(if s.purpose==Purpose::InitialQuic{initial_quic::hello(&m.payload,2)}else{valid_sdp(&m.payload,ANSWER)}) {
                    bail!("bad answer")
                }
                s.answer = true
            }
            ICE => {
                if !s.offer || (i==1&&!s.answer){bail!("bad ice");}
                if s.purpose==Purpose::InitialQuic {
                    match initial_quic::ice(&m.payload) {
                        Some(initial_quic::IceKind::Candidate) if !s.quic_end[i] && s.ice[i]<initial_quic::MAX_CANDIDATES=>{s.ice[i]+=1;}
                        Some(initial_quic::IceKind::End) if !s.quic_end[i]=>{s.quic_end[i]=true;}
                        Some(initial_quic::IceKind::Ready) if !s.quic_ready[i] && s.answer=>{s.quic_ready[i]=true;}
                        _=>bail!("bad initial QUIC candidate or marker"),
                    }
                }else{
                    if s.ice[i]>=MAX_CANDIDATES||!valid_ice(&m.payload){bail!("bad ice");}
                    s.ice[i]+=1;
                }
            }
            CLOSE => {
                if !m.payload.is_empty() {
                    bail!("bad close")
                }
            }
            _ => bail!("bad kind"),
        }
        let diagnostic_stage=match m.kind {
            OFFER=>Some(Stage::OfferForwarded),
            ANSWER=>Some(Stage::AnswerForwarded),
            ICE if s.purpose==Purpose::InitialQuic=>match initial_quic::ice(&m.payload) {
                Some(initial_quic::IceKind::Candidate) if s.ice[i]==1=>Some(Stage::CandidateFirst),
                Some(initial_quic::IceKind::End)=>Some(Stage::CandidateEnd),
                Some(initial_quic::IceKind::Ready)=>Some(Stage::PeerReadyMarker),
                _=>None,
            },
            ICE if s.ice[i]==1=>Some(Stage::CandidateFirst),
            _=>None,
        };
        let trace=s.diag.clone();let purpose=s.diagnostic_purpose;
        let dst = s.channel[1 - i].clone();
        s.seq[i] = s.seq[i]
            .checked_add(1)
            .ok_or_else(|| hbb_common::anyhow::anyhow!("sequence overflow"))?;
        if self
            .channels
            .get(&dst)
            .map_or(true, |c| c.tx.try_send(m.clone()).is_err())
        {
            self.remove_session(&session_id, "queue closed", sk);
            // A valid answerer message racing a dead controller must not
            // invalidate the persistent listener or another remote session.
            if i==1{return Ok(());}
            bail!("signal queue closed")
        }
        if let Some(stage)=diagnostic_stage {trace.event(purpose,stage,m.role,Reason::None);}
        if m.kind == CLOSE {
            self.retire_session(&session_id,Reason::Cancelled);
        }
        Ok(())
    }
    // Called after existing signal binding and signed identity checks.
    // Reserve all outgoing queue slots before changing the TCP grant state.
    fn signal_tcp(&mut self,m:&RtcControl,sk:&sign::SecretKey)->ResultType<()>{
        let runtime=self.tcp_runtime.clone().ok_or_else(||hbb_common::anyhow::anyhow!("TCP runtime absent"))?;
        let id=m.session.clone();
        let s=self.sessions.get_mut(&id).ok_or_else(||hbb_common::anyhow::anyhow!("TCP session absent"))?;
        if s.purpose!=Purpose::TcpReflect{bail!("wrong TCP purpose");}
        let i=if m.role==CONTROLLER{0}else{1};
        let c=self.channels.get(&s.channel[0]).cloned().ok_or_else(||hbb_common::anyhow::anyhow!("TCP controller absent"))?;
        let d=self.channels.get(&s.channel[1]).cloned().ok_or_else(||hbb_common::anyhow::anyhow!("TCP controlled absent"))?;
        match m.kind{
            OFFER=>{
                if i!=0||s.offer||!valid_tcp_signal(&m.payload,OFFER){bail!("bad TCP offer");}
                let slot=d.tx.try_reserve().map_err(|_|hbb_common::anyhow::anyhow!("TCP offer queue"))?;
                runtime.offer(m)?;s.offer=true;s.seq[0]=1;
                slot.send(m.clone());
                s.diag.event(DiagPurpose::TcpReflect,Stage::OfferForwarded,m.role,Reason::None);
            }
            ANSWER=>{
                if i!=1||!s.offer||s.answer||!valid_tcp_signal(&m.payload,ANSWER){bail!("bad TCP answer");}
                let answer_slot=c.tx.try_reserve().map_err(|_|hbb_common::anyhow::anyhow!("TCP answer queue"))?;
                let a=c.tx.try_reserve().map_err(|_|hbb_common::anyhow::anyhow!("TCP grant queue"))?;
                let b=d.tx.try_reserve().map_err(|_|hbb_common::anyhow::anyhow!("TCP grant queue"))?;
                let [ga,gb]=runtime.answer(m)?;
                s.answer=true;s.seq[1]=1;
                answer_slot.send(m.clone());a.send(ga);b.send(gb);
                s.diag.event(DiagPurpose::TcpReflect,Stage::AnswerForwarded,m.role,Reason::None);
                s.diag.event(DiagPurpose::TcpReflect,Stage::GrantIssued,0,Reason::None);
            }
            CLOSE=>{
                if !m.payload.is_empty(){bail!("bad TCP close");}
                let dst=if i==0{&d.tx}else{&c.tx};
                let sent=dst.try_send(m.clone()).is_ok();
                self.retire_session(&id,Reason::Cancelled);
                // Existing independent application route remains unaffected.
                if !sent{self.error(&m.channel,id,"TCP closed",sk);}
            }
            _=>bail!("invalid TCP message kind"),
        }
        Ok(())
    }
    fn dispatch(&mut self, m: RtcControl, sk: &sign::SecretKey) -> ResultType<()> {
        self.cleanup(sk);
        let Some(c) = self.channels.get_mut(&m.channel) else {
            bail!("channel absent")
        };
        if m.version != VERSION || m.role != c.role || m.peer_id != c.id || !verify(&m, &c.pk) {
            bail!("bad auth")
        }
        match m.kind {
            OPEN | PING => {
                if m.seq != c.next {
                    bail!("bad sequence")
                }
                c.next = c
                    .next
                    .checked_add(1)
                    .ok_or_else(|| hbb_common::anyhow::anyhow!("sequence overflow"))?;
                if m.kind == OPEN {
                    if c.opened {
                        bail!("one open per controller channel")
                    }
                    c.opened = true;
                    self.open(&m, sk)
                } else if m.target_id.is_empty()
                    && m.session.is_empty()
                    && m.nonce.is_empty()
                    && m.challenge.is_empty()
                    && m.payload.is_empty()
                    && m.other_channel.is_empty()
                    && m.peer_pk.is_empty()
                    && m.signed_id_pk.is_empty()
                    && m.capabilities == 0
                    && m.reason.is_empty()
                {
                    if c.last_ping
                        .map_or(false, |t| t.elapsed() < Duration::from_secs(1))
                    {
                        bail!("heartbeat rate")
                    }
                    c.last_ping = Some(Instant::now());
                    c.tx.try_send(signed(m, sk))
                        .map_err(|_| hbb_common::anyhow::anyhow!("heartbeat queue closed"))?;
                    Ok(())
                } else {
                    bail!("bad heartbeat")
                }
            }
            OFFER | ANSWER | ICE | CLOSE => self.signal(&m, sk),
            _ => bail!("bad message"),
        }
    }
}
async fn send_control<T: SinkExt<Message> + Unpin>(ws: &mut T, msg: RtcControl) -> ResultType<()>
where
    T::Error: std::error::Error + Send + Sync + 'static,
{
    let mut env = RendezvousMessage::new();
    env.set_rtc_control(msg);
    timeout(
        AUTH_TIMEOUT,
        ws.send(Message::Binary(env.write_to_bytes()?.into())),
    )
    .await??;
    Ok(())
}
fn parse_control(bytes: &[u8]) -> ResultType<RtcControl> {
    if bytes.len() > MAX_FRAME {
        bail!("rtc frame large")
    }
    match RendezvousMessage::parse_from_bytes(bytes)?.union {
        Some(rendezvous_message::Union::RtcControl(m)) => Ok(m),
        _ => bail!("rtc control required"),
    }
}
async fn read_control(ws: &mut Ws) -> ResultType<RtcControl> {
    match timeout(AUTH_TIMEOUT, ws.next()).await? {
        Some(Ok(Message::Binary(b))) => {
            let m=parse_control(&b)?;
            if m.capabilities&CAP_TCP_REFLECT!=0 {
                super::tcp_reflect_ledger::single_control_payload(&b,super::tcp_reflect_ledger::RTC_UNION_FIELD)
                    .map_err(|_|hbb_common::anyhow::anyhow!("TCP control envelope"))?;
            }
            Ok(m)
        },
        _ => bail!("rtc control expected"),
    }
}
pub(super) async fn registered_identity(pm:&PeerMap,id:&str,role:u32)->ResultType<sign::PublicKey>{
        match role {
            CONTROLLER => {
                // A controlling-only device need not run native incoming
                // sharing. Read only its existing canonical GUID/public key
                // without populating the native peer map or marking it online.
                // Reject any stale/inconsistent in-memory enrollment.
                let Some((guid, pk)) = pm.db.rtc_controller_identity(id).await? else {
                    bail!("controller not enrolled");
                };
                if guid.is_empty() { bail!("controller not enrolled"); }
                if let Some(cached) = pm.get_in_memory(id).await {
                    let cached = cached.read().await;
                    if cached.guid != guid || cached.pk.as_ref() != pk.as_slice() {
                        bail!("controller enrollment inconsistent");
                    }
                }
                sign::PublicKey::from_slice(&pk)
                    .ok_or_else(|| hbb_common::anyhow::anyhow!("peer key invalid"))
            }
            CONTROLLED => {
                // A controlled listener must still have fresh native registration.
                let Some(peer) = pm.get_in_memory(id).await else {
                    bail!("peer not online");
                };
                let peer = peer.read().await;
                if peer.last_reg_time.elapsed() >= Duration::from_secs(30) {
                    bail!("peer not online");
                }
                sign::PublicKey::from_slice(&peer.pk)
                    .ok_or_else(|| hbb_common::anyhow::anyhow!("peer key invalid"))
            }
            _ => bail!("invalid RTC identity role"),
        }
    }
impl Hub {
    async fn registered(&self,id:&str,role:u32)->ResultType<sign::PublicKey>{registered_identity(&self.pm,id,role).await}
    /// Enrollment is opt-in and only accepts unused random-mobile identity IDs. It cannot
    /// modify an existing registration, control a device, or occupy an RTC channel.
    async fn enroll_mobile_controller(&self, ws: &mut Ws, hello: &RtcControl) -> ResultType<()> {
        if !self.enrollment_enabled || hello.role!=CONTROLLER || !mobile_auto_id(&hello.peer_id) || hello.capabilities & CAP_DURATION == 0
            || self.pm.db.get_peer(&hello.peer_id).await?.is_some()
            || self.pm.get_in_memory(&hello.peer_id).await.is_some() {
            bail!("controller not enrolled");
        }
        if !self.enrollment_budget.lock().await.allow(&hello.peer_id,Instant::now()) {
            bail!("controller enrollment rate");
        }
        let challenge=signed(RtcControl{
            version:VERSION,kind:ENROLL_CHALLENGE,peer_id:hello.peer_id.clone(),role:CONTROLLER,
            nonce:hello.nonce.clone(),channel:random_id(),challenge:random_id(),
            payload:Bytes::from_static(ENROLL_PURPOSE),capabilities:CAP|hello.capabilities,
            ..Default::default()
        },&self.sk);
        // Per-connection unpredictable challenge, never stored globally or reissued.
        timeout(ENROLL_TIMEOUT,send_control(ws,challenge.clone())).await??;
        let prove=timeout(ENROLL_TIMEOUT,read_control(ws)).await??;
        // Payload: fixed purpose || exact mobile UUID (= durable pubkey) || client-selected
        // WSS endpoint SHA256. Endpoint hash is only echoed/signed, never trusted as a URL/scope.
        if prove.payload.len()!=4+32+32 || &prove.payload[..4]!=ENROLL_PURPOSE
            || prove.peer_pk.len()!=32 || prove.payload[4..36]!=prove.peer_pk[..] {
            bail!("controller enrollment format");
        }
        let pk=sign::PublicKey::from_slice(&prove.peer_pk)
            .ok_or_else(||hbb_common::anyhow::anyhow!("controller enrollment invalid key"))?;
        let expected=RtcControl{kind:ENROLL_PROVE,peer_pk:prove.peer_pk.clone(),payload:prove.payload.clone(),..challenge};
        if signing_bytes(&prove)!=signing_bytes(&expected) || !verify(&prove,&pk) {
            bail!("controller enrollment proof rejected");
        }
        // Bound the entire enrollment-only critical section, including lock
        // wait and database IO. Transaction drop rolls back if interrupted;
        // a committed exact identity is harmless if receipt transmission fails.
        timeout(ENROLL_TIMEOUT,async{
            let _registration=self.pm.registration_lock(&hello.peer_id).lock_owned().await;
            // Refuse stale native cache entries. If a concurrent native register finished first,
            // canonical matching UUID/key is the only acceptable idempotent outcome.
            if let Some(cached)=self.pm.get_in_memory(&hello.peer_id).await {
                let row=self.pm.db.get_peer(&hello.peer_id).await?
                    .ok_or_else(||hbb_common::anyhow::anyhow!("controller enrollment native cache inconsistent"))?;
                let cached=cached.read().await;
                if cached.guid!=row.guid || cached.uuid.as_ref()!=pk.as_ref() || cached.pk.as_ref()!=pk.as_ref()
                    || row.status==Some(0) {
                    bail!("controller enrollment native cache conflict");
                }
            }
            self.pm.db.enroll_rtc_mobile_controller(&hello.peer_id,pk.as_ref()).await?;
            if self.registered(&hello.peer_id,CONTROLLER).await?!=pk {
                bail!("controller enrollment canonical mismatch");
            }
            Ok::<(),hbb_common::anyhow::Error>(())
        }).await??;
        // Receipt is separate from ordinary auth; only the normal proof can become an RTC channel.
        send_control(ws,signed(RtcControl{kind:ENROLL_READY,..prove},&self.sk)).await?;
        Ok(())
    }

    async fn serve(self: Arc<Self>, stream: TcpStream) -> ResultType<()> {
        // No trace is allocated before durable-key proof and identity recheck.
        let mut phase=Stage::Handshake;
        let mut authenticated=None;
        let result=self.serve_inner(stream,&mut phase,&mut authenticated).await;
        if let Err(e)=&result {
            if let Some((trace,purpose,role))=authenticated {
                if phase!=Stage::ChannelClosed{trace.event(purpose,Stage::AuthRejected,role,Reason::classify(e));}
            }else{diag::unauth(phase,Reason::classify(e));}
        }
        result
    }

    async fn serve_inner(&self,stream:TcpStream,phase:&mut Stage,
        authenticated:&mut Option<(Trace,DiagPurpose,u32)>)->ResultType<()> {
        let cfg = tungstenite::protocol::WebSocketConfig::default()
            .max_message_size(Some(MAX_FRAME))
            .max_frame_size(Some(MAX_FRAME))
            .read_buffer_size(8192)
            .write_buffer_size(8192);
        let callback = |req: &Request, res: Response| -> Result<Response, ErrorResponse> {
            if req.uri().path() == "/ws/rtc" && req.uri().query().is_none() {
                Ok(res)
            } else {
                let mut err = ErrorResponse::new(Some("not found".into()));
                *err.status_mut() = tungstenite::http::StatusCode::NOT_FOUND;
                Err(err)
            }
        };
        let mut ws = timeout(
            AUTH_TIMEOUT,
            accept_hdr_async_with_config(stream, callback, Some(cfg)),
        )
        .await??;
        *phase=Stage::Hello;
        let hello = read_control(&mut ws).await?;
        if hello.version != VERSION
            || hello.kind != HELLO
            || !valid_id(&hello.peer_id)
            || hello.nonce.len() != 32
            || !matches!(hello.role, CONTROLLER | CONTROLLED)
            || !hello.target_id.is_empty()
            || !hello.channel.is_empty()
            || !hello.challenge.is_empty()
            || !hello.session.is_empty()
            || hello.seq != 0
            || !hello.payload.is_empty()
            || !hello.signature.is_empty()
            || !hello.peer_pk.is_empty()
            || Purpose::from_hello(hello.capabilities,self.ledger.lock().await.tcp_runtime.is_some()).is_err()
            || !hello.reason.is_empty()
            || !hello.other_channel.is_empty()
            || !hello.signed_id_pk.is_empty()
        {
            bail!("invalid hello")
        }
        *phase=Stage::Identity;
        let tcp_scope=if purpose_for_caps(hello.capabilities)==Purpose::TcpReflect {
            self.ledger.lock().await.tcp_runtime.clone()
        }else{None};
        if let Some(runtime)=&tcp_scope{runtime.ensure_id_role(&hello.peer_id,hello.role)?;}
        let pk = match self.registered(&hello.peer_id,hello.role).await {
            Ok(pk)=>pk,
            Err(failure) if hello.role==CONTROLLER && self.enrollment_enabled && hello.capabilities & CAP_DURATION != 0 && tcp_scope.as_ref().map_or(true,|r|r.fixture_unscoped()) => {
                // A disabled, inconsistent, or already-enrolled identity must never get a
                // replacement challenge. enroll_mobile_controller requires absence of any row.
                if self.pm.db.get_peer(&hello.peer_id).await?.is_some() {return Err(failure);}
                *phase=Stage::EnrollmentReady;
                self.enroll_mobile_controller(&mut ws,&hello).await?;
                diag::legacy(DiagPurpose::Registration,Stage::Registered,Reason::None);
                *phase=Stage::Identity;
                self.registered(&hello.peer_id,hello.role).await?
            }
            Err(failure)=>return Err(failure),
        };
        if let Some(runtime)=&tcp_scope{runtime.ensure_role(&hello.peer_id,&pk,hello.role).await?;}
        let ch = random_id();
        let challenge = signed(
            RtcControl {
                version: VERSION,
                kind: CHALLENGE,
                peer_id: hello.peer_id.clone(),
                role: hello.role,
                nonce: hello.nonce,
                channel: ch.clone(),
                challenge: random_id(),
                peer_pk: pk.as_ref().to_vec().into(),
                capabilities: CAP | hello.capabilities,
                ..Default::default()
            },
            &self.sk,
        );
        *phase=Stage::Proof;
        send_control(&mut ws, challenge.clone()).await?;
        let prove = read_control(&mut ws).await?;
        let expected = RtcControl {
            kind: PROVE,
            ..challenge.clone()
        };
        if signing_bytes(&prove) != signing_bytes(&expected)
            || !verify(&prove, &pk)
            || self.registered(&prove.peer_id,prove.role).await? != pk
        {
            bail!("proof rejected")
        }
        if let Some(runtime)=&tcp_scope{runtime.ensure_role(&prove.peer_id,&pk,prove.role).await?;}
        let trace=Trace::new();
        let purpose=if prove.capabilities&CAP_TCP_REFLECT!=0{DiagPurpose::TcpReflect}else if prove.capabilities&CAP_INITIAL_QUIC!=0{DiagPurpose::InitialQuic}else{DiagPurpose::Rtc};
        *authenticated=Some((trace.clone(),purpose,prove.role));
        let (tx, mut rx) = mpsc::channel(64);
        let channel = Channel {
            diag:trace.clone(),
            id: prove.peer_id.clone(),
            role: prove.role,
            capabilities: prove.capabilities,
            pk,
            tx,
            cancel: Arc::new(Notify::new()),
            next: 0,
            opened: false,
            last_ping: None,
        };
        if !self
            .ledger
            .lock()
            .await
            .register(ch.clone(), channel.clone(), &self.sk)
        {
            bail!("channel unavailable")
        }
        let mut close_reason=None;
        *phase=Stage::ChannelClosed;
        let result=async{
            send_control(&mut ws,signed(RtcControl{kind:READY,..prove},&self.sk)).await?;
            trace.event(purpose,Stage::ChannelReady,channel.role,Reason::None);
            let (mut writer,mut reader)=ws.split();
            let mut last=Instant::now();
            let mut tick=tokio::time::interval(Duration::from_secs(5));
            loop{
                tokio::select! {
                    biased;
                    _=channel.cancel.notified()=>break,
                    _=tick.tick()=>{

                        // Preserve existing short circuit: an expired idle deadline
                        // does not perform another DB/identity read.
                        if last.elapsed()>IDLE {close_reason=Some(Reason::Timeout);break;}
                        if self.registered(&channel.id,channel.role).await?!=channel.pk {close_reason=Some(Reason::Identity);break;}
                        if let Some(runtime)=&tcp_scope{runtime.ensure_role(&channel.id,&channel.pk,channel.role).await?;}
                        self.ledger.lock().await.cleanup(&self.sk);
                    }
                    msg=rx.recv()=>match msg{Some(msg)=>send_control(&mut writer,msg).await?,None=>break},
                    incoming=reader.next()=>match incoming{
                        Some(Ok(Message::Binary(b)))=>{
                            let m=parse_control(&b)?;
                            if purpose_for_caps(channel.capabilities)==Purpose::TcpReflect {
                                super::tcp_reflect_ledger::single_control_payload(&b,super::tcp_reflect_ledger::RTC_UNION_FIELD)
                                    .map_err(|_|hbb_common::anyhow::anyhow!("TCP control envelope"))?;
                            }
                            if m.channel!=ch||self.registered(&channel.id,channel.role).await?!=channel.pk {bail!("channel changed")}
                            if let Some(runtime)=&tcp_scope{runtime.ensure_role(&channel.id,&channel.pk,channel.role).await?;}
                            last=Instant::now();
                            let sess=m.session.clone();
                            let open=m.kind==OPEN;
                            let valid_target=if m.kind==OPEN {
                                let mut registered=self.registered(&m.target_id,CONTROLLED).await.ok();
                                if let (Some(runtime),Some(pk))=(&tcp_scope,registered.as_ref()) {
                                    if runtime.ensure_role(&m.target_id,pk,CONTROLLED).await.is_err(){registered=None;}
                                }
                                let lock=self.ledger.lock().await;
                                registered.map_or(false,|pk|lock.channels.values().any(|c|c.role==CONTROLLED&&c.id==m.target_id&&c.pk==pk
                                    &&purpose_for_caps(c.capabilities)==purpose_for_caps(channel.capabilities)))
                            } else {true};
                            let result=if valid_target {self.ledger.lock().await.dispatch(m,&self.sk)}else{Err(hbb_common::anyhow::anyhow!("target unavailable"))};
                            if let Err(e)=result{
                                let reason=Reason::classify(&e);close_reason=Some(reason);
                                trace.event(purpose,if open{Stage::OpenRejected}else{Stage::SignalRejected},channel.role,reason);
                                send_control(&mut writer,signed(RtcControl{version:VERSION,kind:ERROR,channel:ch.clone(),peer_id:channel.id.clone(),role:channel.role,session:sess,reason:"rejected".into(),..Default::default()},&self.sk)).await?;
                                break;
                            }
                        },
                        Some(Ok(Message::Ping(p)))=>{timeout(AUTH_TIMEOUT,writer.send(Message::Pong(p))).await??;},
                        Some(Ok(Message::Pong(_)))=>{},
                        Some(Ok(Message::Close(_)))|None=>break,
                        Some(Err(e))=>{close_reason=Some(Reason::classify(&e.into()));bail!("rtc frame rejected");},
                        _=>bail!("rtc frame rejected")
                    }
                }
            }
            Ok::<(),hbb_common::anyhow::Error>(())
        }.await;
        let close_reason=close_reason.unwrap_or_else(||result.as_ref().err().map(Reason::classify).unwrap_or(Reason::Closed));
        trace.event(purpose,Stage::ChannelClosed,channel.role,close_reason);
        self.ledger.lock().await.disconnect(&ch, &self.sk);
        result
    }
}
pub(crate) async fn start(listener: TcpListener, pm: PeerMap, sk: sign::SecretKey,tcp_runtime:Option<Arc<TcpReflectRuntime>>) {
    let extra=tcp_runtime.as_ref().map_or(0,|r|r.channel_limit());
    let enrollment_enabled=pm.controller_enrollment_enabled;
    let hub = Arc::new(Hub {
        pm,
        sk,
        ledger: Mutex::new(Ledger{tcp_runtime,..Default::default()}),
        enrollment_enabled,
        enrollment_budget: Mutex::new(EnrollmentBudget::default()),
    });
    let permits = Arc::new(Semaphore::new(MAX_CHANNELS + MAX_INITIAL_CHANNELS + MAX_HANDSHAKES + extra));
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                if let Ok(permit) = permits.clone().try_acquire_owned() {
                    let hub = hub.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if hub.serve(stream).await.is_err() {
                            // Errors already classified in serve; never print raw
                            // DB, WebSocket, authentication or payload errors.
                            log::debug!("RTC control ended");
                        }
                    });
                }
            }
            Err(e) => {
                log::error!("RTC listener failed: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore="explicit isolated verified TLS controller enrollment fixture"]
    async fn mobile_enrollment_loopback_hub_fixture() {
        assert_eq!(std::env::var("ZZDESK_QA_ENROLLMENT").as_deref(),Ok("1"));
        let dir=std::path::PathBuf::from(std::env::var("ZZDESK_QA_ENROLL_DIR").unwrap());
        assert!(dir.is_absolute()&&dir.is_dir()&&dir.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("enrollment-wss-fixture-")));
        let ready=dir.join("ready.json");let done=dir.join("done");
        assert!(!ready.exists()&&!done.exists());
        sodiumoxide::init().unwrap();
        let tmp=tempfile::tempdir().unwrap();let db=tmp.path().join("enrollment-wss.sqlite");
        let mut pm=PeerMap::isolated_test_map(db.to_str().unwrap()).await.unwrap();
        let (bp,bsk)=sign::gen_keypair();let (root,root_sk)=sign::gen_keypair();
        let aid="1234567890";let bid="qa-enrollment-host";
        let peer=pm.get_or(bid).await;
        assert_eq!(pm.update_pk(bid.into(),peer,"127.0.0.1:42111".parse().unwrap(),
            vec![2;16].into(),bp.0.to_vec().into(),"127.0.0.1".into()).await,
            hbb_common::rendezvous_proto::register_pk_response::Result::OK);
        let hub=Arc::new(Hub{pm,sk:root_sk,ledger:Mutex::new(Ledger::default()),enrollment_enabled:true,enrollment_budget:Mutex::new(EnrollmentBudget::default())});
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();let addr=listener.local_addr().unwrap();
        let info=serde_json::json!({"ws":addr.to_string(),"root":base64::encode(root.0),"controlled_id":bid,
            "controlled_pk":base64::encode(bp.0),"controlled_sk":base64::encode(bsk.0),"controller_id":aid});
        std::fs::write(&ready,serde_json::to_vec(&info).unwrap()).unwrap();
        let mut tick=tokio::time::interval(Duration::from_millis(100));
        let deadline=Instant::now()+Duration::from_secs(120);
        while Instant::now()<deadline&&!done.exists(){
            tokio::select! {
                _=tick.tick()=>{},
                result=listener.accept()=>{let(sock,_)=result.unwrap();let h=hub.clone();tokio::spawn(async move{if let Err(e)=h.serve(sock).await {eprintln!("fixture signaling failed: {e}");}});}
            }
        }
        assert!(done.exists(),"isolated client did not finish");
        assert!(hub.pm.db.get_peer(aid).await.unwrap().is_some());
        assert!(hub.registered(aid,CONTROLLED).await.is_err());
    }
    #[tokio::test]
    async fn fresh_mobile_controller_enrollment_then_invitation() {
        sodiumoxide::init().unwrap();
        let tmp=tempfile::tempdir().unwrap();
        let db=tmp.path().join("controller-enrollment.sqlite");
        let mut pm=PeerMap::isolated_test_map(db.to_str().unwrap()).await.unwrap();
        let (ap,ask)=sign::gen_keypair();let (bp,bsk)=sign::gen_keypair();let (root,root_sk)=sign::gen_keypair();
        let aid="1234567890";let bid="existing-host";
        let peer=pm.get_or(bid).await;
        assert_eq!(pm.update_pk(bid.into(),peer,"127.0.0.1:42111".parse().unwrap(),
            vec![2;16].into(),bp.0.to_vec().into(),"127.0.0.1".into()).await,hbb_common::rendezvous_proto::register_pk_response::Result::OK);
        let hub=Arc::new(Hub{pm,sk:root_sk,ledger:Mutex::new(Ledger::default()),enrollment_enabled:true,enrollment_budget:Mutex::new(EnrollmentBudget::default())});
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();let addr=listener.local_addr().unwrap();
        let copy=hub.clone();
        let accept=tokio::spawn(async move{loop{let (sock,_)=listener.accept().await.unwrap();let h=copy.clone();tokio::spawn(async move{let _=h.serve(sock).await;});}});
        let connect=|id:&'static str,role|async move{
            let sock=TcpStream::connect(addr).await.unwrap();
            let (mut ws,_)=tokio_tungstenite::client_async(format!("ws://{addr}/ws/rtc"),sock).await.unwrap();
            send_control(&mut ws,RtcControl{version:VERSION,kind:HELLO,role,peer_id:id.into(),nonce:random_id(),capabilities:CAP_DURATION,..Default::default()}).await.unwrap();
            ws
        };
        let mut b=connect(bid,CONTROLLED).await;
        let bc=read_control(&mut b).await.unwrap();assert_eq!(bc.kind,CHALLENGE);assert!(verify(&bc,&root));
        send_control(&mut b,signed(RtcControl{kind:PROVE,..bc},&bsk)).await.unwrap();
        assert_eq!(read_control(&mut b).await.unwrap().kind,READY);
        let mut a=connect(aid,CONTROLLER).await;
        let ec=read_control(&mut a).await.unwrap();assert_eq!(ec.kind,ENROLL_CHALLENGE);assert!(verify(&ec,&root));
        assert_eq!(ec.payload.as_ref(),ENROLL_PURPOSE);
        assert!(hub.pm.db.get_peer(aid).await.unwrap().is_none());
        let mut payload=ENROLL_PURPOSE.to_vec();payload.extend_from_slice(ap.as_ref());payload.extend_from_slice(&[7u8;32]);
        let proof=signed(RtcControl{kind:ENROLL_PROVE,peer_pk:ap.0.to_vec().into(),payload:payload.into(),..ec},&ask);
        send_control(&mut a,proof.clone()).await.unwrap();
        let er=read_control(&mut a).await.unwrap();assert_eq!(er.kind,ENROLL_READY);assert!(verify(&er,&root));
        assert_eq!(signing_bytes(&er),signing_bytes(&RtcControl{kind:ENROLL_READY,..proof.clone()}));
        let row=hub.pm.db.get_peer(aid).await.unwrap().unwrap();
        assert_eq!(row.uuid,ap.0);assert_eq!(row.pk,ap.0);assert!(hub.pm.get_in_memory(aid).await.is_none());
        assert!(hub.registered(aid,CONTROLLED).await.is_err());
        let ac=read_control(&mut a).await.unwrap();assert_eq!(ac.kind,CHALLENGE);assert!(verify(&ac,&root));
        let channel=ac.channel.clone();
        send_control(&mut a,signed(RtcControl{kind:PROVE,..ac},&ask)).await.unwrap();
        let ready=read_control(&mut a).await.unwrap();assert_eq!(ready.kind,READY);assert!(verify(&ready,&root));
        send_control(&mut a,signed(RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,peer_id:aid.into(),target_id:bid.into(),channel,nonce:random_id(),..Default::default()},&ask)).await.unwrap();
        let ai=read_control(&mut a).await.unwrap();let bi=read_control(&mut b).await.unwrap();
        assert_eq!(ai.kind,INVITE);assert_eq!(bi.kind,INVITE);assert_eq!(ai.session,bi.session);
        let mut repeat=connect(aid,CONTROLLER).await;
        assert_eq!(read_control(&mut repeat).await.unwrap().kind,CHALLENGE);
        assert_eq!(hub.pm.db.enroll_rtc_mobile_controller(aid,ap.as_ref()).await.unwrap(),row.guid);
        assert!(hub.pm.db.enroll_rtc_mobile_controller(aid,bp.as_ref()).await.is_err());
        let mut replay=connect("1234567891",CONTROLLER).await;assert_eq!(read_control(&mut replay).await.unwrap().kind,ENROLL_CHALLENGE);
        send_control(&mut replay,proof).await.unwrap();
        assert!(timeout(Duration::from_secs(3),read_control(&mut replay)).await.unwrap().is_err());
        assert!(hub.pm.db.get_peer("1234567891").await.unwrap().is_none());
        let mut fake=connect("1234567892",CONTROLLED).await;
        assert!(timeout(Duration::from_secs(3),read_control(&mut fake)).await.unwrap().is_err());
        assert!(hub.pm.db.get_peer("1234567892").await.unwrap().is_none());
        let mut reserved=connect(aid,CONTROLLER).await;
        let canonical=read_control(&mut reserved).await.unwrap();
        assert_eq!(canonical.kind,CHALLENGE);
        send_control(&mut reserved,signed(RtcControl{kind:PROVE,..canonical},&bsk)).await.unwrap();
        assert!(timeout(Duration::from_secs(3),read_control(&mut reserved)).await.unwrap().is_err());
        // Old caps cannot opt into registration.
        let sock=TcpStream::connect(addr).await.unwrap();
        let (mut old,_)=tokio_tungstenite::client_async(format!("ws://{addr}/ws/rtc"),sock).await.unwrap();
        send_control(&mut old,RtcControl{version:VERSION,kind:HELLO,role:CONTROLLER,peer_id:"1234567893".into(),nonce:random_id(),..Default::default()}).await.unwrap();
        assert!(timeout(Duration::from_secs(3),read_control(&mut old)).await.unwrap().is_err());
        assert!(hub.pm.db.get_peer("1234567893").await.unwrap().is_none());
        let mut expires=connect("1234567894",CONTROLLER).await;
        assert_eq!(read_control(&mut expires).await.unwrap().kind,ENROLL_CHALLENGE);
        let mut concurrent=connect("1234567894",CONTROLLER).await;
        assert!(timeout(Duration::from_secs(3),read_control(&mut concurrent)).await.unwrap().is_err());
        assert!(timeout(Duration::from_secs(4),read_control(&mut expires)).await.unwrap().is_err());
        assert!(hub.pm.db.get_peer("1234567894").await.unwrap().is_none());
        let disabled="1234567895";
        hub.pm.db.enroll_rtc_mobile_controller(disabled,ap.as_ref()).await.unwrap();
        use sqlx::Connection as _;
        let mut conn=sqlx::SqliteConnection::connect(db.to_str().unwrap()).await.unwrap();
        sqlx::query("update peer set status=0 where id=?").bind(disabled).execute(&mut conn).await.unwrap();
        assert!(hub.pm.db.enroll_rtc_mobile_controller(disabled,ap.as_ref()).await.is_err());
        let mut denied=connect(disabled,CONTROLLER).await;
        assert!(timeout(Duration::from_secs(3),read_control(&mut denied)).await.unwrap().is_err());
        assert_eq!(hub.pm.db.get_peer(disabled).await.unwrap().unwrap().status,Some(0));
        // Hold one native-registration stripe. New enrollment must time out,
        // while another stripe and existing canonical authentication continue.
        let blocked_id="1234567896";
        let lock=hub.pm.registration_lock(blocked_id);
        assert!(Arc::ptr_eq(&lock,&hub.pm.registration_lock(blocked_id)));
        let _held=lock.clone().lock_owned().await;
        assert!(timeout(Duration::from_millis(20),lock.clone().lock_owned()).await.is_err());
        let mut blocked=connect(blocked_id,CONTROLLER).await;
        let ec=read_control(&mut blocked).await.unwrap();
        assert_eq!(ec.kind,ENROLL_CHALLENGE);
        let mut payload=ENROLL_PURPOSE.to_vec();payload.extend_from_slice(ap.as_ref());payload.extend_from_slice(&[9;32]);
        send_control(&mut blocked,signed(RtcControl{kind:ENROLL_PROVE,peer_pk:ap.0.to_vec().into(),payload:payload.clone().into(),..ec},&ask)).await.unwrap();
        let free_id=(1234567990..1234568090).map(|i|i.to_string())
            .find(|id|!Arc::ptr_eq(&lock,&hub.pm.registration_lock(id))).unwrap();
        let sock=TcpStream::connect(addr).await.unwrap();
        let(mut free,_)=tokio_tungstenite::client_async(format!("ws://{addr}/ws/rtc"),sock).await.unwrap();
        send_control(&mut free,RtcControl{version:VERSION,kind:HELLO,role:CONTROLLER,peer_id:free_id.clone(),nonce:random_id(),capabilities:CAP_DURATION,..Default::default()}).await.unwrap();
        let ec=read_control(&mut free).await.unwrap();assert_eq!(ec.kind,ENROLL_CHALLENGE);
        send_control(&mut free,signed(RtcControl{kind:ENROLL_PROVE,peer_pk:ap.0.to_vec().into(),payload:payload.into(),..ec},&ask)).await.unwrap();
        assert_eq!(read_control(&mut free).await.unwrap().kind,ENROLL_READY);
        let mut known=connect(aid,CONTROLLER).await;
        assert_eq!(read_control(&mut known).await.unwrap().kind,CHALLENGE);
        assert!(timeout(Duration::from_secs(4),read_control(&mut blocked)).await.unwrap().is_err());
        assert!(hub.pm.db.get_peer(blocked_id).await.unwrap().is_none());
        assert!(hub.pm.db.get_peer(&free_id).await.unwrap().is_some());
        drop(_held);
        // Exhaust challenge admission; a new ID must fall back, but an existing
        // canonical controller still follows the normal challenge without quota use.
        {let mut budget=hub.enrollment_budget.lock().await;
            for i in 0..32 {budget.allow(&format!("{}",1234570000+i),Instant::now());}
        }
        let mut exhausted=connect("1234569999",CONTROLLER).await;
        assert!(timeout(Duration::from_secs(3),read_control(&mut exhausted)).await.unwrap().is_err());
        let mut known=connect(aid,CONTROLLER).await;
        assert_eq!(read_control(&mut known).await.unwrap().kind,CHALLENGE);
        accept.abort();
    }
    #[test]
    fn enrollment_budget_and_id_bounds() {
        assert!(mobile_auto_id("1234567890"));
        for id in ["87407796","0123456789","2000000000","19999999999","abcdefghij"] {assert!(!mobile_auto_id(id),"{id}");}
        let mut b=EnrollmentBudget::default();let now=Instant::now();
        assert!(b.allow("1234567890",now));assert!(!b.allow("1234567890",now));
        for i in 1..16 {assert!(b.allow(&format!("{}",1234567890+i),now));}
        assert!(!b.allow("1234567999",now));assert!(b.allow("1234567999",now+Duration::from_secs(61)));
        let mut daily=EnrollmentBudget::default();
        for period in 0..16 {
            let at=now+Duration::from_secs(61*period);
            for i in 0..16 {assert!(daily.allow(&format!("{}",1234567000+period*16+i),at));}
        }
        assert!(!daily.allow("1234569999",now+Duration::from_secs(1000)));
        assert!(daily.allow("1234569999",now+Duration::from_secs(86401)));
    }

    #[test]
    fn rtc_bind_never_uses_public_or_wildcard() {
        for v in ["", "0.0.0.0", "::", "8.8.8.8", "2001:4860:4860::8888"] {
            assert!(parse_private_bind(v).is_err(), "{v}");
        }
        assert_eq!(
            parse_private_bind("172.30.249.2").unwrap(),
            "172.30.249.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_private_bind("127.0.0.1").unwrap(),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
    }
    #[test]
    fn signature_binds_every_channel_field() {
        sodiumoxide::init().unwrap();
        let (pk, sk) = sign::gen_keypair();
        let mut m = signed(
            RtcControl {
                version: VERSION,
                kind: OPEN,
                peer_id: "test123".into(),
                target_id: "test456".into(),
                role: CONTROLLER,
                channel: random_id(),
                nonce: random_id(),
                ..Default::default()
            },
            &sk,
        );
        assert!(verify(&m, &pk));
        m.target_id = "test789".into();
        assert!(!verify(&m, &pk));
    }
    #[test]
    fn restrict_candidate_and_embedded_sdp() {
        let ice = |a: &str, typ: &str| {
            serde_json::json!({"candidate":format!("candidate:1 1 udp 2122260223 {} 50000 typ {}",a,typ)}).to_string()
        };
        assert!(valid_ice(ice("192.168.1.3", "host").as_bytes()));
        for ip in [
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "0.0.0.0",
            "fe80::1",
        ] {
            assert!(!valid_ice(ice(ip, "host").as_bytes()))
        }
        assert!(!valid_ice(ice("203.0.113.1", "relay").as_bytes()));
        let sdp = |lines: &str| {
            format!(
                "webrtc://{}",
                base64::encode(serde_json::json!({"type":"offer","sdp":lines}).to_string())
            )
        };
        assert!(valid_sdp(
            sdp("m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 XX\r\n")
                .as_bytes(),
            OFFER
        ));
        assert!(!valid_sdp(sdp("m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 XX\r\na=candidate:test\r\n").as_bytes(),OFFER));
    }

    struct Pair {
        ledger: Ledger,
        sk: sign::SecretKey,
        pk: sign::PublicKey,
        a: Bytes,
        b: Bytes,
        a_sk: sign::SecretKey,
        b_sk: sign::SecretKey,
        a_rx: mpsc::Receiver<RtcControl>,
        b_rx: mpsc::Receiver<RtcControl>,
    }
    impl Pair {
        fn new() -> Self {
            sodiumoxide::init().unwrap();
            let (pk, sk) = sign::gen_keypair();
            let (a_pk, a_sk) = sign::gen_keypair();
            let (b_pk, b_sk) = sign::gen_keypair();
            let a = random_id();
            let b = random_id();
            let (a_tx, a_rx) = mpsc::channel(64);
            let (b_tx, b_rx) = mpsc::channel(64);
            let mut ledger = Ledger::default();
            assert!(ledger.register(
                a.clone(),
                Channel {
                    diag:Trace::new(),id: "controller1".into(),
                    role: CONTROLLER,
                    capabilities: CAP,
                    pk: a_pk,
                    tx: a_tx,
                    cancel: Arc::new(Notify::new()),
                    next: 0,
                    opened: false,
                    last_ping: None,
                },
                &sk
            ));
            assert!(ledger.register(
                b.clone(),
                Channel {
                    diag:Trace::new(),id: "controlled1".into(),
                    role: CONTROLLED,
                    capabilities: CAP,
                    pk: b_pk,
                    tx: b_tx,
                    cancel: Arc::new(Notify::new()),
                    next: 0,
                    opened: false,
                    last_ping: None,
                },
                &sk
            ));
            Self {
                ledger,
                sk,
                pk,
                a,
                b,
                a_sk,
                b_sk,
                a_rx,
                b_rx,
            }
        }
        fn open(&mut self) -> Bytes {
            let open = signed(
                RtcControl {
                    version: VERSION,
                    kind: OPEN,
                    peer_id: "controller1".into(),
                    target_id: "controlled1".into(),
                    role: CONTROLLER,
                    channel: self.a.clone(),
                    nonce: random_id(),
                    ..Default::default()
                },
                &self.a_sk,
            );
            self.ledger.dispatch(open, &self.sk).unwrap();
            let a = self.a_rx.try_recv().unwrap();
            let b = self.b_rx.try_recv().unwrap();
            assert!(verify(&a, &self.pk) && verify(&b, &self.pk));
            assert_eq!(a.kind, INVITE);
            assert_eq!(b.kind, INVITE);
            assert_eq!(a.session, b.session);
            assert_eq!(a.channel, self.a);
            assert_eq!(b.other_channel, self.a);
            let identity = sign::verify(&b.signed_id_pk, &self.pk).unwrap();
            let identity = hbb_common::message_proto::IdPk::parse_from_bytes(&identity).unwrap();
            assert_eq!(identity.id, "controller1");
            assert_eq!(identity.pk, b.peer_pk);
            a.session
        }
        fn msg(
            &self,
            session: &Bytes,
            role: u32,
            kind: u32,
            seq: u32,
            payload: Bytes,
        ) -> RtcControl {
            let (channel, other, peer, target, key) = if role == CONTROLLER {
                (&self.a, &self.b, "controller1", "controlled1", &self.a_sk)
            } else {
                (&self.b, &self.a, "controlled1", "controller1", &self.b_sk)
            };
            signed(
                RtcControl {
                    version: VERSION,
                    kind,
                    role,
                    seq,
                    channel: channel.clone(),
                    other_channel: other.clone(),
                    peer_id: peer.into(),
                    target_id: target.into(),
                    session: session.clone(),
                    payload,
                    ..Default::default()
                },
                key,
            )
        }
        fn sdp(kind: &str) -> Bytes {
            format!("webrtc://{}",base64::encode(serde_json::json!({"type":kind,"sdp":"m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 XX\r\n"}).to_string())).into_bytes().into()
        }
    }
    #[test]
    fn signed_initial_quic_and_legacy_rtc_coexist_without_protocol_confusion(){
        assert!(valid_hello_capabilities(CAP_DURATION|CAP_INITIAL_QUIC));
        assert!(!valid_hello_capabilities(CAP_INITIAL_QUIC));
        assert!(!valid_hello_capabilities(CAP_DURATION|CAP_HANDOVER|CAP_INITIAL_QUIC));
        let mut p=Pair::new();
        let existing=p.open();
        let aq=random_id();let bq=random_id();
        let (at,mut ar)=mpsc::channel(32);let (bt,mut br)=mpsc::channel(32);
        let mut ca=p.ledger.channels.get(&p.a).unwrap().clone();
        ca.diag=Trace::new();ca.capabilities=CAP|CAP_DURATION|CAP_INITIAL_QUIC;ca.tx=at;ca.cancel=Arc::new(Notify::new());ca.next=0;ca.opened=false;
        let mut cb=p.ledger.channels.get(&p.b).unwrap().clone();
        cb.diag=Trace::new();cb.capabilities=CAP|CAP_DURATION|CAP_INITIAL_QUIC;cb.tx=bt;cb.cancel=Arc::new(Notify::new());cb.next=0;cb.opened=false;
        assert!(p.ledger.register(aq.clone(),ca,&p.sk));
        assert!(p.ledger.register(bq.clone(),cb,&p.sk));
        assert!(p.ledger.channels.contains_key(&p.a)&&p.ledger.channels.contains_key(&p.b));
        let opener=signed(RtcControl{version:VERSION,kind:OPEN,peer_id:"controller1".into(),target_id:"controlled1".into(),role:CONTROLLER,channel:aq.clone(),nonce:random_id(),payload:b"ZZQI\0\0\x27\x10".to_vec().into(),..Default::default()},&p.a_sk);
        p.ledger.dispatch(opener,&p.sk).unwrap();
        let ai=ar.try_recv().unwrap();let bi=br.try_recv().unwrap();
        assert!(verify(&ai,&p.pk)&&verify(&bi,&p.pk));
        assert_eq!(ai.payload.as_ref(),b"ZZQI\0\0\x27\x10");assert_eq!(ai.session,bi.session);
        let session=ai.session.clone();
        assert_ne!(existing,session);
        let wire=|kind,role,seq,payload:Bytes,session:&Bytes|{
            let (ch,other,peer,target,key)=if role==CONTROLLER{(&aq,&bq,"controller1","controlled1",&p.a_sk)}else{(&bq,&aq,"controlled1","controller1",&p.b_sk)};
            signed(RtcControl{version:VERSION,kind,role,seq,channel:ch.clone(),other_channel:other.clone(),peer_id:peer.into(),target_id:target.into(),session:session.clone(),payload,..Default::default()},key)
        };
        fn qhello(role:u8)->Bytes{
            let mut h=b"ZZQH".to_vec();h.push(role);
            for f in [b"abcd".as_slice(),b"abcdefghijklmnopqrstuv".as_slice(),&[0x30;32]]{h.extend((f.len() as u16).to_be_bytes());h.extend(f);}
            h.into()
        }
        assert!(p.ledger.dispatch(wire(OFFER,CONTROLLER,0,Pair::sdp("offer"),&session),&p.sk).is_err());
        assert!(p.ledger.dispatch(wire(OFFER,CONTROLLER,0,qhello(1),&existing),&p.sk).is_err());
        p.ledger.dispatch(wire(OFFER,CONTROLLER,0,qhello(1),&session),&p.sk).unwrap();
        assert!(verify(&br.try_recv().unwrap(),&p.ledger.channels.get(&aq).unwrap().pk));
        p.ledger.dispatch(wire(ANSWER,CONTROLLED,0,qhello(2),&session),&p.sk).unwrap();
        assert!(verify(&ar.try_recv().unwrap(),&p.ledger.channels.get(&bq).unwrap().pk));
        let candidate=Bytes::from_static(b"ZZQCabc 1 udp 100 93.184.216.34 32000 typ srflx");
        let private=Bytes::from_static(b"ZZQCabc 1 udp 100 10.0.0.1 32000 typ host");
        assert!(p.ledger.dispatch(wire(ICE,CONTROLLER,1,private,&session),&p.sk).is_err());
        p.ledger.dispatch(wire(ICE,CONTROLLER,1,candidate.clone(),&session),&p.sk).unwrap();
        p.ledger.dispatch(wire(ICE,CONTROLLER,2,Bytes::from_static(b"ZZQE"),&session),&p.sk).unwrap();
        assert!(p.ledger.dispatch(wire(ICE,CONTROLLER,3,candidate,&session),&p.sk).is_err());
        p.ledger.dispatch(wire(ICE,CONTROLLER,3,Bytes::from_static(b"ZZQR"),&session),&p.sk).unwrap();
        assert!(p.ledger.dispatch(wire(ICE,CONTROLLER,4,Bytes::from_static(b"ZZQR"),&session),&p.sk).is_err());
        p.ledger.dispatch(wire(CLOSE,CONTROLLER,4,Bytes::new(),&session),&p.sk).unwrap();
        assert!(p.ledger.sessions.contains_key(&existing));
        assert!(!p.ledger.sessions.contains_key(&session));
        // Exactly bound retired initial signals won't affect live RTC.
        p.ledger.dispatch(wire(ICE,CONTROLLED,1,Bytes::from_static(b"ZZQE"),&session),&p.sk).unwrap();
        assert!(p.ledger.sessions.contains_key(&existing));
    }
    #[tokio::test]
    #[ignore="explicit isolated loopback initial QUIC WSS interoperability fixture"]
    async fn initial_quic_loopback_hub_fixture(){
        assert_eq!(std::env::var("ZZDESK_QA_INITIAL_LOOPBACK").as_deref(),Ok("1"));
        let dir=std::path::PathBuf::from(std::env::var("ZZDESK_QA_INITIAL_DIR").expect("fixture directory"));
        assert!(dir.is_absolute()&&dir.is_dir());
        assert!(dir.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("initial-wss-fixture-")));
        let ready=dir.join("ready.json");let done=dir.join("done");
        assert!(!ready.exists()&&!done.exists(),"use a fresh isolated directory");
        sodiumoxide::init().unwrap();
        let tmp=tempfile::tempdir().unwrap();
        let db=tmp.path().join("initial-quic-wss.sqlite");
        let mut pm=PeerMap::isolated_test_map(db.to_str().unwrap()).await.unwrap();
        let (ap,ask)=sign::gen_keypair();let (bp,bsk)=sign::gen_keypair();let (root,root_sk)=sign::gen_keypair();
        let aid="qa-initial-controller";let bid="qa-initial-controlled";
        for (id,pk,n) in [(aid,ap,1u8),(bid,bp,2u8)]{
            let peer=pm.get_or(id).await;
            assert_eq!(pm.update_pk(id.into(),peer,"127.0.0.1:42111".parse().unwrap(),
                vec![n;16].into(),pk.0.to_vec().into(),"127.0.0.1".into()).await,
                hbb_common::rendezvous_proto::register_pk_response::Result::OK);
        }
        let hub=Arc::new(Hub{pm,sk:root_sk,ledger:Mutex::new(Ledger::default()),enrollment_enabled:false,enrollment_budget:Mutex::new(EnrollmentBudget::default())});
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();let addr=listener.local_addr().unwrap();
        // Ephemeral test keys are never printed or put in production DB.
        let info=serde_json::json!({
            "ws":addr.to_string(),"root":base64::encode(root.0),
            "controller_id":aid,"controller_pk":base64::encode(ap.0),"controller_sk":base64::encode(ask.0),
            "controlled_id":bid,"controlled_pk":base64::encode(bp.0),"controlled_sk":base64::encode(bsk.0)
        });
        std::fs::write(&ready,serde_json::to_vec(&info).unwrap()).unwrap();
        let mut tick=tokio::time::interval(Duration::from_millis(100));
        let deadline=Instant::now()+Duration::from_secs(120);
        let mut accepted=0;
        while Instant::now()<deadline&&!done.exists(){
            tokio::select!{
                _=tick.tick()=>{},
                result=listener.accept(),if accepted<8=>{
                    let (socket,_)=result.unwrap();accepted+=1;
                    let h=hub.clone();tokio::spawn(async move{let _=h.serve(socket).await;});
                }
            }
        }
        assert!(done.exists(),"isolated initial QUIC client did not finish");
        assert!(accepted>=2,"fixture never authenticated peers");
    }
    #[tokio::test]
    async fn initial_quic_real_websocket_signaling_channel_keeps_existing_listener(){
        sodiumoxide::init().unwrap();
        let tmp=tempfile::tempdir().unwrap();
        let db=tmp.path().join("initial-quic.sqlite");
        let mut pm=PeerMap::isolated_test_map(db.to_str().unwrap()).await.unwrap();
        let (ap,ask)=sign::gen_keypair();let (bp,bsk)=sign::gen_keypair();
        let (root,root_sk)=sign::gen_keypair();
        let aid="qa-initial-controller";let bid="qa-initial-controlled";
        for (id,pk,n) in [(aid,ap,1u8),(bid,bp,2u8)]{
            let peer=pm.get_or(id).await;
            assert_eq!(pm.update_pk(id.into(),peer,"127.0.0.1:42111".parse().unwrap(),
                vec![n;16].into(),pk.0.to_vec().into(),"127.0.0.1".into()).await,
                hbb_common::rendezvous_proto::register_pk_response::Result::OK);
        }
        let hub=Arc::new(Hub{pm,sk:root_sk,ledger:Mutex::new(Ledger::default()),enrollment_enabled:false,enrollment_budget:Mutex::new(EnrollmentBudget::default())});
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();let addr=listener.local_addr().unwrap();
        let capture=diag::Capture::start();
        let copy=hub.clone();
        let accept=tokio::spawn(async move{
            for _ in 0..5{
                let (sock,_)=listener.accept().await.unwrap();
                let h=copy.clone();tokio::spawn(async move{let _=h.serve(sock).await;});
            }
        });
        let join=|id:&'static str,role,sk:sign::SecretKey,caps:u64|async move{
            let sock=TcpStream::connect(addr).await.unwrap();
            let (mut ws,_)=tokio_tungstenite::client_async(format!("ws://{addr}/ws/rtc"),sock).await.unwrap();
            send_control(&mut ws,RtcControl{version:VERSION,kind:HELLO,role,peer_id:id.into(),nonce:random_id(),capabilities:caps,..Default::default()}).await.unwrap();
            let challenge=read_control(&mut ws).await.unwrap();assert_eq!(challenge.kind,CHALLENGE);assert!(verify(&challenge,&root));
            let prove=signed(RtcControl{kind:PROVE,..challenge},&sk);send_control(&mut ws,prove.clone()).await.unwrap();
            let ready=read_control(&mut ws).await.unwrap();assert_eq!(ready.kind,READY);assert!(verify(&ready,&root));
            (ws,prove.channel)
        };
        // Registered identity name alone cannot allocate an authenticated trace:
        // an actual wrong possession proof is rejected before channel admission.
        let sock=TcpStream::connect(addr).await.unwrap();
        let (mut impostor,_)=tokio_tungstenite::client_async(format!("ws://{addr}/ws/rtc"),sock).await.unwrap();
        send_control(&mut impostor,RtcControl{version:VERSION,kind:HELLO,role:CONTROLLER,peer_id:aid.into(),nonce:random_id(),capabilities:CAP_DURATION,..Default::default()}).await.unwrap();
        let challenge=read_control(&mut impostor).await.unwrap();
        let (_,wrong_sk)=sign::gen_keypair();
        send_control(&mut impostor,signed(RtcControl{kind:PROVE,..challenge},&wrong_sk)).await.unwrap();
        assert!(timeout(Duration::from_secs(3),read_control(&mut impostor)).await.unwrap().is_err());
        assert!(hub.ledger.lock().await.channels.is_empty());
        assert!(!capture.snapshot().iter().any(|line|line.contains(" trace=")));
        let (mut b,bc)=join(bid,CONTROLLED,bsk.clone(),CAP_DURATION).await;
        let (mut bq,bqc)=join(bid,CONTROLLED,bsk.clone(),CAP_DURATION|CAP_INITIAL_QUIC).await;
        let (mut a,ac)=join(aid,CONTROLLER,ask.clone(),CAP_DURATION).await;
        let (mut aq,aqc)=join(aid,CONTROLLER,ask.clone(),CAP_DURATION|CAP_INITIAL_QUIC).await;
        assert_ne!(bc,bqc);assert_ne!(ac,aqc);
        let open=signed(RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,peer_id:aid.into(),target_id:bid.into(),channel:ac.clone(),nonce:random_id(),..Default::default()},&ask);
        send_control(&mut a,open).await.unwrap();
        let ai=read_control(&mut a).await.unwrap();let bi=read_control(&mut b).await.unwrap();
        assert_eq!(ai.session,bi.session);
        let initial=signed(RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,peer_id:aid.into(),target_id:bid.into(),channel:aqc.clone(),nonce:random_id(),payload:b"ZZQI\0\0\x27\x10".to_vec().into(),..Default::default()},&ask);
        send_control(&mut aq,initial).await.unwrap();
        let aqi=read_control(&mut aq).await.unwrap();let bqi=read_control(&mut bq).await.unwrap();
        assert_eq!(aqi.kind,INVITE);assert_eq!(aqi.session,bqi.session);assert_ne!(aqi.session,ai.session);
        assert_eq!(aqi.other_channel,bqc);
        assert_eq!(hub.ledger.lock().await.sessions.len(),2);
        let wire=|kind,role,seq,payload:Bytes|{
            let (ch,other,peer,target,key)=if role==CONTROLLER{(&aqc,&bqc,aid,bid,&ask)}else{(&bqc,&aqc,bid,aid,&bsk)};
            signed(RtcControl{version:VERSION,kind,role,seq,channel:ch.clone(),other_channel:other.clone(),peer_id:peer.into(),target_id:target.into(),session:aqi.session.clone(),payload,..Default::default()},key)
        };
        let hello=|role:u8|{
            let mut h=b"ZZQH".to_vec();h.push(role);
            for f in [b"secretUfrag".as_slice(),b"secretFixturePassword123456789".as_slice(),&[0x30;32]]{
                h.extend((f.len() as u16).to_be_bytes());h.extend(f);
            }
            Bytes::from(h)
        };
        let candidate=Bytes::from_static(b"ZZQCabc 1 udp 100 93.184.216.34 32000 typ srflx");
        send_control(&mut aq,wire(OFFER,CONTROLLER,0,hello(1))).await.unwrap();
        assert_eq!(read_control(&mut bq).await.unwrap().kind,OFFER);
        send_control(&mut bq,wire(ANSWER,CONTROLLED,0,hello(2))).await.unwrap();
        assert_eq!(read_control(&mut aq).await.unwrap().kind,ANSWER);
        for (seq,body) in [(1,candidate),(2,Bytes::from_static(b"ZZQE")),(3,Bytes::from_static(b"ZZQR"))]{
            send_control(&mut aq,wire(ICE,CONTROLLER,seq,body.clone())).await.unwrap();
            assert_eq!(read_control(&mut bq).await.unwrap().kind,ICE);
            send_control(&mut bq,wire(ICE,CONTROLLED,seq,body)).await.unwrap();
            assert_eq!(read_control(&mut aq).await.unwrap().kind,ICE);
        }
        let close=wire(CLOSE,CONTROLLER,4,Bytes::new());
        send_control(&mut aq,close).await.unwrap();let closed=read_control(&mut bq).await.unwrap();assert_eq!(closed.kind,CLOSE);
        assert!(hub.ledger.lock().await.sessions.contains_key(&ai.session));
        a.close(None).await.unwrap();b.close(None).await.unwrap();aq.close(None).await.unwrap();bq.close(None).await.unwrap();
        accept.await.unwrap();
        let lines=capture.snapshot();
        let scheduled:Vec<_>=lines.iter().filter(|l|l.contains("stage=Scheduled")).collect();
        assert_eq!(scheduled.len(),2);
        let initial=scheduled.iter().find(|l|l.contains("transport=InitialQuic")).unwrap();
        let trace=initial.split_whitespace().find(|v|v.starts_with("trace=")).unwrap();
        assert_eq!(trace.len(),6+32);
        assert!(initial.contains("controller_trace=")&&initial.contains("controlled_trace="));
        let pair:Vec<_>=lines.iter().filter(|l|l.split_whitespace().any(|v|v==trace)).collect();
        for stage in ["OfferForwarded","AnswerForwarded","CandidateFirst","CandidateEnd","PeerReadyMarker","CoordinationClosed"]{
            assert!(pair.iter().any(|l|l.contains(&format!("stage={stage}"))),"missing event {stage}");
        }
        assert!(pair.iter().any(|l|l.contains("candidate_counts=1:1 peer_ready_markers=true:true")));
        for line in &lines {
            if line.contains("trace="){assert!(line.contains("data_route_confirmed=false"));}
            for secret in [aid,bid,"secretUfrag","secretFixturePassword123456789","93.184.216.34","127.0.0.1","32000 typ srflx"]{
                assert!(!line.contains(secret),"diagnostic contains sensitive literal {secret}");
            }
        }
    }
    #[tokio::test]
    async fn controlled_reconnect_retires_old_generation_and_pending_session() {
        let mut p = Pair::new();
        let sess = p.open();
        let stale = p.msg(&sess, CONTROLLED, ANSWER, 0, Pair::sdp("answer"));
        let old = p.ledger.channels.get(&p.b).unwrap().clone();
        let replacement_id = random_id();
        let (tx, _rx) = mpsc::channel(64);
        let replacement = Channel {
            diag:Trace::new(),
            tx,
            cancel: Arc::new(Notify::new()),
            next: 0,
            last_ping: None,
            ..old.clone()
        };
        let (wrong_pk, _) = sign::gen_keypair();
        assert!(!p.ledger.register(
            random_id(), Channel{pk:wrong_pk,..replacement.clone()}, &p.sk));
        let old_controller=p.ledger.channels.get(&p.a).unwrap().clone();
        assert!(!p.ledger.register(random_id(), old_controller, &p.sk));
        assert!(p.ledger.register(replacement_id.clone(), replacement, &p.sk));
        assert!(!p.ledger.channels.contains_key(&p.b));
        assert!(!p.ledger.sessions.contains_key(&sess));
        assert_eq!(p.a_rx.try_recv().unwrap().kind, ERROR);
        assert!(p.ledger.dispatch(stale,&p.sk).is_err());
        timeout(Duration::from_millis(100),old.cancel.notified()).await.unwrap();
        p.ledger.disconnect(&p.b,&p.sk); // delayed cleanup from old task
        assert!(p.ledger.channels.contains_key(&replacement_id));
    }
    #[test]
    fn initial_quic_capacity_preserves_legacy_budgets() {
        let mut p=Pair::new();
        let template=p.ledger.channels.get(&p.b).unwrap().clone();
        let mut receivers=Vec::new();
        for n in 0..MAX_INITIAL_CHANNELS {
            let (tx,rx)=mpsc::channel(1);receivers.push(rx);
            let c=Channel{diag:Trace::new(),id:format!("initial-capacity-{n}"),capabilities:CAP|CAP_DURATION|CAP_INITIAL_QUIC,tx,
                cancel:Arc::new(Notify::new()),..template.clone()};
            assert!(p.ledger.register(random_id(),c,&p.sk));
        }
        let (tx,rx)=mpsc::channel(1);receivers.push(rx);
        assert!(!p.ledger.register(random_id(),Channel{id:"initial-over-cap".into(),capabilities:CAP|CAP_DURATION|CAP_INITIAL_QUIC,tx,
            cancel:Arc::new(Notify::new()),..template.clone()},&p.sk));
        for n in 2..MAX_CHANNELS {
            let (tx,rx)=mpsc::channel(1);receivers.push(rx);
            assert!(p.ledger.register(random_id(),Channel{diag:Trace::new(),id:format!("legacy-capacity-{n}"),tx,
                cancel:Arc::new(Notify::new()),..template.clone()},&p.sk));
        }
        assert_eq!(p.ledger.channels.len(),MAX_CHANNELS+MAX_INITIAL_CHANNELS);
        let (tx,rx)=mpsc::channel(1);receivers.push(rx);
        assert!(!p.ledger.register(random_id(),Channel{id:"legacy-over-cap".into(),tx,
            cancel:Arc::new(Notify::new()),..template},&p.sk));
        // Even when every new-purpose pending slot is occupied, legacy OPEN
        // may use its original allowance. Synthetic slots never route data.
        for n in 0..MAX_INITIAL_SESSIONS {
            p.ledger.sessions.insert(random_id(),Session{diag:Trace::new(),diagnostic_purpose:DiagPurpose::InitialQuic,channel:[random_id(),random_id()],ids:[format!("a{n}"),format!("b{n}")],
                seq:[0,0],ice:[0,0],offer:false,answer:false,purpose:Purpose::InitialQuic,quic_end:[false;2],quic_ready:[false;2],deadline:Instant::now()+SESSION_TTL});
        }
        let old=p.open();assert!(p.ledger.sessions.get(&old).is_some_and(|s|s.purpose==Purpose::Rtc));
        assert_eq!(p.ledger.sessions.len(),MAX_INITIAL_SESSIONS+1);
    }
    #[test]
    fn full_ledger_allows_proven_replacement_without_expanding_capacity() {
        let mut p=Pair::new();
        let mut receivers=Vec::new();
        let mut n=0;
        while p.ledger.channels.len()<MAX_CHANNELS {
            let (tx,rx)=mpsc::channel(1);
            let template=p.ledger.channels.get(&p.b).unwrap().clone();
            let ch=Channel{diag:Trace::new(),id:format!("isolated-capacity-{n}"),tx,
                cancel:Arc::new(Notify::new()),..template};
            assert!(p.ledger.register(random_id(),ch,&p.sk));
            receivers.push(rx);
            n+=1;
        }
        let (tx,_rx)=mpsc::channel(1);
        let old=p.ledger.channels.get(&p.b).unwrap().clone();
        let new=Channel{diag:Trace::new(),tx,cancel:Arc::new(Notify::new()),..old};
        assert!(!p.ledger.register(random_id(),
            Channel{id:"different-registered-peer".into(),..new.clone()},&p.sk));
        let id=random_id();
        assert!(p.ledger.register(id.clone(),new,&p.sk));
        assert_eq!(p.ledger.channels.len(),MAX_CHANNELS);
        assert!(p.ledger.channels.contains_key(&id));
        assert!(!p.ledger.channels.contains_key(&p.b));
    }
    #[tokio::test]
    async fn persisted_controller_proves_identity_without_native_listener() {
        sodiumoxide::init().unwrap();
        let tmp=tempfile::tempdir().unwrap();
        let db=tmp.path().join("rtc-controller.sqlite");
        let db_path=db.to_str().unwrap();
        let (device_pk,device_sk)=sign::gen_keypair();
        let (root_pk,root_sk)=sign::gen_keypair();
        let id="prior-enrolled-controller";
        // Canonical enrollment uses the existing DB/PeerMap path; restore
        // persisted state with no native registration after server restart.
        {
            let mut pm=PeerMap::isolated_test_map(db_path).await.unwrap();
            let peer=pm.get_or(id).await;
            assert_eq!(pm.update_pk(id.into(),peer,"127.0.0.1:42111".parse().unwrap(),
                Bytes::from_static(b"isolated-test-device-uuid"),
                device_pk.0.to_vec().into(),"127.0.0.1".into()).await,
                hbb_common::rendezvous_proto::register_pk_response::Result::OK);
        }
        let pm=PeerMap::isolated_test_map(db_path).await.unwrap();
        assert!(pm.get_in_memory(id).await.is_none());
        let hub=Arc::new(Hub{pm,sk:root_sk,ledger:Mutex::new(Ledger::default()),enrollment_enabled:false,enrollment_budget:Mutex::new(EnrollmentBudget::default())});
        assert!(hub.registered(id,CONTROLLED).await.is_err());
        assert_eq!(hub.registered(id,CONTROLLER).await.unwrap(),device_pk);
        assert!(hub.registered(id,CONTROLLED).await.is_err());
        assert!(hub.registered("never-enrolled",CONTROLLER).await.is_err());
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let hub2=hub.clone();
        let accept=tokio::spawn(async move{
            for _ in 0..5 {
                let (stream,_)=listener.accept().await.unwrap();
                let hub=hub2.clone();
                tokio::spawn(async move{let _=hub.serve(stream).await;});
            }
        });
        let join=|peer_id: &'static str, role: u32, key: sign::SecretKey, requested_cap: u64| async move {
            let raw=TcpStream::connect(addr).await.unwrap();
            let (mut ws,_)=tokio_tungstenite::client_async(format!("ws://{addr}/ws/rtc"),raw).await.unwrap();
            let hello=RtcControl{version:VERSION,kind:HELLO,role,
                peer_id:peer_id.into(),nonce:random_id(),capabilities:requested_cap,..Default::default()};
            send_control(&mut ws,hello).await.unwrap();
            let result=timeout(AUTH_TIMEOUT,ws.next()).await.unwrap();
            let Some(Ok(frame))=result else{return (ws,None);};
            let challenge=parse_control(&frame.into_data()).unwrap();
            assert_eq!(challenge.kind,CHALLENGE);
            assert_eq!(challenge.capabilities,CAP|requested_cap);
            assert!(verify(&challenge,&root_pk));
            let prove=signed(RtcControl{kind:PROVE,..challenge},&key);
            send_control(&mut ws,prove).await.unwrap();
            let result=timeout(AUTH_TIMEOUT,ws.next()).await.unwrap();
            let ready=result.and_then(|x|x.ok()).map(|f|parse_control(&f.into_data()).unwrap());
            (ws,ready)
        };
        let (_,wrong_sk)=sign::gen_keypair();
        let (_unknown,unknown)=join("never-enrolled",CONTROLLER,device_sk.clone(),CAP_DURATION).await;
        assert!(unknown.is_none());
        let (_offline,offline)=join(id,CONTROLLED,device_sk.clone(),CAP_DURATION).await;
        assert!(offline.is_none());
        let (_wrong,wrong)=join(id,CONTROLLER,wrong_sk,CAP_DURATION).await;
        assert!(wrong.is_none());
        let (_invalid,bad_cap)=join(id,CONTROLLER,device_sk.clone(),4).await;
        assert!(bad_cap.is_none());
        let (mut good,ready)=join(id,CONTROLLER,device_sk,CAP_DURATION).await;
        let ready=ready.expect("persisted controller proves signed possession");
        assert_eq!(ready.kind,READY);
        assert_eq!(ready.capabilities,CAP|CAP_DURATION);
        assert!(verify(&ready,&root_pk));
        assert_eq!(hub.ledger.lock().await.channels.len(),1);
        assert!(hub.pm.db.rtc_controller_identity("never-enrolled").await.unwrap().is_none());
        assert!(hub.pm.get_in_memory(id).await.is_none());
        assert!(hub.registered(id,CONTROLLED).await.is_err());
        let cached=hub.pm.get_or(id).await;
        let (wrong_pk,_)=sign::gen_keypair();
        cached.write().await.pk=wrong_pk.0.to_vec().into();
        assert!(hub.registered(id,CONTROLLER).await.is_err());
        good.close(None).await.unwrap();
        accept.await.unwrap();
    }
    #[tokio::test]
    async fn actual_authenticated_listener_half_open_replacement() {
        sodiumoxide::init().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("rtc-test.sqlite");
        let pm = PeerMap::isolated_test_map(db.to_str().unwrap()).await.unwrap();
        let (root_pk, root_sk) = sign::gen_keypair();
        let (peer_pk, peer_sk) = sign::gen_keypair();
        let peer_id = "controlled-reconnect-test";
        {
            let entry = pm.get_or(peer_id).await;
            let mut p = entry.write().await;
            p.pk = peer_pk.0.to_vec().into();
            p.last_reg_time = Instant::now();
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub = Arc::new(Hub{pm,sk:root_sk,ledger:Mutex::new(Ledger::default()),enrollment_enabled:false,enrollment_budget:Mutex::new(EnrollmentBudget::default())});
        let hub2=hub.clone();
        let accept=tokio::spawn(async move{
            for _ in 0..3 {
                let (stream,_)=listener.accept().await.unwrap();
                let hub=hub2.clone();
                tokio::spawn(async move{let _=hub.serve(stream).await;});
            }
        });
        let join=|key: sign::SecretKey| async move {
            let raw=TcpStream::connect(addr).await.unwrap();
            let (mut w,_)=tokio_tungstenite::client_async(format!("ws://{addr}/ws/rtc"),raw).await.unwrap();
            let hello=RtcControl{version:VERSION,kind:HELLO,role:CONTROLLED,
                peer_id:peer_id.into(),nonce:random_id(),..Default::default()};
            send_control(&mut w,hello).await.unwrap();
            let challenge=parse_control(&timeout(AUTH_TIMEOUT,w.next()).await.unwrap().unwrap().unwrap().into_data()).unwrap();
            assert_eq!(challenge.kind,CHALLENGE);
            assert!(verify(&challenge,&root_pk));
            let prove=signed(RtcControl{kind:PROVE,..challenge},&key);
            send_control(&mut w,prove.clone()).await.unwrap();
            let ready=timeout(AUTH_TIMEOUT,w.next()).await.unwrap();
            (w,prove,ready)
        };
        let (mut old,old_prove,old_ready)=join(peer_sk.clone()).await;
        let old_ready=parse_control(&old_ready.unwrap().unwrap().into_data()).unwrap();
        assert_eq!(old_ready.kind,READY);
        assert!(verify(&old_ready,&root_pk));
        let (_,wrong_sk)=sign::gen_keypair();
        let (_bad,_,bad_ready)=join(wrong_sk).await;
        assert!(bad_ready.is_none() || bad_ready.as_ref().is_some_and(|x|x.is_err()));
        assert!(hub.ledger.lock().await.channels.contains_key(&old_prove.channel));
        let (mut new,new_prove,new_ready)=join(peer_sk.clone()).await;
        let new_ready=parse_control(&new_ready.unwrap().unwrap().into_data()).unwrap();
        assert_eq!(new_ready.kind,READY);
        assert!(verify(&new_ready,&root_pk));
        assert_ne!(new_prove.channel,old_prove.channel);
        let eof=timeout(Duration::from_secs(1),old.next()).await.unwrap();
        assert!(eof.is_none() || eof.as_ref().is_some_and(|x|x.is_err()));
        let ping=signed(RtcControl{version:VERSION,kind:PING,role:CONTROLLED,
            peer_id:peer_id.into(),channel:new_prove.channel.clone(),..Default::default()},&peer_sk);
        send_control(&mut new,ping.clone()).await.unwrap();
        let pong=parse_control(&timeout(AUTH_TIMEOUT,new.next()).await.unwrap().unwrap().unwrap().into_data()).unwrap();
        assert_eq!(signing_bytes(&pong),signing_bytes(&ping));
        assert!(verify(&pong,&root_pk));
        assert_eq!(hub.ledger.lock().await.channels.len(),1);
        assert!(hub.ledger.lock().await.channels.contains_key(&new_prove.channel));
        new.close(None).await.unwrap();
        accept.await.unwrap();
    }
    #[test]
    fn signed_duration_negotiates_only_when_both_peers_support_it() {
        for (ac,bc,request,expect_a,expect_b) in [
            (CAP,CAP,None,None,None),
            (CAP|CAP_DURATION,CAP|CAP_DURATION,Some(60_000),Some(60_000),Some(60_000)),
            (CAP|CAP_DURATION,CAP,Some(60_000),Some(10_000),None),
            (CAP,CAP|CAP_DURATION,None,None,Some(10_000)),
            (CAP|CAP_DURATION,CAP|CAP_DURATION,None,Some(10_000),Some(10_000)),
        ] {
            let mut p=Pair::new();
            p.ledger.channels.get_mut(&p.a).unwrap().capabilities=ac;
            p.ledger.channels.get_mut(&p.b).unwrap().capabilities=bc;
            let payload=request.map(|n:u32| n.to_be_bytes().to_vec().into()).unwrap_or_default();
            let m=signed(RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,
                peer_id:"controller1".into(),target_id:"controlled1".into(),
                channel:p.a.clone(),nonce:random_id(),payload,..Default::default()},&p.a_sk);
            p.ledger.dispatch(m,&p.sk).unwrap();
            let a=p.a_rx.try_recv().unwrap();
            let b=p.b_rx.try_recv().unwrap();
            let check=|m:&RtcControl,expected:Option<u32>| {
                assert!(verify(m,&p.pk));
                assert_eq!(m.kind,INVITE);
                if let Some(ms)=expected {
                    assert_eq!(m.payload.as_ref(),&ms.to_be_bytes());
                    let mut changed=m.clone();
                    changed.payload=1u32.to_be_bytes().to_vec().into();
                    assert!(!verify(&changed,&p.pk));
                } else {
                    assert!(m.payload.is_empty());
                }
            };
            check(&a,expect_a);
            check(&b,expect_b);
            assert_eq!(a.session,b.session);
            assert!(p.ledger.sessions[&a.session].deadline <= Instant::now()+SESSION_TTL);
        }
    }

    #[test]
    fn duration_overflow_unknown_shape_and_legacy_request_rejected() {
        for (caps,payload) in [
            (CAP,60_000u32.to_be_bytes().to_vec()),
            (CAP|CAP_DURATION,vec![0,1,2]),
            (CAP|CAP_DURATION,vec![0,1,2,3,4]),
            (CAP|CAP_DURATION,0u32.to_be_bytes().to_vec()),
            (CAP|CAP_DURATION,9_999u32.to_be_bytes().to_vec()),
            (CAP|CAP_DURATION,60_001u32.to_be_bytes().to_vec()),
            (CAP|CAP_DURATION,u32::MAX.to_be_bytes().to_vec()),
        ] {
            let mut p=Pair::new();
            p.ledger.channels.get_mut(&p.a).unwrap().capabilities=caps;
            p.ledger.channels.get_mut(&p.b).unwrap().capabilities=CAP|CAP_DURATION;
            let m=signed(RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,
                peer_id:"controller1".into(),target_id:"controlled1".into(),
                channel:p.a.clone(),nonce:random_id(),payload:payload.into(),
                ..Default::default()},&p.a_sk);
            assert!(p.ledger.dispatch(m,&p.sk).is_err());
            assert!(p.ledger.sessions.is_empty());
            assert!(p.a_rx.try_recv().is_err());
            assert!(p.b_rx.try_recv().is_err());
        }
    }
    #[test]
    fn handover_purpose_is_signed_and_only_delivered_to_capable_peers() {
        let caps = CAP | CAP_DURATION | CAP_HANDOVER;
        assert!(valid_hello_capabilities(0));
        assert!(valid_hello_capabilities(CAP_DURATION));
        assert!(valid_hello_capabilities(CAP_DURATION | CAP_HANDOVER));
        assert!(!valid_hello_capabilities(CAP_HANDOVER));
        assert!(!valid_hello_capabilities(CAP | CAP_DURATION));
        for (controller, controlled, accepted) in [
            (caps, caps, true),
            (caps, CAP | CAP_DURATION, false),
            (CAP | CAP_DURATION, caps, false),
            (CAP, CAP, false),
        ] {
            let mut p = Pair::new();
            p.ledger.channels.get_mut(&p.a).unwrap().capabilities = controller;
            p.ledger.channels.get_mut(&p.b).unwrap().capabilities = controlled;
            let mut payload = HANDOVER_MAGIC.to_vec();
            payload.extend_from_slice(&20_000u32.to_be_bytes());
            payload.extend_from_slice(&[0x2a; 32]);
            let m = signed(RtcControl {
                version: VERSION, kind: OPEN, role: CONTROLLER,
                peer_id: "controller1".into(), target_id: "controlled1".into(),
                channel: p.a.clone(), nonce: random_id(), payload: payload.clone().into(),
                ..Default::default()
            }, &p.a_sk);
            let result = p.ledger.dispatch(m, &p.sk);
            assert_eq!(result.is_ok(), accepted);
            if accepted {
                let a = p.a_rx.try_recv().unwrap();
                let b = p.b_rx.try_recv().unwrap();
                assert_eq!(a.session, b.session);
                for invite in [a, b] {
                    assert_eq!(invite.kind, INVITE);
                    assert_eq!(invite.payload.as_ref(), payload.as_slice());
                    assert!(verify(&invite, &p.pk));
                    let mut changed = invite;
                    // Can't shorten this to an ordinary RTC invitation.
                    changed.payload = 20_000u32.to_be_bytes().to_vec().into();
                    assert!(!verify(&changed, &p.pk));
                }
            } else {
                assert!(p.ledger.sessions.is_empty());
                assert!(p.a_rx.try_recv().is_err());
                assert!(p.b_rx.try_recv().is_err());
            }
        }
    }

    #[tokio::test]
    async fn actual_handover_capability_and_signed_invitations_over_local_websocket() {
        sodiumoxide::init().unwrap();
        let tmp=tempfile::tempdir().unwrap();
        let db=tmp.path().join("rtc-handover.sqlite");
        let mut pm=PeerMap::isolated_test_map(db.to_str().unwrap()).await.unwrap();
        let (apk,ask)=sign::gen_keypair();
        let (bpk,bsk)=sign::gen_keypair();
        let (root_pk,root_sk)=sign::gen_keypair();
        let aid="handover-controller";
        let bid="handover-controlled";
        let entry=pm.get_or(aid).await;
        assert_eq!(pm.update_pk(aid.into(),entry,"127.0.0.1:42111".parse().unwrap(),
            Bytes::from_static(b"isolated-handover-controller"),
            apk.0.to_vec().into(),"127.0.0.1".into()).await,
            hbb_common::rendezvous_proto::register_pk_response::Result::OK);
        {
            let entry=pm.get_or(bid).await;
            let mut p=entry.write().await;
            p.pk=bpk.0.to_vec().into();
            p.last_reg_time=Instant::now();
        }
        let hub=Arc::new(Hub{pm,sk:root_sk,ledger:Mutex::new(Ledger::default()),enrollment_enabled:false,enrollment_budget:Mutex::new(EnrollmentBudget::default())});
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let hub2=hub.clone();
        let accept=tokio::spawn(async move {
            let mut tasks=Vec::new();
            for _ in 0..2 {
                let (s,_)=listener.accept().await.unwrap();
                let h=hub2.clone();
                tasks.push(tokio::spawn(async move { h.serve(s).await }));
            }
            tasks
        });
        let join=|peer_id:&'static str,role:u32,key:sign::SecretKey| async move {
            let raw=TcpStream::connect(addr).await.unwrap();
            let (mut ws,_)=tokio_tungstenite::client_async(format!("ws://{addr}/ws/rtc"),raw).await.unwrap();
            let hello=RtcControl{version:VERSION,kind:HELLO,role,peer_id:peer_id.into(),
                nonce:random_id(),capabilities:CAP_DURATION|CAP_HANDOVER,..Default::default()};
            send_control(&mut ws,hello).await.unwrap();
            let challenge=parse_control(&timeout(AUTH_TIMEOUT,ws.next()).await.unwrap().unwrap().unwrap().into_data()).unwrap();
            assert_eq!(challenge.kind,CHALLENGE);
            assert_eq!(challenge.capabilities,CAP|CAP_DURATION|CAP_HANDOVER);
            assert!(verify(&challenge,&root_pk));
            let prove=signed(RtcControl{kind:PROVE,..challenge},&key);
            send_control(&mut ws,prove.clone()).await.unwrap();
            let ready=parse_control(&timeout(AUTH_TIMEOUT,ws.next()).await.unwrap().unwrap().unwrap().into_data()).unwrap();
            assert_eq!(ready.kind,READY);
            assert_eq!(ready.capabilities,CAP|CAP_DURATION|CAP_HANDOVER);
            assert!(verify(&ready,&root_pk));
            (ws,prove.channel)
        };
        let (mut b,bch)=join(bid,CONTROLLED,bsk).await;
        let (mut a,ach)=join(aid,CONTROLLER,ask.clone()).await;
        let mut payload=HANDOVER_MAGIC.to_vec();
        payload.extend_from_slice(&20_000u32.to_be_bytes());
        payload.extend_from_slice(&[0x2a;32]);
        let open=signed(RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,
            peer_id:aid.into(),target_id:bid.into(),channel:ach.clone(),
            nonce:random_id(),payload:payload.clone().into(),..Default::default()},&ask);
        send_control(&mut a,open).await.unwrap();
        let ai=parse_control(&timeout(AUTH_TIMEOUT,a.next()).await.unwrap().unwrap().unwrap().into_data()).unwrap();
        let bi=parse_control(&timeout(AUTH_TIMEOUT,b.next()).await.unwrap().unwrap().unwrap().into_data()).unwrap();
        assert_eq!(ai.kind,INVITE); assert_eq!(bi.kind,INVITE);
        assert_eq!(ai.session,bi.session);
        assert_eq!(ai.channel,ach); assert_eq!(bi.channel,bch);
        assert_eq!(ai.other_channel,bch); assert_eq!(bi.other_channel,ach);
        assert_eq!(ai.payload.as_ref(),payload.as_slice());
        assert_eq!(bi.payload,ai.payload);
        assert!(verify(&ai,&root_pk)); assert!(verify(&bi,&root_pk));
        a.close(None).await.unwrap(); b.close(None).await.unwrap();
        for task in accept.await.unwrap() {
            // Cleanly owned isolated fixture, no external listener remains.
            timeout(AUTH_TIMEOUT,task).await.unwrap().unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn actual_listener_survives_late_retired_session_frames_and_new_open() {
        sodiumoxide::init().unwrap();
        let tmp=tempfile::tempdir().unwrap();
        let db=tmp.path().join("rtc-handover.sqlite");
        let mut pm=PeerMap::isolated_test_map(db.to_str().unwrap()).await.unwrap();
        let (apk,ask)=sign::gen_keypair();
        let (bpk,bsk)=sign::gen_keypair();
        let (root_pk,root_sk)=sign::gen_keypair();
        let aid="handover-controller";
        let bid="handover-controlled";
        let entry=pm.get_or(aid).await;
        assert_eq!(pm.update_pk(aid.into(),entry,"127.0.0.1:42111".parse().unwrap(),
            Bytes::from_static(b"isolated-handover-controller"),
            apk.0.to_vec().into(),"127.0.0.1".into()).await,
            hbb_common::rendezvous_proto::register_pk_response::Result::OK);
        {
            let entry=pm.get_or(bid).await;
            let mut p=entry.write().await;
            p.pk=bpk.0.to_vec().into();
            p.last_reg_time=Instant::now();
        }
        let hub=Arc::new(Hub{pm,sk:root_sk,ledger:Mutex::new(Ledger::default()),enrollment_enabled:false,enrollment_budget:Mutex::new(EnrollmentBudget::default())});
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let hub2=hub.clone();
        let accept=tokio::spawn(async move {
            let mut tasks=Vec::new();
            for _ in 0..3 {
                let (s,_)=listener.accept().await.unwrap();
                let h=hub2.clone();
                tasks.push(tokio::spawn(async move { h.serve(s).await }));
            }
            tasks
        });
        let join=|peer_id:&'static str,role:u32,key:sign::SecretKey| async move {
            let raw=TcpStream::connect(addr).await.unwrap();
            let (mut ws,_)=tokio_tungstenite::client_async(format!("ws://{addr}/ws/rtc"),raw).await.unwrap();
            let hello=RtcControl{version:VERSION,kind:HELLO,role,peer_id:peer_id.into(),
                nonce:random_id(),capabilities:CAP_DURATION|CAP_HANDOVER,..Default::default()};
            send_control(&mut ws,hello).await.unwrap();
            let challenge=parse_control(&timeout(AUTH_TIMEOUT,ws.next()).await.unwrap().unwrap().unwrap().into_data()).unwrap();
            assert_eq!(challenge.kind,CHALLENGE);
            assert_eq!(challenge.capabilities,CAP|CAP_DURATION|CAP_HANDOVER);
            assert!(verify(&challenge,&root_pk));
            let prove=signed(RtcControl{kind:PROVE,..challenge},&key);
            send_control(&mut ws,prove.clone()).await.unwrap();
            let ready=parse_control(&timeout(AUTH_TIMEOUT,ws.next()).await.unwrap().unwrap().unwrap().into_data()).unwrap();
            assert_eq!(ready.kind,READY);
            assert_eq!(ready.capabilities,CAP|CAP_DURATION|CAP_HANDOVER);
            assert!(verify(&ready,&root_pk));
            (ws,prove.channel)
        };
        let (mut b,bch)=join(bid,CONTROLLED,bsk.clone()).await;
        let (mut a,ach)=join(aid,CONTROLLER,ask.clone()).await;
        let mut payload=HANDOVER_MAGIC.to_vec();
        payload.extend_from_slice(&20_000u32.to_be_bytes());
        payload.extend_from_slice(&[0x2a;32]);
        let open=signed(RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,
            peer_id:aid.into(),target_id:bid.into(),channel:ach.clone(),
            nonce:random_id(),payload:payload.clone().into(),..Default::default()},&ask);
        send_control(&mut a,open).await.unwrap();
        let ai=parse_control(&timeout(AUTH_TIMEOUT,a.next()).await.unwrap().unwrap().unwrap().into_data()).unwrap();
        let bi=parse_control(&timeout(AUTH_TIMEOUT,b.next()).await.unwrap().unwrap().unwrap().into_data()).unwrap();
        assert_eq!(ai.kind,INVITE); assert_eq!(bi.kind,INVITE);
        assert_eq!(ai.session,bi.session);
        assert_eq!(ai.channel,ach); assert_eq!(bi.channel,bch);
        assert_eq!(ai.other_channel,bch); assert_eq!(bi.other_channel,ach);
        assert_eq!(ai.payload.as_ref(),payload.as_slice());
        assert_eq!(bi.payload,ai.payload);
        assert!(verify(&ai,&root_pk)); assert!(verify(&bi,&root_pk));
        let offer=signed(RtcControl{version:VERSION,kind:OFFER,role:CONTROLLER,
            peer_id:aid.into(),target_id:bid.into(),channel:ach.clone(),other_channel:bch.clone(),
            session:ai.session.clone(),seq:0,payload:Pair::sdp("offer"),..Default::default()},&ask);
        send_control(&mut a,offer.clone()).await.unwrap();
        assert_eq!(read_control(&mut b).await.unwrap(),offer);
        // Controller cancels while the controlled listener still has
        // correctly signed answer/ICE/CLOSE messages queued.
        a.close(None).await.unwrap();
        let ended=read_control(&mut b).await.unwrap();
        assert_eq!(ended.kind,ERROR);assert_eq!(ended.session,bi.session);
        assert!(verify(&ended,&root_pk));
        let late=|kind:u32,seq:u32,payload:Bytes|signed(RtcControl{version:VERSION,kind,role:CONTROLLED,
            peer_id:bid.into(),target_id:aid.into(),channel:bch.clone(),other_channel:ach.clone(),
            session:bi.session.clone(),seq,payload,..Default::default()},&bsk);
        let late_answer=late(ANSWER,0,Pair::sdp("answer"));
        let late_ice=late(ICE,1,serde_json::json!({"candidate":"candidate:1 1 UDP 2122260223 192.168.1.3 50000 typ host"}).to_string().into_bytes().into());
        let late_close=late(CLOSE,2,Bytes::new());
        send_control(&mut b,late_answer).await.unwrap();
        send_control(&mut b,late_ice).await.unwrap();
        send_control(&mut b,late_close.clone()).await.unwrap();
        let ping=signed(RtcControl{version:VERSION,kind:PING,role:CONTROLLED,
            peer_id:bid.into(),channel:bch.clone(),..Default::default()},&bsk);
        send_control(&mut b,ping.clone()).await.unwrap();
        let response=read_control(&mut b).await.unwrap();
        assert_eq!(response.kind,PING,"retired session must not terminate persistent listener");
        assert!(verify(&response,&root_pk));assert_eq!(signing_bytes(&response),signing_bytes(&ping));
        // Same listener accepts a new candidate, without another handshake.
        let (mut again,ach2)=join(aid,CONTROLLER,ask.clone()).await;
        let open2=signed(RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,
            peer_id:aid.into(),target_id:bid.into(),channel:ach2.clone(),nonce:random_id(),
            payload:payload.clone().into(),..Default::default()},&ask);
        send_control(&mut again,open2).await.unwrap();
        let ai2=read_control(&mut again).await.unwrap();let bi2=read_control(&mut b).await.unwrap();
        assert_eq!(ai2.kind,INVITE);assert_eq!(bi2.kind,INVITE);
        assert_eq!(ai2.session,bi2.session);assert_ne!(ai2.session,ai.session);
        assert_eq!(bi2.channel,bch);assert_eq!(bi2.other_channel,ach2);
        assert!(verify(&bi2,&root_pk));assert!(verify(&ai2,&root_pk));
        // Exact replay is inert; cannot reach the new controller.
        send_control(&mut b,late_close).await.unwrap();
        let offer2=signed(RtcControl{version:VERSION,kind:OFFER,role:CONTROLLER,
            peer_id:aid.into(),target_id:bid.into(),channel:ach2.clone(),other_channel:bch.clone(),
            session:ai2.session.clone(),seq:0,payload:Pair::sdp("offer"),..Default::default()},&ask);
        send_control(&mut again,offer2.clone()).await.unwrap();
        assert_eq!(read_control(&mut b).await.unwrap(),offer2);
        let answer2=signed(RtcControl{version:VERSION,kind:ANSWER,role:CONTROLLED,
            peer_id:bid.into(),target_id:aid.into(),channel:bch.clone(),other_channel:ach2.clone(),
            session:ai2.session.clone(),seq:0,payload:Pair::sdp("answer"),..Default::default()},&bsk);
        send_control(&mut b,answer2.clone()).await.unwrap();
        assert_eq!(read_control(&mut again).await.unwrap(),answer2);
        again.close(None).await.unwrap(); b.close(None).await.unwrap();
        for task in accept.await.unwrap() {
            // Cleanly owned isolated fixture, no external listener remains.
            timeout(AUTH_TIMEOUT,task).await.unwrap().unwrap().unwrap();
        }
    }

    #[test]
    fn handover_invalid_payload_cannot_allocate_or_downgrade() {
        let caps = CAP | CAP_DURATION | CAP_HANDOVER;
        let make_payload = |ms: u32, tag: [u8; 32]| {
            let mut data = HANDOVER_MAGIC.to_vec();
            data.extend_from_slice(&ms.to_be_bytes());
            data.extend_from_slice(&tag);
            data
        };
        let mut trailing = make_payload(20_000, [1;32]);
        trailing.push(0);
        let mut truncated = make_payload(20_000,[1;32]);
        truncated.pop();
        for payload in [
            make_payload(0,[1;32]), make_payload(60_001,[1;32]),
            make_payload(20_000,[0;32]), trailing, truncated,
            b"ZZL2".to_vec(),
        ] {
            let mut p = Pair::new();
            p.ledger.channels.get_mut(&p.a).unwrap().capabilities = caps;
            p.ledger.channels.get_mut(&p.b).unwrap().capabilities = caps;
            let m = signed(RtcControl {
                version: VERSION, kind: OPEN, role: CONTROLLER,
                peer_id: "controller1".into(), target_id: "controlled1".into(),
                channel: p.a.clone(), nonce: random_id(), payload: payload.into(),
                ..Default::default()
            }, &p.a_sk);
            assert!(p.ledger.dispatch(m,&p.sk).is_err());
            assert!(p.ledger.sessions.is_empty());
            assert!(p.a_rx.try_recv().is_err());
            assert!(p.b_rx.try_recv().is_err());
        }
    }

    #[test]
    fn invitation_identity_sequence_and_session_binding() {
        let mut p = Pair::new();
        let sess = p.open();
        let answer = p.msg(&sess, CONTROLLED, ANSWER, 0, Pair::sdp("answer"));
        assert!(p.ledger.dispatch(answer.clone(), &p.sk).is_err());
        let offer = p.msg(&sess, CONTROLLER, OFFER, 0, Pair::sdp("offer"));
        p.ledger.dispatch(offer.clone(), &p.sk).unwrap();
        assert_eq!(p.b_rx.try_recv().unwrap(), offer);
        assert!(p.ledger.dispatch(offer, &p.sk).is_err());
        p.ledger.dispatch(answer.clone(), &p.sk).unwrap();
        assert_eq!(p.a_rx.try_recv().unwrap(), answer);
        let mut bad=p.msg(&sess,CONTROLLED,ICE,1,serde_json::json!({"candidate":"candidate:1 1 UDP 2122260223 192.168.1.3 50000 typ host"}).to_string().into_bytes().into());
        bad.other_channel = random_id();
        assert!(p.ledger.dispatch(bad, &p.sk).is_err());
        let close = p.msg(&sess, CONTROLLER, CLOSE, 1, Bytes::new());
        p.ledger.dispatch(close, &p.sk).unwrap();
        assert!(!p.ledger.sessions.contains_key(&sess));
    }
    #[test]
    fn changing_relay_policy_blocks_new_rtc() {
        let mut p = Pair::new();
        let msg = signed(
            RtcControl {
                version: VERSION,
                kind: OPEN,
                peer_id: "controller1".into(),
                target_id: "controlled1".into(),
                role: CONTROLLER,
                channel: p.a.clone(),
                nonce: random_id(),
                ..Default::default()
            },
            &p.a_sk,
        );
        assert!(p.ledger.open_with_policy(&msg, &p.sk, true).is_err());
        assert!(p.ledger.sessions.is_empty());
        assert!(p.a_rx.try_recv().is_err());
        assert!(p.b_rx.try_recv().is_err());
        assert!(p.ledger.open_with_policy(&msg, &p.sk, false).is_ok());
        assert_eq!(p.ledger.sessions.len(), 1);
    }
    #[test]
    fn stale_session_cannot_forward() {
        let mut p = Pair::new();
        let sess = p.open();
        p.ledger.sessions.get_mut(&sess).unwrap().deadline =
            Instant::now() - Duration::from_secs(1);
        let offer = p.msg(&sess, CONTROLLER, OFFER, 0, Pair::sdp("offer"));
        assert!(p.ledger.dispatch(offer, &p.sk).is_err());
        assert!(!p.ledger.sessions.contains_key(&sess));
        assert_eq!(p.a_rx.try_recv().unwrap().kind, ERROR);
        assert_eq!(p.b_rx.try_recv().unwrap().kind, ERROR);
    }
    #[test]
    fn retired_answerer_signal_is_inert_and_bound_to_original_generation(){
        let mut p=Pair::new();
        let session=p.open();
        let offer=p.msg(&session,CONTROLLER,OFFER,0,Pair::sdp("offer"));
        p.ledger.dispatch(offer,&p.sk).unwrap();
        assert_eq!(p.b_rx.try_recv().unwrap().kind,OFFER);
        p.ledger.disconnect(&p.a,&p.sk);
        assert!(p.ledger.sessions.is_empty());
        assert_eq!(p.b_rx.try_recv().unwrap().kind,ERROR);
        let late=p.msg(&session,CONTROLLED,CLOSE,0,Bytes::new());
        assert!(p.ledger.dispatch(late.clone(),&p.sk).is_ok());
        assert!(p.ledger.sessions.is_empty());
        assert!(p.b_rx.try_recv().is_err());
        let mut cross=late.clone();cross.other_channel=random_id();
        cross=signed(cross,&p.b_sk);
        assert!(p.ledger.dispatch(cross,&p.sk).is_err());
        let mut unknown=late.clone();unknown.session=random_id();
        unknown=signed(unknown,&p.b_sk);
        assert!(p.ledger.dispatch(unknown,&p.sk).is_err());
        let mut malformed=late.clone();malformed.payload=b"bad".to_vec().into();
        malformed=signed(malformed,&p.b_sk);
        assert!(p.ledger.dispatch(malformed,&p.sk).is_err());
        let mut forged=late.clone();forged.signature=Bytes::new();
        assert!(p.ledger.dispatch(forged,&p.sk).is_err());
        p.ledger.retired.get_mut(&session).unwrap().expires=Instant::now()-Duration::from_secs(1);
        assert!(p.ledger.dispatch(late,&p.sk).is_err());
        assert!(p.ledger.retired.is_empty());
    }

    #[test]
    fn controller_queue_failure_retires_only_session_not_listener(){
        let mut p=Pair::new();let session=p.open();
        let offer=p.msg(&session,CONTROLLER,OFFER,0,Pair::sdp("offer"));
        p.ledger.dispatch(offer,&p.sk).unwrap();assert_eq!(p.b_rx.try_recv().unwrap().kind,OFFER);
        p.a_rx.close();
        let answer=p.msg(&session,CONTROLLED,ANSWER,0,Pair::sdp("answer"));
        assert!(p.ledger.dispatch(answer,&p.sk).is_ok());
        assert!(p.ledger.channels.contains_key(&p.b));
        assert!(!p.ledger.sessions.contains_key(&session));
        assert!(p.ledger.retired.contains_key(&session));
        assert_eq!(p.b_rx.try_recv().unwrap().kind,ERROR);
        assert_eq!(p.ledger.retired[&session].remaining,RETIRED_LATE_BUDGET);
        let close=p.msg(&session,CONTROLLED,CLOSE,1,Bytes::new());
        for _ in 0..RETIRED_LATE_BUDGET {assert!(p.ledger.dispatch(close.clone(),&p.sk).is_ok());}
        assert!(p.ledger.dispatch(close,&p.sk).is_err());
    }

}

#[cfg(test)]
#[path="tcp_reflect_integration_tests.rs"]
mod tcp_reflect_integration_tests;
