#![allow(dead_code)]
/* Server-side coordination telemetry only. No wire protocol, credentials, IDs,
 * IPs, frame payloads or data-plane observations are accepted by this module. */
// Fixed enum, shared by HBBS and HBBr (independent processes).
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose { Rtc, RtcHandover, InitialQuic, TcpReflect, RelayTcp, RelayWs, RelayMixed, Registration, NativeSignaling }
use hbb_common::log;
use sodiumoxide::randombytes;
use std::{
    fmt,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

const PER_TRACE: usize = 32;
const GLOBAL_PER_SEC: usize = 256;
const AGGREGATE_PERIOD: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Handshake,
    Hello,
    Identity,
    Proof,
    ChannelReady,
    ChannelClosed,
    OpenRejected,
    SignalRejected,
    Scheduled,
    OfferForwarded,
    AnswerForwarded,
    CandidateFirst,
    CandidateEnd,
    PeerReadyMarker,
    CoordinationClosed,
    GrantIssued,
    NativeBegin,
    ObservedChallenge,
    SourceVerified,
    PairObserved,
    TicketSent,
    ReflectorAck,
    NativeFinished,
    NativeRejected,
    RuntimeRetired,
    RuntimeExpired,
    GrantWindowExpired,
    RelayPaired,
    RelayClosed,
    RelayDowngrade,
    RelayWait,
    RelayBlocked,
    Registered,
    RegistrationAddressChanged,
    RegistrationRejected,
    NativeRequested,
    NativeResponse,
    RelayRequested,
    RelayResponse,
    EnrollmentReady,
    AuthRejected,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    None,
    Timeout,
    Capacity,
    Authentication,
    Identity,
    Scope,
    Malformed,
    Replay,
    Busy,
    Unavailable,
    Expired,
    Queue,
    Closed,
    Policy,
    Other,
    Cancelled,
}
const REASONS: usize = 16;
impl Reason {
    fn index(self) -> usize {
        self as usize
    }
    // The only possible output is a fixed enum. Never interpolate error text
    // (which could include upstream DB/IO errors or untrusted payloads).
    pub(crate) fn classify(e: &hbb_common::anyhow::Error) -> Self {
        if e.downcast_ref::<hbb_common::tokio::time::error::Elapsed>()
            .is_some()
        {
            return Self::Timeout;
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind::*;
            return match io.kind() {
                TimedOut => Self::Timeout,
                UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe => Self::Closed,
                _ => Self::Other,
            };
        }
        if let Some(ws) = e.downcast_ref::<tungstenite::Error>() {
            return match ws {
                tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => Self::Closed,
                tungstenite::Error::Io(io) => match io.kind() {
                    std::io::ErrorKind::TimedOut => Self::Timeout,
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::BrokenPipe => Self::Closed,
                    _ => Self::Other,
                },
                tungstenite::Error::Protocol(_) | tungstenite::Error::Capacity(_)
                    | tungstenite::Error::Utf8(_) => Self::Malformed,
                _ => Self::Other,
            };
        }
        match e.to_string().as_str() {
            "proof rejected" | "bad auth" | "controller enrollment proof rejected" => Self::Authentication,
            "controller not enrolled" | "controller enrollment inconsistent" | "peer not online"
            | "peer key invalid" | "channel changed" | "controller enrollment canonical mismatch"
            | "controller enrollment native cache conflict" => Self::Identity,
            "signal binding" | "retired signal binding" | "initial QUIC channel purpose mismatch" => Self::Scope,
            "invalid hello" | "invalid open" | "bad offer" | "bad answer" | "bad ice" | "bad kind"
            | "bad close" | "bad initial QUIC candidate or marker" | "bad message"
            | "rtc control expected" | "rtc control required" | "rtc frame large"
            | "rtc frame rejected" | "controller enrollment format" | "controller enrollment invalid key" => Self::Malformed,
            "bad sequence" | "one open per controller channel" => Self::Replay,
            "target busy" => Self::Busy,
            "session capacity" | "channel unavailable" | "controller enrollment rate" => Self::Capacity,
            "target unavailable" | "channel absent" | "unknown session" | "initial QUIC capability unavailable" => Self::Unavailable,
            "expired" => Self::Expired,
            "controller queue full" | "target queue full" | "signal queue closed"
            | "queue closed" | "heartbeat queue closed" => Self::Queue,
            "closed" => Self::Closed,
            "RTC forbidden by current relay policy" => Self::Policy,
            "Timeout" => Self::Timeout,
            "TCP reflection rejected (BadSignature)" => Self::Authentication,
            "TCP QA identity not active" => Self::Identity,
            "TCP QA canonical identity mismatch" => Self::Identity,
            "TCP QA canonical cache mismatch" => Self::Identity,
            "TCP peer identity changed" => Self::Identity,
            "TCP QA role denied" => Self::Scope,
            "TCP QA pair denied" => Self::Scope,
            "TCP reflection rejected (BadScope)" => Self::Scope,
            "TCP reflection rejected (BadAuthority)" => Self::Scope,
            "bad TCP offer" => Self::Malformed,
            "bad TCP answer" => Self::Malformed,
            "bad TCP close" => Self::Malformed,
            "TCP control envelope" => Self::Malformed,
            "TCP BEGIN required" => Self::Malformed,
            "TCP ACK required" => Self::Malformed,
            "TCP PROVE required" => Self::Malformed,
            "TCP reflection rejected (BadFrame)" => Self::Malformed,
            "TCP reflection rejected (BadCapabilities)" => Self::Malformed,
            "TCP reflection rejected (BadEndpoint)" => Self::Malformed,
            "invalid TCP reflection purpose" => Self::Malformed,
            "invalid TCP OPEN" => Self::Malformed,
            "TCP observed tuple mismatch" => Self::Malformed,
            "invalid TCP message kind" => Self::Malformed,
            "TCP reflection rejected (Replay)" => Self::Replay,
            "duplicate TCP offer" => Self::Replay,
            "duplicate TCP answer" => Self::Replay,
            "TCP reflection rejected (Busy)" => Self::Busy,
            "TCP control capacity" => Self::Capacity,
            "TCP native budget" => Self::Capacity,
            "TCP reflection rejected (Capacity)" => Self::Capacity,
            "TCP control absent" => Self::Unavailable,
            "TCP grant absent" => Self::Unavailable,
            "TCP control retired" => Self::Unavailable,
            "TCP runtime unavailable" => Self::Unavailable,
            "TCP runtime absent" => Self::Unavailable,
            "TCP session absent" => Self::Unavailable,
            "TCP reflection rejected (NoGrant)" => Self::Unavailable,
            "TCP reflection rejected (NoChallenge)" => Self::Unavailable,
            "TCP reflection rejected (NotReady)" => Self::Unavailable,
            "TCP reflection rejected (Expired)" => Self::Expired,
            "TCP offer queue" => Self::Queue,
            "TCP answer queue" => Self::Queue,
            "TCP grant queue" => Self::Queue,
            "TCP native closed" => Self::Closed,
            "TCP candidate closed or premature message" => Self::Closed,
            "TCP closed" => Self::Closed,
            "TCP reflection forbidden by relay policy" => Self::Policy,
            "TCP pair deadline" => Self::Timeout,
            "signed channel purpose mismatch" => Self::Scope,
            "TCP reflection capability unavailable" => Self::Unavailable,
            "wrong TCP purpose" => Self::Scope,
            _ => Self::Other,
        }
    }
}

#[derive(Debug)]
struct Rate {
    start: Instant,
    used: usize,
    suppressed: usize,
}
impl Rate {
    fn new(now: Instant) -> Self {
        Self {
            start: now,
            used: 0,
            suppressed: 0,
        }
    }
    fn allow(&mut self, now: Instant) -> (bool, usize) {
        let mut prior = 0;
        if now.saturating_duration_since(self.start) >= Duration::from_secs(1) {
            self.start = now;
            self.used = 0;
            prior = std::mem::take(&mut self.suppressed);
        }
        if self.used >= GLOBAL_PER_SEC {
            self.suppressed = self.suppressed.saturating_add(1);
            return (false, prior);
        }
        self.used += 1;
        (true, prior)
    }
}
static GLOBAL: OnceLock<Mutex<Rate>> = OnceLock::new();
fn global_allow() -> bool {
    let now = Instant::now();
    let (allowed, suppressed) = GLOBAL
        .get_or_init(|| Mutex::new(Rate::new(now)))
        .lock()
        .map_or((false, 0), |mut r| r.allow(now));
    if suppressed > 0 {
        emit(format!(
            "ZZ_DIAG v=1 source=server stage=RateLimited suppressed={}",
            suppressed
        ));
    }
    allowed
}
fn emit(line: String) {
    #[cfg(test)]
    CAPTURE.with(|capture| {
        if let Some(lines) = capture.borrow_mut().as_mut() {
            if lines.len() < 4096 {
                lines.push(line.clone());
            }
        }
    });
    log::info!("{}", line);
}
#[cfg(test)]
thread_local! {static CAPTURE:std::cell::RefCell<Option<Vec<String>>>=const{std::cell::RefCell::new(None)};}
#[cfg(test)]
pub(crate) struct Capture;
#[cfg(test)]
impl Capture {
    pub(crate) fn start() -> Self {
        CAPTURE.with(|c| {
            assert!(c.borrow().is_none());
            *c.borrow_mut() = Some(Vec::new());
        });
        Self
    }
    pub(crate) fn snapshot(&self) -> Vec<String> {
        CAPTURE.with(|c| c.borrow().as_ref().unwrap().clone())
    }
}
#[cfg(test)]
impl Drop for Capture {
    fn drop(&mut self) {
        CAPTURE.with(|c| {
            *c.borrow_mut() = None;
        });
    }
}

struct TraceInner {
    id: [u8; 16],
    lines: AtomicUsize,
}
#[derive(Clone)]
pub(crate) struct Trace(Arc<TraceInner>);
impl Trace {
    // Independent CSPRNG output: never derived from channel/session/nonce,
    // identity, ticket, public key, address or application payload.
    pub(crate) fn new() -> Self {
        let mut id = [0; 16];
        randombytes::randombytes_into(&mut id);
        Self(Arc::new(TraceInner {
            id,
            lines: AtomicUsize::new(0),
        }))
    }
    fn local_allow(&self) -> bool {
        self.0
            .lines
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                (v < PER_TRACE).then_some(v + 1)
            })
            .is_ok()
    }
    fn allow(&self) -> bool {
        self.local_allow() && global_allow()
    }
    fn role(role: u32) -> &'static str {
        match role {
            1 => "controller",
            2 => "controlled",
            _ => "pair",
        }
    }
    fn line(&self, purpose: Purpose, stage: Stage, role: u32, reason: Reason) -> String {
        format!("ZZ_DIAG v=1 source=server trace={} transport={:?} stage={:?} role={} reason={:?} data_route_confirmed=false",
            self,purpose,stage,Self::role(role),reason)
    }
    pub(crate) fn event(&self, purpose: Purpose, stage: Stage, role: u32, reason: Reason) {
        if self.allow() {
            emit(self.line(purpose, stage, role, reason));
        }
    }
    pub(crate) fn native_failure(&self, last_stage: Stage, role: u32, reason: Reason) {
        if self.allow() {
            emit(format!(
                "{} last_stage={:?}",
                self.line(Purpose::TcpReflect, Stage::NativeRejected, role, reason),
                last_stage
            ));
        }
    }
    pub(crate) fn paired(&self, purpose: Purpose, a: &Trace, b: &Trace) {
        if self.allow() {
            emit(format!(
                "{} controller_trace={} controlled_trace={}",
                self.line(purpose, Stage::Scheduled, 0, Reason::None),
                a,
                b
            ));
        }
    }
    pub(crate) fn summary(
        &self,
        purpose: Purpose,
        reason: Reason,
        offer: bool,
        answer: bool,
        ice: [usize; 2],
        quic_ready: [bool; 2],
    ) {
        if self.allow() {
            emit(format!(
                "{} offer={} answer={} candidate_counts={}:{} peer_ready_markers={}:{}",
                self.line(purpose, Stage::CoordinationClosed, 0, reason),
                offer,
                answer,
                ice[0],
                ice[1],
                quic_ready[0],
                quic_ready[1]
            ));
        }
    }
}
impl fmt::Display for Trace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0.id {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}

// Pre-auth traffic never receives a per-request correlation label. Count
// only fixed categories and periodically emit a bounded aggregate. No map
// indexed by caller data; no background timer or extra service.
struct Aggregate {
    last: Option<Instant>,
    counts: [u64; REASONS],
    phases: [u64; 6],
}
impl Aggregate {
    fn new() -> Self {
        Self {
            last: None,
            counts: [0; REASONS],
            phases: [0; 6],
        }
    }
    fn record(
        &mut self,
        now: Instant,
        phase: Stage,
        reason: Reason,
    ) -> Option<([u64; REASONS], [u64; 6])> {
        let n = reason.index();
        self.counts[n] = self.counts[n].saturating_add(1);
        let i = match phase {
            Stage::Handshake => 0,
            Stage::Hello => 1,
            Stage::Identity => 2,
            Stage::Proof => 3,
            Stage::EnrollmentReady => 4,
            _ => 5,
        };
        self.phases[i] = self.phases[i].saturating_add(1);
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < AGGREGATE_PERIOD)
        {
            return None;
        }
        self.last = Some(now);
        let snapshot = (self.counts, self.phases);
        self.counts = [0; REASONS];
        self.phases = [0; 6];
        Some(snapshot)
    }
}
static UNAUTH: OnceLock<Mutex<Aggregate>> = OnceLock::new();
pub(crate) fn unauth(phase: Stage, reason: Reason) {
    let snapshot = UNAUTH
        .get_or_init(|| Mutex::new(Aggregate::new()))
        .lock()
        .ok()
        .and_then(|mut a| a.record(Instant::now(), phase, reason));
    if let Some((c, p)) = snapshot {
        emit(format!("ZZ_DIAG v=1 source=server stage=UnauthenticatedAggregate timeout={} capacity={} authentication={} identity={} scope={} malformed={} replay={} busy={} unavailable={} expired={} queue={} closed={} policy={} other={} phases_handshake_hello_identity_proof_enrollment_other={}:{}:{}:{}:{}:{}",
            c[Reason::Timeout.index()],c[Reason::Capacity.index()],c[Reason::Authentication.index()],c[Reason::Identity.index()],
            c[Reason::Scope.index()],c[Reason::Malformed.index()],c[Reason::Replay.index()],c[Reason::Busy.index()],
            c[Reason::Unavailable.index()],c[Reason::Expired.index()],c[Reason::Queue.index()],c[Reason::Closed.index()],
            c[Reason::Policy.index()],c[Reason::Other.index()],p[0],p[1],p[2],p[3],p[4],p[5]));
    }
}

// Legacy registration, native signaling and waiting relay requests do not
// prove durable-key possession. Use bounded fixed-size aggregate counters
// instead of per-request identifiers. An event can never carry a payload.
#[allow(dead_code)]
const LEGACY_STAGES: [Stage; 12] = [
    Stage::Registered, Stage::RegistrationRejected, Stage::NativeRequested,
    Stage::NativeResponse, Stage::RelayRequested, Stage::RelayResponse,
    Stage::RelayWait, Stage::RelayBlocked, Stage::AuthRejected, Stage::RelayClosed,
    Stage::RegistrationAddressChanged, Stage::RelayDowngrade,
];

#[allow(dead_code)]
struct LegacyAggregate {
    last: Option<Instant>,
    stages: [u64; LEGACY_STAGES.len()],
    reasons: [u64; REASONS],
}
impl LegacyAggregate {
    fn new() -> Self { Self { last: None, stages: [0; LEGACY_STAGES.len()], reasons:[0;REASONS] } }
    fn record(&mut self, now:Instant, stage:Stage, reason:Reason)
        -> Option<([u64;LEGACY_STAGES.len()], [u64;REASONS])> {
        let i=LEGACY_STAGES.iter().position(|s|*s==stage)?;
        self.stages[i]=self.stages[i].saturating_add(1);
        let n=reason.index();
        self.reasons[n]=self.reasons[n].saturating_add(1);
        if self.last.is_some_and(|last|now.saturating_duration_since(last)<AGGREGATE_PERIOD){return None;}
        self.last=Some(now);
        let snapshot=(self.stages,self.reasons);
        self.stages=[0;LEGACY_STAGES.len()];
        self.reasons=[0;REASONS];
        Some(snapshot)
    }
}
static LEGACY: OnceLock<Mutex<[LegacyAggregate; 3]>> = OnceLock::new();
pub(crate) fn legacy(purpose:Purpose, stage:Stage, reason:Reason) {
    let i=match purpose {Purpose::Registration=>0,Purpose::NativeSignaling=>1,
        Purpose::RelayTcp|Purpose::RelayWs|Purpose::RelayMixed=>2,_=>return};
    let snapshot=LEGACY.get_or_init(||Mutex::new(std::array::from_fn(|_|LegacyAggregate::new())))
        .lock().ok().and_then(|mut a|a[i].record(Instant::now(),stage,reason));
    if let Some((s,c))=snapshot {
        let transport=match i {0=>"Registration",1=>"NativeSignaling",_=>"Relay"};
        emit(format!("ZZ_DIAG v=1 source=server transport={} stage=LegacyAggregate data_route_confirmed=false registered={} registration_rejected={} native_requested={} native_response={} relay_requested={} relay_response={} relay_wait={} relay_blocked={} auth_rejected={} relay_closed={} registration_address_changed={} relay_downgrade={} authentication={} capacity={} identity={} scope={} malformed={} unavailable={} timeout={} policy={} closed={} queue={} other={}",
            transport,s[0],s[1],s[2],s[3],s[4],s[5],s[6],s[7],s[8],s[9],s[10],s[11],c[Reason::Authentication.index()],c[Reason::Capacity.index()],c[Reason::Identity.index()],c[Reason::Scope.index()],c[Reason::Malformed.index()],c[Reason::Unavailable.index()],c[Reason::Timeout.index()],c[Reason::Policy.index()],c[Reason::Closed.index()],c[Reason::Queue.index()],c[Reason::Other.index()]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;
    use std::collections::HashSet;
    #[test]
    fn new_independent_ids_and_fixed_privacy_format() {
        sodiumoxide::init().unwrap();
        let mut ids = HashSet::new();
        for _ in 0..1024 {
            let t = Trace::new();
            let text = t.to_string();
            assert_eq!(text.len(), 32);
            assert!(text.bytes().all(|c| c.is_ascii_hexdigit()));
            assert!(ids.insert(text));
        }
        let t = Trace::new();
        let e =
            hbb_common::anyhow::anyhow!("CUSTOM_SECRET peer=87407796 192.0.2.5 ticket=deadbeef");
        assert_eq!(Reason::classify(&e), Reason::Other);
        let line = t.line(
            Purpose::Rtc,
            Stage::AuthRejected,
            1,
            Reason::classify(&e),
        );
        for s in ["CUSTOM_SECRET", "87407796", "192.0.2.5", "deadbeef"] {
            assert!(!line.contains(s));
        }
        assert!(line.contains("data_route_confirmed=false"));
        assert!(line.contains("role=controller"));
    }
    #[test]
    fn per_trace_concurrent_exact_cap_and_global_window() {
        sodiumoxide::init().unwrap();
        let t = Trace::new();
        let counts: Vec<_> = (0..16)
            .map(|_| {
                let t = t.clone();
                std::thread::spawn(move || (0..100).filter(|_| t.local_allow()).count())
            })
            .collect();
        assert_eq!(
            counts.into_iter().map(|t| t.join().unwrap()).sum::<usize>(),
            PER_TRACE
        );
        let now = Instant::now();
        let mut b = Rate::new(now);
        assert_eq!((0..1000).filter(|_| b.allow(now).0).count(), GLOBAL_PER_SEC);
        assert!(!b.allow(now + Duration::from_millis(999)).0);
        assert_eq!(
            b.allow(now + Duration::from_secs(1)),
            (true, 1001 - GLOBAL_PER_SEC)
        );
    }
    #[tokio::test]
    async fn timeout_and_io_close_are_distinct() {
        let timeout = hbb_common::tokio::time::timeout(
            Duration::from_millis(1),
            std::future::pending::<()>(),
        )
        .await
        .unwrap_err();
        assert_eq!(Reason::classify(&timeout.into()), Reason::Timeout);
        assert_eq!(
            Reason::classify(&std::io::Error::from(std::io::ErrorKind::BrokenPipe).into()),
            Reason::Closed
        );
    }
    #[test]
    fn legacy_aggregate_bounds_and_keeps_fixed_events() {
        let now=Instant::now();
        let mut a=LegacyAggregate::new();
        let first=a.record(now,Stage::NativeRequested,Reason::None).unwrap();
        assert_eq!(first.0[2],1);
        for _ in 0..10_000 {assert!(a.record(now,Stage::AuthRejected,Reason::Authentication).is_none());}
        let last=a.record(now+AGGREGATE_PERIOD,Stage::RelayWait,Reason::None).unwrap();
        assert_eq!(last.0[8],10_000);
        assert_eq!(last.0[6],1);
        assert_eq!(last.1[Reason::Authentication.index()],10_000);
        assert!(a.record(now,Stage::Scheduled,Reason::None).is_none());
    }
    #[test]
    fn unauth_aggregate_bounded_and_no_identifiers() {
        let now = Instant::now();
        let mut a = Aggregate::new();
        let one = a.record(now, Stage::Proof, Reason::Authentication).unwrap();
        assert_eq!(one.0[Reason::Authentication.index()], 1);
        assert_eq!(one.1[3], 1);
        for _ in 0..10000 {
            assert!(a.record(now, Stage::Hello, Reason::Malformed).is_none());
        }
        let next = a
            .record(now + AGGREGATE_PERIOD, Stage::EnrollmentReady, Reason::Replay)
            .unwrap();
        assert_eq!(next.0[Reason::Malformed.index()], 10000);
        assert_eq!(next.0[Reason::Replay.index()], 1);
        assert_eq!(next.1[1], 10000);
        assert_eq!(next.1[4], 1);
        assert_eq!(a.counts, [0; REASONS]);
        assert_eq!(a.phases, [0; 6]);
    }
}
