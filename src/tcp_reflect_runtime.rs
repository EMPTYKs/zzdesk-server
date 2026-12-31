//! Existing-listener adapter. Requires server overlay patch, shared
//! protobuf field31 patch and sodium adapter.
//! No new listener, service or DB. No activation unless explicit opt-in.

use super::{rtc_control::registered_identity,tcp_reflect_ledger as core,tcp_reflect_sodium_adapter as wire,tcp_native_budget::Admission};
use super::super::peer::PeerMap;
use crate::transport_diagnostics::{self as diag,Trace,Stage,Reason,Purpose as DiagPurpose};
use hbb_common::{anyhow::anyhow,bytes::Bytes,bytes_codec::BytesCodec,
    futures_util::{SinkExt,StreamExt},rendezvous_proto::RtcControl,
    tokio::{self,net::TcpStream,sync::Notify},tokio_util::codec::Framed,ResultType};
use sodiumoxide::crypto::sign;
use std::{collections::HashMap,net::SocketAddr,sync::{atomic::Ordering,Mutex,MutexGuard},time::{Instant,Duration}};
use core::{CurrentAuthority,ConnectionToken,Fault,Frame,Id,Role};
const MAX_TCP_CONTROLS:usize=32;
const READ_DEADLINE:Duration=Duration::from_secs(2);
const NATIVE_ABSOLUTE_DEADLINE:Duration=Duration::from_secs(8);

// Immutable test scope; no wildcard, implicit role reversal or key aliases.
const MAX_TEST_PAIRS:usize=8;
const MAX_SCOPE_BYTES:usize=8192;
#[derive(serde::Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct TestIdentity{id:String,pk:String}
#[derive(serde::Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct TestPair{controller:TestIdentity,controlled:TestIdentity}
struct ScopedIdentity{id:String,key:[u8;32]}
struct Scope{open:bool,pairs:Vec<[ScopedIdentity;2]>}
impl Scope {
    // Explicit operator opt-in; never infer OPEN from missing/broken scope.
    fn from_config(flag:Option<&str>,mode:Option<&str>,raw:Option<&str>)->ResultType<Option<Self>>{
        if flag!=Some("1"){return Ok(None);}
        match mode {
            Some("open") if raw.is_none()=>Ok(Some(Self{open:true,pairs:Vec::new()})),
            Some("scoped")=>Ok(Some(Self::parse(raw.ok_or_else(||anyhow!("TCP QA scope missing"))?)?)),
            _=>Err(anyhow!("TCP QA mode missing or invalid")),
        }
    }
    fn id_role_allowed(&self,id:&str,role:u32)->bool{
        matches!(role,1|2)&&super::rtc_control::valid_id(id)&&
            (self.open||self.pairs.iter().any(|p|p[(role-1) as usize].id==id))
    }
    fn parse(raw:&str)->ResultType<Self>{
        if raw.is_empty()||raw.len()>MAX_SCOPE_BYTES{return Err(anyhow!("TCP QA configuration size"));}
        let raw:Vec<TestPair>=serde_json::from_str(raw).map_err(|_|anyhow!("TCP QA configuration invalid"))?;
        if raw.is_empty()||raw.len()>MAX_TEST_PAIRS{return Err(anyhow!("TCP QA pair count invalid"));}
        let decode=|i:TestIdentity|->ResultType<ScopedIdentity>{
            if !super::rtc_control::valid_id(&i.id)||i.pk.len()!=64||!i.pk.bytes().all(|c|c.is_ascii_hexdigit()){
                return Err(anyhow!("TCP QA identity invalid"));
            }
            let mut key=[0u8;32];for (n,b) in key.iter_mut().enumerate(){*b=u8::from_str_radix(&i.pk[2*n..2*n+2],16).map_err(|_|anyhow!("TCP QA key invalid"))?;}
            if key==[0;32]{return Err(anyhow!("TCP QA key invalid"));}
            Ok(ScopedIdentity{id:i.id,key})
        };
        let mut pairs:Vec<[ScopedIdentity;2]>=Vec::new();
        for p in raw{
            let a=decode(p.controller)?;let b=decode(p.controlled)?;
            if a.id==b.id||a.key==b.key{return Err(anyhow!("TCP QA peer alias"));}
            for x in &pairs{
                if x[0].id==a.id&&x[1].id==b.id{return Err(anyhow!("TCP QA duplicate pair"));}
                for i in x {for j in [&a,&b]{if (i.id==j.id)!=(i.key==j.key){return Err(anyhow!("TCP QA ambiguous identity"));}}}
            }
            pairs.push([a,b]);
        }
        Ok(Self{open:false,pairs})
    }
    fn role_allowed(&self,id:&str,key:&[u8;32],role:u32)->bool{
        if !self.id_role_allowed(id,role)||*key==[0;32]{return false;}
        if self.open{return true;}
        self.pairs.iter().any(|p|{let i=&p[(role-1) as usize];i.id==id&&&i.key==key})
    }
    fn pair_allowed(&self,a:&CurrentAuthority)->bool{
        if a.ids[0]==a.ids[1]||a.keys[0]==a.keys[1]||(0..2).any(|i|!self.role_allowed(&a.ids[i],&a.keys[i],i as u32+1)){return false;}
        self.open||self.pairs.iter().any(|p|(0..2).all(|i|p[i].id==a.ids[i]&&p[i].key==a.keys[i]))
    }
}
fn err(e:Fault)->hbb_common::anyhow::Error{anyhow!("TCP reflection rejected ({e:?})")}
struct Control{auth:CurrentAuthority,invites:[Frame;2],offer:Option<Frame>,issued:bool,trace:Trace,
    grant_deadline:Option<Instant>,grant_expiry_logged:bool,ack_mask:u8}
struct NativeObservation{trace:Option<Trace>,stage:Stage,role:u32}
struct State{ledger:core::Ledger,controls:HashMap<Id,Control>}

pub(super) struct Runtime{
    scope:Option<Scope>,state:Mutex<State>,crypto:wire::SodiumCrypto,pm:PeerMap,permits:Admission,notify:Notify,
}
struct NativeGuard<'a>{runtime:&'a Runtime,token:ConnectionToken}
impl Drop for NativeGuard<'_>{
    fn drop(&mut self){
        if let Ok(mut s)=self.runtime.state.lock(){s.ledger.connection_closed(self.token);}
        self.runtime.notify.notify_waiters();
    }
}
impl Runtime{
    pub(super) fn new(pm:PeerMap,key:sign::SecretKey)->ResultType<Self>{
        let read=|name:&str|match std::env::var(name){Ok(v)=>Ok(Some(v)),Err(std::env::VarError::NotPresent)=>Ok(None),Err(_)=>Err(anyhow!("TCP QA configuration encoding invalid"))};
        let flag=read("ZZDESK_TCP_REFLECT_EXPERIMENT")?;let mode=read("ZZDESK_TCP_REFLECT_QA_MODE")?;let raw=read("ZZDESK_TCP_REFLECT_TEST_PAIRS")?;
        let scope=Scope::from_config(flag.as_deref(),mode.as_deref(),raw.as_deref())?.ok_or_else(||anyhow!("TCP QA disabled"))?;
        if scope.open{hbb_common::log::warn!("TCP QA OPEN mode enabled: authenticated opted-in peers only; reduced capacity");}else{hbb_common::log::info!("TCP QA scope loaded: {} directed pair(s)",scope.pairs.len());}
        let permits=if scope.open{Admission::with_limit(16)}else{Admission::default()};
        Ok(Self{scope:Some(scope),state:Mutex::new(State{ledger:core::Ledger::new(core::Limits::default()).map_err(err)?,
            controls:HashMap::new()}),crypto:wire::SodiumCrypto::new(key),pm,
            permits,notify:Notify::new()})
    }
    #[cfg(test)]
    pub(super) fn new_local_fixture(pm:PeerMap,key:sign::SecretKey)->ResultType<Self>{
        Ok(Self{scope:None,state:Mutex::new(State{ledger:core::Ledger::new_local_fixture().map_err(err)?,controls:HashMap::new()}),
          crypto:wire::SodiumCrypto::new(key),pm,permits:Admission::default(),notify:Notify::new()})
    }
    #[cfg(test)]
    pub(super) fn new_scoped_local_fixture(pm:PeerMap,key:sign::SecretKey,raw:&str)->ResultType<Self>{
        let mut runtime=Self::new_local_fixture(pm,key)?;runtime.scope=Some(Scope::parse(raw)?);Ok(runtime)
    }
    #[cfg(test)]
    pub(super) fn new_open_local_fixture(pm:PeerMap,key:sign::SecretKey)->ResultType<Self>{
        let mut runtime=Self::new_local_fixture(pm,key)?;runtime.scope=Scope::from_config(Some("1"),Some("open"),None)?;runtime.permits=Admission::with_limit(16);Ok(runtime)
    }
    // Keep OPEN QA smaller than the explicitly scoped experiment; limits are
    // on CAP16 only and never consume existing RTC/QUIC purpose allocations.
    pub(super) fn channel_limit(&self)->usize{if self.scope.as_ref().is_some_and(|s|s.open){16}else{64}}
    pub(super) fn session_limit(&self)->usize{if self.scope.as_ref().is_some_and(|s|s.open){8}else{MAX_TCP_CONTROLS}}
    pub(super) fn ensure_id_role(&self,id:&str,role:u32)->ResultType<()>{
        if self.fixture_unscoped()||self.scope.as_ref().is_some_and(|s|s.id_role_allowed(id,role)){Ok(())}
        else{Err(anyhow!("TCP QA role denied"))}
    }
    // Only legacy local fixtures may use no scope; production always has Some.
    pub(super) fn fixture_unscoped(&self)->bool{cfg!(test)&&self.scope.is_none()}
    fn ensure_pair(&self,auth:&CurrentAuthority)->ResultType<()>{
        if self.fixture_unscoped()||self.scope.as_ref().is_some_and(|s|s.pair_allowed(auth)){Ok(())}
        else{Err(anyhow!("TCP QA pair denied"))}
    }
    pub(super) async fn ensure_role(&self,id:&str,key:&sign::PublicKey,role:u32)->ResultType<()>{
        if self.fixture_unscoped(){return Ok(());}
        if !self.scope.as_ref().is_some_and(|s|s.role_allowed(id,&key.0,role)){return Err(anyhow!("TCP QA role denied"));}
        let Some((guid,pk))=self.pm.db.rtc_controller_identity(id).await? else{return Err(anyhow!("TCP QA identity not active"));};
        if guid.is_empty()||pk.as_slice()!=key.as_ref(){return Err(anyhow!("TCP QA canonical identity mismatch"));}
        if let Some(cached)=self.pm.get_in_memory(id).await{let c=cached.read().await;if c.guid!=guid||c.pk.as_ref()!=pk.as_slice(){return Err(anyhow!("TCP QA canonical cache mismatch"));}}
        Ok(())
    }
    fn lock(&self)->ResultType<MutexGuard<'_,State>>{self.state.lock().map_err(|_|anyhow!("TCP reflection ledger unavailable"))}
    fn policy()->ResultType<()>{
        if super::ALWAYS_USE_RELAY.load(Ordering::SeqCst){return Err(anyhow!("TCP reflection forbidden by relay policy"));}
        Ok(())
    }
    // Called only by authenticated existing WSS Ledger::open_with_policy.
    pub(super) fn open(&self,auth:CurrentAuthority,a:&RtcControl,b:&RtcControl,trace:Trace)->ResultType<()>{
        Self::policy()?;
        self.ensure_pair(&auth)?;
        let invites=[wire::from_rtc(a).map_err(err)?,wire::from_rtc(b).map_err(err)?];
        let mut s=self.lock()?;
        if s.controls.len()>=self.session_limit()||s.controls.contains_key(&auth.session){return Err(anyhow!("TCP control capacity"));}
        s.controls.insert(auth.session,Control{auth,invites,offer:None,issued:false,trace,
            grant_deadline:None,grant_expiry_logged:false,ack_mask:0});
        Ok(())
    }
    // Both frames have already gone through existing WSS identity/sequence
    // dispatch and typed TCP purpose validation. Core verifies exact signed
    // root invitations+both peer signatures/fields again before grant.
    pub(super) fn offer(&self,m:&RtcControl)->ResultType<()>{
        Self::policy()?;
        let f=wire::from_rtc(m).map_err(err)?;
        let id=Id::try_from(f.session.as_slice()).map_err(|_|anyhow!("invalid TCP control session"))?;
        let mut s=self.lock()?;let ctl=s.controls.get_mut(&id).ok_or_else(||anyhow!("TCP control absent"))?;
        if ctl.offer.is_some()||ctl.issued{return Err(anyhow!("duplicate TCP offer"));}
        ctl.offer=Some(f);Ok(())
    }
    pub(super) fn answer(&self,m:&RtcControl)->ResultType<[RtcControl;2]>{
        Self::policy()?;
        let f=wire::from_rtc(m).map_err(err)?;
        let id=Id::try_from(f.session.as_slice()).map_err(|_|anyhow!("invalid TCP control session"))?;
        let mut s=self.lock()?;
        let (auth,inv,offer)={
            let ctl=s.controls.get(&id).ok_or_else(||anyhow!("TCP control absent"))?;
            if ctl.issued{return Err(anyhow!("duplicate TCP answer"));}
            (ctl.auth.clone(),ctl.invites.clone(),ctl.offer.clone().ok_or_else(||anyhow!("missing TCP offer"))?)
        };
        self.ensure_pair(&auth)?;
        let now=Instant::now();
        let grants=s.ledger.issue(&self.crypto,now,&auth,&inv,&offer,&f).map_err(err)?;
        let [a,b]=grants;
        // Optional diagnostic timer based solely on the trusted generated
        // grant TTL. A parse failure never affects the underlying protocol.
        let diagnostic_deadline=a.payload.get(a.payload.len().saturating_sub(4)..)
            .and_then(|v|<[u8;4]>::try_from(v).ok())
            .and_then(|v|now.checked_add(Duration::from_millis(u32::from_be_bytes(v) as u64)));
        let grants=match (wire::to_rtc(a),wire::to_rtc(b)){
            (Ok(a),Ok(b))=>[a,b],
            _=>{s.ledger.cancel(&id);return Err(anyhow!("invalid TCP grant encoding"));}
        };
        let ctl=s.controls.get_mut(&id).ok_or_else(||anyhow!("TCP control retired"))?;
        ctl.issued=true;ctl.grant_deadline=diagnostic_deadline;
        Ok(grants)
    }
    pub(super) fn retire(&self,session:&[u8],reason:Reason){
        let Ok(id)=Id::try_from(session) else{return;};
        if let Ok(mut s)=self.state.lock(){if let Some(ctl)=s.controls.remove(&id){ctl.trace.event(DiagPurpose::TcpReflect,Stage::RuntimeRetired,0,reason);}s.ledger.cancel(&id);}
        self.notify.notify_waiters();
    }
    pub(super) fn cleanup(&self){
        if let Ok(mut s)=self.state.lock(){
            let now=Instant::now();
            s.controls.retain(|_,ctl|{
                if !ctl.grant_expiry_logged && ctl.ack_mask!=3 && ctl.grant_deadline.is_some_and(|d|d<=now){
                    ctl.grant_expiry_logged=true;
                    ctl.trace.event(DiagPurpose::TcpReflect,Stage::GrantWindowExpired,0,Reason::Expired);
                }
                let live=ctl.auth.valid_until>now;
                if !live{ctl.trace.event(DiagPurpose::TcpReflect,Stage::RuntimeExpired,0,Reason::Expired);}
                live
            });
            s.ledger.sweep(now);
        }
        self.notify.notify_waiters();
    }
    // Trusted snapshot derived from authenticated current WSS control state,
    // never from native packet owner/role assertions. Refresh BOTH canonical
    // registered device keys outside synchronous ledger lock before transitions.
    async fn authority(&self,id:&Id)->ResultType<CurrentAuthority>{
        Self::policy()?;
        let auth={
            let s=self.lock()?;
            let ctl=s.controls.get(id).filter(|ctl|ctl.issued&&ctl.auth.valid_until>Instant::now())
                .ok_or_else(||anyhow!("TCP grant absent"))?;
            ctl.auth.clone()
        };
        self.ensure_pair(&auth)?;
        for i in 0..2 {
            let current=registered_identity(&self.pm,&auth.ids[i],i as u32+1).await?;
            self.ensure_role(&auth.ids[i],&current,i as u32+1).await?;
            if current.0!=auth.keys[i]{self.retire(id,Reason::Identity);return Err(anyhow!("TCP peer identity changed"));}
        }
        Self::policy()?;
        // WSS generation could retire during DB/cache lookups. Recheck exact
        // snapshot after taking lock in each phase; core also checks TTL.
        Ok(auth)
    }
    fn recheck<'a>(s:&'a State,auth:&CurrentAuthority)->ResultType<()>{
        if s.controls.get(&auth.session).map_or(true,|ctl|!ctl.issued||&ctl.auth!=auth){
            return Err(anyhow!("TCP control changed"));
        }
        Self::policy()
    }
    pub(super) async fn serve_native(&self,framed:Framed<TcpStream,BytesCodec>,
        observed:SocketAddr,first:&[u8])->ResultType<()>{
        // Retain only already authenticated diagnostic context outside this
        // future so timeout/drop of the socket does not lose the last stage.
        let mut observation=NativeObservation{trace:None,stage:Stage::NativeBegin,role:0};
        let result=match tokio::time::timeout(NATIVE_ABSOLUTE_DEADLINE,
            self.serve_native_inner(framed,observed,first,&mut observation)).await{
            Ok(result)=>result,
            Err(e)=>Err(e.into()),
        };
        if let Err(e)=&result{
            let reason=Reason::classify(e);
            if let Some(trace)=&observation.trace{
                trace.native_failure(observation.stage,observation.role,reason);
            }else{diag::unauth(Stage::NativeBegin,reason);}
        }
        result
    }
    async fn serve_native_inner(&self,mut framed:Framed<TcpStream,BytesCodec>,
        observed:SocketAddr,first:&[u8],observation:&mut NativeObservation)->ResultType<()>{
        let _permit=self.permits.acquire(observed.ip(),Instant::now()).map_err(|_|anyhow!("TCP native budget"))?;
        // This is the first frame of accepted native HBBS socket only; caller
        // captures peer_addr from that socket; never use WSS reverse proxy peer.
        if framed.get_ref().peer_addr()?!=observed{return Err(anyhow!("TCP observed tuple mismatch"));}
        framed.codec_mut().set_max_packet_length(core::NATIVE_MAX_WIRE);
        let begin=wire::decode_native(first,false).map_err(err)?;
        if begin.kind!=core::BEGIN{return Err(anyhow!("TCP BEGIN required"));}
        let sid=Id::try_from(begin.session.as_slice()).map_err(|_|anyhow!("invalid TCP session"))?;
        let role=Role::from_wire(begin.role).map_err(err)?;
        // Do not let an unauthenticated invalid cap force repeated identity
        // DB lookups. Only a valid role-bound BEGIN signature/cap advances.
        let trace={
            let s=self.lock()?;
            let ctl=s.controls.get(&sid).filter(|ctl|ctl.issued).ok_or_else(||anyhow!("TCP control absent"))?;
            // Only successful role-bound signature/capability validation
            // may associate a native socket with an existing trace.
            s.ledger.precheck_begin(&self.crypto,Instant::now(),&ctl.auth,observed,&begin).map_err(err)?;
            ctl.trace.clone()
        };
        let token={let mut s=self.lock()?;s.ledger.new_connection(&self.crypto).map_err(err)?};
        let _guard=NativeGuard{runtime:self,token};
        let auth=self.authority(&sid).await?;
        let challenge={
            let mut s=self.lock()?;Self::recheck(&s,&auth)?;
            s.ledger.begin(&self.crypto,Instant::now(),&auth,token,observed,&begin).map_err(err)?
        };
        // Authority and exact signed BEGIN have now both been revalidated,
        // and the ledger admitted the single-use challenge.
        observation.trace=Some(trace.clone());observation.role=role.wire();
        trace.event(DiagPurpose::TcpReflect,Stage::NativeBegin,role.wire(),Reason::None);
        Self::send(&mut framed,challenge).await?;
        observation.stage=Stage::ObservedChallenge;
        trace.event(DiagPurpose::TcpReflect,Stage::ObservedChallenge,role.wire(),Reason::None);
        let proof=Self::read(&mut framed).await?;
        if proof.kind!=core::PROVE{return Err(anyhow!("TCP PROVE required"));}
        let auth=self.authority(&sid).await?;
        let progress={
            let mut s=self.lock()?;Self::recheck(&s,&auth)?;
            s.ledger.prove(&self.crypto,Instant::now(),&auth,token,&proof).map_err(err)?
        };
        // The ledger used the accepted socket's actual source tuple and
        // verified the role's signed echo; never disclose the tuple itself.
        observation.stage=Stage::SourceVerified;
        trace.event(DiagPurpose::TcpReflect,Stage::SourceVerified,role.wire(),Reason::None);
        if matches!(progress,core::ProofProgress::PairReady){
            trace.event(DiagPurpose::TcpReflect,Stage::PairObserved,0,Reason::None);
        }
        self.notify.notify_waiters();
        // Wait for other role. Actual ledger enforces grant TTL. Short poll
        // fallback covers missed Notify wake; no socket IO under mutex. While
        // waiting, first unexpected frame or EOF revokes this consumed attempt.
        let deadline=tokio::time::Instant::now()+Duration::from_secs(5);
        let ticket=loop{
            let maybe={
                let s=self.lock()?;
                let ctl=s.controls.get(&sid).filter(|ctl|ctl.issued).ok_or_else(||anyhow!("TCP control retired"))?;
                ctl.auth.clone()
            };
            // Quick inspection of pair readiness by take_ticket would consume
            // it; instead verify current registered authority just once when
            // ledger reports ready via below read-only pair_ready.
            let ready={let s=self.lock()?;Self::recheck(&s,&maybe)?;s.ledger.pair_ready(Instant::now(),&maybe,token,role).map_err(err)? && (role!=core::Role::Controller||s.ledger.controlled_ready_for_dial(Instant::now(),&maybe).map_err(err)?)};
            if ready{
                let auth=self.authority(&sid).await?;
                let mut s=self.lock()?;Self::recheck(&s,&auth)?;
                break s.ledger.take_ticket(&self.crypto,Instant::now(),&auth,token,role).map_err(err)?;
            }
            tokio::select!{
                _=tokio::time::sleep_until(deadline)=>return Err(anyhow!("TCP pair deadline")),
                _=self.notify.notified()=>{},
                _=tokio::time::sleep(Duration::from_millis(50))=>{},
                _=framed.next()=>return Err(anyhow!("TCP candidate closed or premature message")),
            }
        };
        Self::send(&mut framed,ticket).await?;
        observation.stage=Stage::TicketSent;
        trace.event(DiagPurpose::TcpReflect,Stage::TicketSent,role.wire(),Reason::None);
        let ack=Self::read(&mut framed).await?;
        if ack.kind!=core::ACK{return Err(anyhow!("TCP ACK required"));}
        let auth=self.authority(&sid).await?;
        {
            let mut s=self.lock()?;Self::recheck(&s,&auth)?;
            s.ledger.ack(&self.crypto,Instant::now(),&auth,token,&ack).map_err(err)?;
            // Pure diagnostic bookkeeping after the real ACK was accepted.
            if let Some(ctl)=s.controls.get_mut(&sid){ctl.ack_mask|=1<<role.index();}
        }
        observation.stage=Stage::ReflectorAck;
        trace.event(DiagPurpose::TcpReflect,Stage::ReflectorAck,role.wire(),Reason::None);
        trace.event(DiagPurpose::TcpReflect,Stage::NativeFinished,role.wire(),Reason::None);
        self.notify.notify_waiters();
        // Reflector ACK only means candidate socket bound, not authenticated
        // app owner admission or confirmed peer-to-peer route.
        Ok(())
    }
    async fn send(framed:&mut Framed<TcpStream,BytesCodec>,frame:Frame)->ResultType<()>{
        let b=wire::encode_native(frame).map_err(err)?;
        tokio::time::timeout(READ_DEADLINE,framed.send(Bytes::from(b))).await??;Ok(())
    }
    async fn read(framed:&mut Framed<TcpStream,BytesCodec>)->ResultType<Frame>{
        let raw=tokio::time::timeout(READ_DEADLINE,framed.next()).await?
            .ok_or_else(||anyhow!("TCP native closed"))??;
        Ok(wire::decode_native(&raw,false).map_err(err)?)
    }
}

#[cfg(test)]
mod qa_scope_tests {
    use super::*;
    fn pair(a:&str,ap:u8,b:&str,bp:u8)->serde_json::Value{
        let hex=|x:u8|format!("{x:02x}").repeat(32);
        serde_json::json!({"controller":{"id":a,"pk":hex(ap)},"controlled":{"id":b,"pk":hex(bp)}})
    }
    fn scope(ps:Vec<serde_json::Value>)->ResultType<Scope>{Scope::parse(&serde_json::to_string(&ps).unwrap())}
    #[test]
    fn qa_scope_strict_parse_and_directed_pairs(){
        for raw in ["", "null", "{}", "[]", "[{}]", "[{} , {}]", "[true]"]{assert!(Scope::parse(raw).is_err());}
        assert!(scope(vec![pair("alpha11",1,"beta22",2);9]).is_err());
        assert!(scope(vec![pair("alpha11",1,"beta22",2);2]).is_err());
        assert!(scope(vec![pair("alpha11",1,"beta22",0)]).is_err());
        assert!(scope(vec![pair("alpha11",1,"alpha11",2)]).is_err());
        assert!(scope(vec![pair("alpha11",1,"beta22",1)]).is_err());
        assert!(scope(vec![pair("alpha11",1,"beta22",2),pair("alpha11",3,"delta44",4)]).is_err());
        assert!(scope(vec![pair("alpha11",1,"beta22",2),pair("gamma33",1,"delta44",4)]).is_err());
        let mut invalid=pair("alpha11",1,"beta22",2);invalid["wildcard"]=serde_json::json!(true);assert!(scope(vec![invalid]).is_err());
        assert!(scope(vec![pair("alpha*",1,"beta22",2)]).is_err());
        let s=scope(vec![pair("alpha11",1,"beta22",2),pair("gamma33",3,"delta44",4)]).unwrap();
        assert!(s.role_allowed("alpha11",&[1;32],1));assert!(!s.role_allowed("alpha11",&[1;32],2));
        assert!(!s.role_allowed("alpha11",&[2;32],1));assert!(!s.role_allowed("wrong11",&[1;32],1));
        let mut auth=CurrentAuthority{session:[1;32],attempt:[2;32],owner_hint:[3;32],channels:[[4;32],[5;32]],ids:["alpha11".into(),"beta22".into()],keys:[[1;32],[2;32]],caps:[19,19],valid_until:Instant::now()+Duration::from_secs(10),enabled:true};
        assert!(s.pair_allowed(&auth));auth.ids[1]="delta44".into();auth.keys[1]=[4;32];assert!(!s.pair_allowed(&auth));
        auth.ids=["beta22".into(),"alpha11".into()];auth.keys=[[2;32],[1;32]];assert!(!s.pair_allowed(&auth));
        auth.ids=["gamma33".into(),"delta44".into()];auth.keys=[[3;32],[4;32]];assert!(s.pair_allowed(&auth));
    }
}

#[cfg(test)]
mod open_qa_gate_tests {
    use super::*;
    #[test]
    fn open_requires_explicit_mode_and_no_ambiguous_scope(){
        assert!(Scope::from_config(None,Some("open"),None).unwrap().is_none());
        assert!(Scope::from_config(Some("0"),Some("open"),None).unwrap().is_none());
        assert!(Scope::from_config(Some("invalid"),Some("open"),None).unwrap().is_none());
        for mode in [None,Some(""),Some("OPEN"),Some("anything"),Some("scoped")]{assert!(Scope::from_config(Some("1"),mode,None).is_err());}
        for raw in ["", "[]", "{}", "invalid"]{assert!(Scope::from_config(Some("1"),Some("open"),Some(raw)).is_err());assert!(Scope::from_config(Some("1"),Some("scoped"),Some(raw)).is_err());}
        let s=Scope::from_config(Some("1"),Some("open"),None).unwrap().unwrap();
        assert!(s.role_allowed("random-qa-id",&[11;32],1));assert!(s.role_allowed("another-qa-id",&[12;32],2));
        assert!(!s.role_allowed("random-qa-id",&[11;32],3));assert!(!s.role_allowed("random-qa-id",&[0;32],1));assert!(!s.role_allowed("random*",&[11;32],1));
        let mut a=CurrentAuthority{session:[1;32],attempt:[2;32],owner_hint:[3;32],channels:[[4;32],[5;32]],ids:["random-qa-id".into(),"another-qa-id".into()],keys:[[11;32],[12;32]],caps:[19,19],valid_until:Instant::now()+Duration::from_secs(10),enabled:true};
        assert!(s.pair_allowed(&a));a.keys[1]=[11;32];assert!(!s.pair_allowed(&a));a.keys[1]=[12;32];a.ids[1]=a.ids[0].clone();assert!(!s.pair_allowed(&a));
    }
}
