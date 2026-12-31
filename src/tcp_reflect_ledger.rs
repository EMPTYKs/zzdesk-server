//! Isolated authenticated native TCP reflection ledger.
//! No socket creation/connection, network IO, global config, DB writes or
//! independent login. Callers use existing verified WSS/native HBBS listener.
//! Real crypto is injected by the existing server signing provider. The
//! trusted Hub must supply fresh CurrentAuthority from its live registered
//! session/key/policy state for EACH transition; never construct it from wire.
//! The existing authenticated Hub and native reflection adapter enforce these transitions.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use std::convert::TryFrom;

pub type Id = [u8; 32];
pub type Signature = [u8; 64];

pub const CAP_BASE: u64 = 1;
pub const CAP_DURATION: u64 = 2;
pub const CAP_HANDOVER: u64 = 4;
pub const CAP_INITIAL_QUIC: u64 = 8;
pub const CAP_TCP_REFLECT: u64 = 16;
pub const NATIVE_UNION_FIELD: u32 = 31;
pub const RTC_UNION_FIELD: u32 = 30;
// Strict outer protobuf length-delimited single-oneof wrapper for this new
// purpose ONLY. No parsing of inner RtcControl (actual generated decoder).
// Prevent a mixed field30/field31 or repeated oneof frame from being accepted
// by generated last-wins oneof semantics. Legacy paths remain unchanged.
pub fn single_control_payload(raw:&[u8], expected_field:u32)->Result<&[u8]>{
    if raw.len()>NATIVE_MAX_WIRE||raw.len()<3{return Err(Fault::BadFrame);}
    let tag=match expected_field{RTC_UNION_FIELD=>[0xf2,1],NATIVE_UNION_FIELD=>[0xfa,1],_=>return Err(Fault::BadFrame)};
    if raw[..2]!=tag{return Err(Fault::BadFrame);}
    let first=raw[2];
    let (n,offset)=if first&128==0{(first as usize,3)}
    else{
        if raw.len()<4||raw[3]&128!=0||raw[3]==0{return Err(Fault::BadFrame);}
        ((first as usize&127)|((raw[3] as usize)<<7),4)
    };
    if n==0||offset+n!=raw.len(){return Err(Fault::BadFrame);}
    Ok(&raw[offset..])
}
pub const NATIVE_MAX_WIRE: usize = 2048;
pub const GRANT: u32 = 13;
pub const BEGIN: u32 = 14;
pub const CHALLENGE: u32 = 15;
pub const PROVE: u32 = 16;
pub const TICKET: u32 = 17;
pub const ACK: u32 = 18;
const INVITE: u32 = 6;
const OFFER: u32 = 7;
const ANSWER: u32 = 8;
const DOMAIN: &[u8] = b"ZZDesk/RtcControl/v1\0";
const REQUEST_MIN_MS: u32 = 10_000;
const REQUEST_MAX_MS: u32 = 60_000;
const GRANT_MAX_MS: u32 = 5_000;
const CHALLENGE_MAX_MS:u64=2_000;
const CHALLENGES_PER_ROLE:u8=3;
const MAX_PARENT_LEASE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    BadCapabilities, BadFrame, BadAuthority, BadSignature, BadScope, BadEndpoint,
    Expired, Busy, Replay, NoGrant, NoChallenge, NotReady, Capacity, Crypto,
}
type Result<T> = std::result::Result<T, Fault>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose { Rtc, InitialQuic, TcpReflect }
impl Purpose {
    // HELLO only, CAP_BASE is server's signed response bit (not requested).
    pub fn from_hello(caps:u64, tcp_enabled:bool) -> Result<Self> {
        let mask=CAP_DURATION|CAP_HANDOVER|CAP_INITIAL_QUIC
            |if tcp_enabled {CAP_TCP_REFLECT} else {0};
        if caps & !mask != 0
            || caps & (CAP_HANDOVER|CAP_INITIAL_QUIC|CAP_TCP_REFLECT) != 0
                && caps & CAP_DURATION == 0
            || caps & CAP_INITIAL_QUIC != 0 && caps & CAP_HANDOVER != 0
            || caps & CAP_TCP_REFLECT != 0 && caps & (CAP_HANDOVER|CAP_INITIAL_QUIC) != 0 {
            return Err(Fault::BadCapabilities);
        }
        Ok(if caps&CAP_TCP_REFLECT!=0 {Self::TcpReflect}
            else if caps&CAP_INITIAL_QUIC!=0 {Self::InitialQuic} else {Self::Rtc})
    }
    pub fn accepts_native_union(self,field:u32,ws:bool) -> bool {
        self==Self::TcpReflect && field==NATIVE_UNION_FIELD && !ws
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenPurpose { pub requested_ms:u32, pub owner_hint:Id }
impl OpenPurpose {
    pub fn parse(payload:&[u8]) -> Result<Self> {
        if payload.len()!=40 || &payload[..4]!=b"ZZT1" {return Err(Fault::BadFrame);}
        let requested_ms=u32::from_be_bytes(payload[4..8].try_into().map_err(|_|Fault::BadFrame)?);
        let owner_hint=payload[8..40].try_into().map_err(|_|Fault::BadFrame)?;
        if !(REQUEST_MIN_MS..=REQUEST_MAX_MS).contains(&requested_ms) || owner_hint==[0;32] {
            return Err(Fault::BadFrame);
        }
        Ok(Self{requested_ms,owner_hint})
    }
    pub fn encode(self)->Vec<u8>{
        let mut out=b"ZZT1".to_vec();
        out.extend(self.requested_ms.to_be_bytes());out.extend(self.owner_hint);out
    }
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Role { Controller, Controlled }
impl Role {
    pub fn from_wire(x:u32)->Result<Self>{match x{1=>Ok(Self::Controller),2=>Ok(Self::Controlled),_=>Err(Fault::BadScope)}}
    pub fn wire(self)->u32{self.index() as u32+1}
    pub fn index(self)->usize{match self{Self::Controller=>0,Self::Controlled=>1}}
    pub fn other(self)->Self{match self{Self::Controller=>Self::Controlled,Self::Controlled=>Self::Controller}}
}
const ROLES:[Role;2]=[Role::Controller,Role::Controlled];

// Mirrors existing protobuf fields, with no new unsigned semantics. The real
// adapter copies from generated RtcControl, never a second parser on production.
#[derive(Clone,Default,PartialEq,Eq)]
pub struct Frame {
    pub version:u32, pub kind:u32, pub peer_id:String, pub target_id:String,
    pub nonce:Vec<u8>, pub channel:Vec<u8>, pub challenge:Vec<u8>, pub session:Vec<u8>,
    pub role:u32, pub seq:u32, pub payload:Vec<u8>, pub signature:Vec<u8>,
    pub peer_pk:Vec<u8>, pub capabilities:u64, pub reason:String,
    pub other_channel:Vec<u8>, pub signed_id_pk:Vec<u8>,
}
fn put(out:&mut Vec<u8>,field:&[u8]){
    out.extend((field.len() as u32).to_be_bytes());out.extend(field)
}
impl Frame {
    pub fn canonical(&self)->Result<Vec<u8>>{
        // Existing RTC limit is wider; this prototype is TCP-purpose only.
        // Limit all canonical fields BEFORE allocating or signing.
        let v=self.version.to_be_bytes(); let kind=self.kind.to_be_bytes();
        let role=self.role.to_be_bytes(); let seq=self.seq.to_be_bytes();
        let caps=self.capabilities.to_be_bytes();
        let fields:[&[u8];16]=[&v,&kind,self.peer_id.as_bytes(),self.target_id.as_bytes(),
            &self.nonce,&self.channel,&self.challenge,&self.session,&role,&seq,&self.payload,
            &self.peer_pk,&caps,self.reason.as_bytes(),&self.other_channel,&self.signed_id_pk];
        let mut total=DOMAIN.len()+4*fields.len();
        for f in fields {
            total=total.checked_add(f.len()).ok_or(Fault::BadFrame)?;
            if total>NATIVE_MAX_WIRE {return Err(Fault::BadFrame);}
        }
        if self.signature.len()>64 {return Err(Fault::BadFrame);}
        let mut out=Vec::with_capacity(total);out.extend(DOMAIN);
        for f in fields {put(&mut out,f);}
        Ok(out)
    }
    fn without_sig(&self)->Self{let mut f=self.clone();f.signature.clear();f}
}

// Existing production provider sodiumoxide signs this exact canonical domain,
// not an algorithm invented here. Standalone tests use real OpenSSL Ed25519.
pub trait Crypto {
    fn root_pk(&self)->Id;
    fn sign_root(&self,data:&[u8])->Result<Signature>;
    fn verify(&self,pk:&Id,data:&[u8],sig:&Signature)->bool;
    fn hash(&self,data:&[u8])->Id;
    fn compare(&self,a:&Id,b:&Id)->bool;
    fn random(&self)->Result<Id>;
}
fn exact_verified<C:Crypto>(crypto:&C,got:&Frame,wanted:&Frame,pk:&Id)->Result<()>{
    let signed=got.canonical()?;
    if signed!=wanted.canonical()? {return Err(Fault::BadScope);}
    let sig=Signature::try_from(got.signature.as_slice()).map_err(|_|Fault::BadSignature)?;
    if !crypto.verify(pk,&signed,&sig){return Err(Fault::BadSignature);}
    Ok(())
}
fn root_sign<C:Crypto>(crypto:&C,mut frame:Frame)->Result<Frame>{
    frame.signature=crypto.sign_root(&frame.canonical()?)?.to_vec();Ok(frame)
}
fn id_nonzero(x:&Id)->bool{*x!=[0;32]}
fn valid_id(s:&str)->bool{s.len()>=6 && s.len()<=253 && s.bytes().all(|c|c.is_ascii_alphanumeric()||b"-_.".contains(&c))}

// CurrentAuthority is a trusted in-process snapshot created by authenticated
// Hub state from both current channels/registered public keys, after policy
// and session purpose checks. Construct it in the adapter ONLY, not from native
// peer input. No app-owner key lives here: peer's signed acceptance is merely
// approval to attempt reflection, not permission to attach to an app owner.
#[derive(Clone,PartialEq,Eq)]
pub struct CurrentAuthority {
    pub session:Id, pub attempt:Id, pub owner_hint:Id, pub channels:[Id;2],
    pub ids:[String;2], pub keys:[Id;2], pub caps:[u64;2],
    pub valid_until:Instant, pub enabled:bool,
}
impl CurrentAuthority {
    fn check(&self,now:Instant)->Result<()>{
        if !self.enabled || self.valid_until<=now
            || self.valid_until.saturating_duration_since(now)>MAX_PARENT_LEASE
            || !id_nonzero(&self.session)||!id_nonzero(&self.attempt)||!id_nonzero(&self.owner_hint)
            || self.channels[0]==self.channels[1]||self.ids[0]==self.ids[1]||self.keys[0]==self.keys[1]
            || self.channels.iter().any(|x|!id_nonzero(x))||self.keys.iter().any(|x|!id_nonzero(x))
            || self.ids.iter().any(|x|!valid_id(x))
            || self.caps.iter().any(|c|*c!=(CAP_BASE|CAP_DURATION|CAP_TCP_REFLECT)) {
            return Err(Fault::BadAuthority);
        }
        Ok(())
    }
    fn frame(&self,role:Role,kind:u32,payload:Vec<u8>)->Frame{
        let i=role.index();let j=role.other().index();
        Frame{version:1,kind,peer_id:self.ids[i].clone(),target_id:self.ids[j].clone(),
            channel:self.channels[i].to_vec(),other_channel:self.channels[j].to_vec(),
            session:self.session.to_vec(),role:role.wire(),payload,..Frame::default()}
    }
    fn native_frame(&self,role:Role,kind:u32,payload:Vec<u8>)->Frame{
        Frame{nonce:self.attempt.to_vec(),..self.frame(role,kind,payload)}
    }
    fn invite(&self,role:Role,payload:Vec<u8>,blob:Vec<u8>)->Frame{
        let i=role.index();
        Frame{peer_id:self.ids[0].clone(), target_id:self.ids[1].clone(),
            nonce:self.attempt.to_vec(),peer_pk:self.keys[1-i].to_vec(),signed_id_pk:blob,
            ..self.frame(role,INVITE,payload)}
    }
}

// Exact IdPk protobuf id field1 and pk field2, current server identity_blob
// emits only these fields and a 64-byte attached Ed25519 signature. Adapter
// may instead use generated-protobuf parse + revalidate exact semantic fields;
// no permission to accept arbitrary unsigned identity fields.
fn varint(mut n:usize,out:&mut Vec<u8>){while n>=128{out.push((n&127) as u8|128);n>>=7;}out.push(n as u8)}
fn field_bytes(out:&mut Vec<u8>,id:u8,bytes:&[u8]){
    out.push(id<<3|2);varint(bytes.len(),out);out.extend(bytes);
}
fn id_blob_data(id:&str,pk:&Id)->Vec<u8>{
    let mut out=Vec::new();field_bytes(&mut out,1,id.as_bytes());field_bytes(&mut out,2,pk);out
}
fn check_blob<C:Crypto>(c:&C,blob:&[u8],id:&str,pk:&Id)->Result<()>{
    let data=id_blob_data(id,pk);
    if blob.len()!=64+data.len()||blob[64..]!=data {return Err(Fault::BadScope);}
    let sig:Signature=blob[..64].try_into().map_err(|_|Fault::BadFrame)?;
    if !c.verify(&c.root_pk(),&data,&sig){return Err(Fault::BadSignature);}
    Ok(())
}

fn take_id(raw:&[u8])->Result<Id>{
    let id=Id::try_from(raw).map_err(|_|Fault::BadFrame)?;
    if id_nonzero(&id){Ok(id)}else{Err(Fault::BadFrame)}
}
fn fresh_id<C:Crypto>(c:&C)->Result<Id>{let id=c.random()?;if !id_nonzero(&id){Err(Fault::Crypto)}else{Ok(id)}}
fn append(out:&mut Vec<u8>,parts:&[&[u8]]){for p in parts{out.extend_from_slice(p);}}
fn body(magic:&[u8;4],parts:&[&[u8]])->Vec<u8>{let mut b=magic.to_vec();append(&mut b,parts);b}

// Public-only candidate address policy matches the current stricter initial
// QUIC rule. No client-provided target. Normalize mapped IPv4 before encoding.
fn public_ip(ip:IpAddr)->bool{
    match ip{
        IpAddr::V4(v)=>{
            let o=v.octets();
            !v.is_private()&&!v.is_loopback()&&!v.is_link_local()&&!v.is_unspecified()&&!v.is_multicast()&&!v.is_broadcast()
                &&o[0]!=0&&o[0]<224&&!(o[0]==100&&(64..=127).contains(&o[1]))
                &&!(o[0]==192&&o[1]==0&&[0,2].contains(&o[2]))
                &&!(o[0]==192&&o[1]==88&&o[2]==99)
                &&!(o[0]==198&&[18,19].contains(&o[1]))
                &&!(o[0]==198&&o[1]==51&&o[2]==100)
                &&!(o[0]==203&&o[1]==0&&o[2]==113)
        }
        IpAddr::V6(v)=>{
            let o=v.octets();v.to_ipv4_mapped().is_none()&&o[0]&0xe0==0x20
                &&!(o[0]==0x20&&o[1]==1&&(o[2]<2||(o[2]==0x0d&&o[3]==0xb8)))
                &&!(o[0]==0x20&&o[1]==2)
                &&!(o[0]==0x3f&&o[1]==0xff&&o[2]&0xf0==0)
        }
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Endpoint(SocketAddr);
impl Endpoint{
    pub fn admitted(actual:SocketAddr)->Result<Self>{
        if let SocketAddr::V6(v)=actual{if v.scope_id()!=0||v.flowinfo()!=0{return Err(Fault::BadEndpoint);}}
        let ip=match actual.ip(){IpAddr::V6(v)=>v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v)),v=>v};
        if actual.port()<1024||!public_ip(ip){return Err(Fault::BadEndpoint);}
        Ok(Self(SocketAddr::new(ip,actual.port())))
    }
    pub fn addr(self)->SocketAddr{self.0}
    pub fn encode(self)->Vec<u8>{
        let mut o=Vec::new();
        match self.0.ip(){IpAddr::V4(ip)=>{o.push(4);o.extend(ip.octets());},IpAddr::V6(ip)=>{o.push(6);o.extend(ip.octets());}}
        o.extend(self.0.port().to_be_bytes());o
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq,Hash)]
pub struct ConnectionToken(Id);
// Opaque, generated by server native-accepted handler, NEVER from wire.
// Copy is useful only to route tickets/revocation; native socket guard owns it.
#[derive(Clone)]
struct Pending {conn:ConnectionToken,challenge:Id,observed:Endpoint,expires:Instant}
#[derive(Clone)]
struct Observed {conn:ConnectionToken,challenge:Id,endpoint:Endpoint,ticket_taken:bool,acked:bool}
#[derive(Clone)]
struct GrantState {nonce:Id,cap_hash:Id,challenges:u8,pending:Option<Pending>,observed:Option<Observed>}
struct Entry {auth:CurrentAuthority,expires:Instant,roles:[GrantState;2]}
impl Entry{
    fn pair(&self)->Option<[Endpoint;2]>{
        Some([self.roles[0].observed.as_ref()?.endpoint,self.roles[1].observed.as_ref()?.endpoint])
    }
    fn pair_wire(&self)->Result<Vec<u8>>{
        let pair=self.pair().ok_or(Fault::NotReady)?;
        if pair[0]==pair[1]{return Err(Fault::BadEndpoint);}
        let mut bytes=pair[0].encode();bytes.extend(pair[1].encode());Ok(bytes)
    }
    fn live(&self,auth:&CurrentAuthority,now:Instant)->Result<()>{
        auth.check(now)?;
        if self.expires<=now{return Err(Fault::Expired);}
        if auth!=&self.auth{return Err(Fault::BadAuthority);}
        Ok(())
    }
    fn tokens(&self)->Vec<ConnectionToken>{
        let mut v=Vec::new();
        for r in &self.roles{
            if let Some(p)=&r.pending{v.push(p.conn);}
            if let Some(o)=&r.observed{v.push(o.conn);}
        }
        v
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Limits {pub active:usize,pub tombstones:usize,pub per_target:usize}
impl Default for Limits {fn default()->Self{Self{active:32,tombstones:128,per_target:1}}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ProofProgress {OneObserved, PairReady}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum AckProgress {OneAcked, BothAcked}
pub struct Ledger {
    entries:HashMap<Id,Entry>,
    // Mark session at issue until its existing WSS parent lease ends,
    // even if cap consumed/cancelled. Fail closed when bounded history full;
    // never evict an unexpired tombstone to admit a new session.
    issued:HashMap<Id,Instant>,
    limits:Limits,
    next_connection:u64,
    #[cfg(test)] local_fixture:bool,
}
impl Ledger {
    pub fn new(limits:Limits)->Result<Self>{
        if limits.active==0||limits.active>128||limits.tombstones<limits.active
            ||limits.tombstones>512||limits.per_target==0||limits.per_target>limits.active{
            return Err(Fault::Capacity);
        }
        Ok(Self{entries:HashMap::new(),issued:HashMap::new(),limits,next_connection:0,#[cfg(test)] local_fixture:false})
    }
    #[cfg(test)]
    pub(super) fn new_local_fixture()->Result<Self>{
        let mut s=Self::new(Limits::default())?;s.local_fixture=true;Ok(s)
    }
    fn observed_endpoint(&self, addr:SocketAddr)->Result<Endpoint>{
        #[cfg(test)]
        if self.local_fixture {
            // Explicit isolated test scope; cannot accept even a public IP in this mode.
            if addr.ip().is_loopback()&&addr.port()>=1024{return Ok(Endpoint(addr));}
            return Err(Fault::BadEndpoint);
        }
        Endpoint::admitted(addr)
    }
    pub fn active_len(&self)->usize{self.entries.len()}
    pub fn tombstone_len(&self)->usize{self.issued.len()}
    // Caller cancels the returned accepted-socket guards after releasing lock.
    // The adapter must call periodically and before accepting/issuing.
    pub fn sweep(&mut self,now:Instant)->Vec<ConnectionToken>{
        let ids:Vec<_>=self.entries.iter().filter_map(|(id,e)|(e.expires<=now||e.auth.valid_until<=now).then_some(*id)).collect();
        let mut out=Vec::new();for id in ids{out.extend(self.cancel(&id));}
        for e in self.entries.values_mut(){
            for r in &mut e.roles{
                if r.pending.as_ref().map_or(false,|p|p.expires<=now){
                    if let Some(p)=r.pending.take(){out.push(p.conn);}
                }
            }
        }
        self.issued.retain(|_,deadline|*deadline>now);
        out
    }
    pub fn cancel(&mut self,session:&Id)->Vec<ConnectionToken>{
        self.entries.remove(session).map(|e|e.tokens()).unwrap_or_default()
    }
    pub fn new_connection<C:Crypto>(&mut self,c:&C)->Result<ConnectionToken>{
        // No allocation per unauthenticated accepted socket here. Adapter
        // imposes bounded ingress semaphore/absolute read timeout before BEGIN.
        for _ in 0..4 {
            self.next_connection=self.next_connection.checked_add(1).ok_or(Fault::Capacity)?;
            let token=ConnectionToken(c.hash(&body(b"ZZTN",&[&fresh_id(c)?,&self.next_connection.to_be_bytes()])));
            if !id_nonzero(&token.0){continue;}
            if !self.entries.values().any(|e|e.roles.iter().any(|r|
                r.pending.as_ref().map_or(false,|p|p.conn==token)||
                r.observed.as_ref().map_or(false,|p|p.conn==token))){return Ok(token);}
        }
        Err(Fault::Crypto)
    }
    pub fn issue<C:Crypto>(&mut self,c:&C,now:Instant,auth:&CurrentAuthority,
        invites:&[Frame;2],offer:&Frame,answer:&Frame)->Result<[Frame;2]>{
        // Do not rely on untrusted bootstrapping identity claims. Authoritative
        // WSS adapter supplies current role channels, identity keys and policy.
        auth.check(now)?;
        if self.issued.contains_key(&auth.session)||self.entries.contains_key(&auth.session){return Err(Fault::Replay);}
        if self.entries.len()>=self.limits.active||self.issued.len()>=self.limits.tombstones
            ||self.entries.values().filter(|e|e.auth.ids[1]==auth.ids[1]).count()>=self.limits.per_target
            ||self.entries.values().any(|e|e.auth.channels.iter().any(|ch|auth.channels.contains(ch))){
            return Err(Fault::Capacity);
        }
        let op=OpenPurpose::parse(&invites[0].payload)?;
        if op.owner_hint!=auth.owner_hint{return Err(Fault::BadAuthority);}
        for role in ROLES{
            let i=role.index();let other=role.other().index();
            let iv=&invites[i];
            check_blob(c,&iv.signed_id_pk,&auth.ids[other],&auth.keys[other])?;
            exact_verified(c,iv,&auth.invite(role,op.encode(),iv.signed_id_pk.clone()),&c.root_pk())?;
        }
        let mut signal_nonces=[[0;32];2];let mut cert_pins=[[0;32];2];
        for (role,signal,kind,magic) in [(Role::Controller,offer,OFFER,b"ZZTO"),(Role::Controlled,answer,ANSWER,b"ZZTA")]{
            if signal.payload.len()!=68||&signal.payload[..4]!=magic{return Err(Fault::BadFrame);}
            let i=role.index();signal_nonces[i]=take_id(&signal.payload[4..36])?;
            cert_pins[i]=take_id(&signal.payload[36..68])?;
            exact_verified(c,signal,&auth.frame(role,kind,signal.payload.clone()),&auth.keys[i])?;
        }
        if signal_nonces[0]==signal_nonces[1]||cert_pins[0]==cert_pins[1]{return Err(Fault::BadFrame);}
        let ttl=auth.valid_until.saturating_duration_since(now).as_millis()
            .min(GRANT_MAX_MS as u128).min(op.requested_ms as u128) as u32;
        if ttl==0{return Err(Fault::Expired);}
        let expires=now.checked_add(Duration::from_millis(ttl as u64)).ok_or(Fault::Expired)?;
        let caps=[fresh_id(c)?,fresh_id(c)?];
        if caps[0]==caps[1]{return Err(Fault::Crypto);}
        let hashes=[c.hash(&caps[0]),c.hash(&caps[1])];
        if hashes[0]==hashes[1]||self.entries.values().any(|e|e.roles.iter().any(|r|hashes.iter().any(|h|c.compare(h,&r.cap_hash)))){return Err(Fault::Crypto);}
        // Return two root-signed grants only after the entire pair validated.
        // No persistent bearer token stored: only one-way digests are retained.
        let f=|role:Role|{
            let i=role.index();
            root_sign(c,auth.native_frame(role,GRANT,body(b"ZZTG",&[&auth.owner_hint,&signal_nonces[i],&caps[i],&ttl.to_be_bytes()])))
        };
        let grants=[f(ROLES[0])?,f(ROLES[1])?];
        self.issued.insert(auth.session,auth.valid_until);
        self.entries.insert(auth.session,Entry{auth:auth.clone(),expires,roles:[
            GrantState{nonce:signal_nonces[0],cap_hash:hashes[0],challenges:0,pending:None,observed:None},
            GrantState{nonce:signal_nonces[1],cap_hash:hashes[1],challenges:0,pending:None,observed:None}
        ]});
        Ok(grants)
    }
    fn cap<C:Crypto>(c:&C,got:&Frame,magic:&[u8;4],auth:&CurrentAuthority,state:&GrantState,tail:usize)->Result<Id>{
        let p=&got.payload;
        if p.len()!=100+tail||&p[..4]!=magic||p[4..36]!=auth.owner_hint||p[36..68]!=state.nonce{
            return Err(Fault::BadScope);
        }
        let cap=take_id(&p[68..100])?;
        if !c.compare(&c.hash(&cap),&state.cap_hash){return Err(Fault::BadScope);}
        Ok(cap)
    }
    // Cheap cap/scope and actual peer-signature precheck before the native
    // runtime performs registered identity database/cache lookups. It cannot
    // consume a capability or allocate a challenge. Revalidate in begin.
    pub fn precheck_begin<C:Crypto>(&self,c:&C,now:Instant,auth:&CurrentAuthority,
        actual_observed:SocketAddr,got:&Frame)->Result<()>{
        self.observed_endpoint(actual_observed)?;
        let role=Role::from_wire(got.role)?;let i=role.index();
        let entry=self.entries.get(&auth.session).ok_or(Fault::NoGrant)?;
        entry.live(auth,now)?;
        let state=&entry.roles[i];
        if state.observed.is_some(){return Err(Fault::Replay);}
        if state.pending.is_some(){return Err(Fault::Busy);}
        if state.challenges>=CHALLENGES_PER_ROLE{return Err(Fault::Capacity);}
        Self::cap(c,got,b"ZZTB",auth,state,0)?;
        exact_verified(c,got,&auth.native_frame(role,BEGIN,got.payload.clone()),&auth.keys[i])
    }
    pub fn begin<C:Crypto>(&mut self,c:&C,now:Instant,auth:&CurrentAuthority,conn:ConnectionToken,
        actual_observed:SocketAddr,got:&Frame)->Result<Frame>{
        // A single accepted connection cannot hold multiple role/session
        // challenges. No observed endpoint is accepted from the request.
        let observed=self.observed_endpoint(actual_observed)?;
        let role=Role::from_wire(got.role)?;let i=role.index();
        if self.entries.values().any(|e|e.roles.iter().any(|r|r.pending.as_ref().map_or(false,|p|p.conn==conn)
            ||r.observed.as_ref().map_or(false,|p|p.conn==conn))){return Err(Fault::Busy);}
        let entry=self.entries.get_mut(&auth.session).ok_or(Fault::NoGrant)?;
        entry.live(auth,now)?;let state=&mut entry.roles[i];
        if state.observed.is_some(){return Err(Fault::Replay);}
        if state.pending.is_some(){return Err(Fault::Busy);}
        if state.challenges>=CHALLENGES_PER_ROLE{return Err(Fault::Capacity);}
        let cap=Self::cap(c,got,b"ZZTB",auth,state,0)?;
        exact_verified(c,got,&auth.native_frame(role,BEGIN,got.payload.clone()),&auth.keys[i])?;
        let challenge=c.hash(&body(b"ZZTD",&[&fresh_id(c)?,&conn.0,&auth.session,&auth.attempt,&[role.wire() as u8]]));
        if !id_nonzero(&challenge){return Err(Fault::Crypto);}
        let challenge_frame=Frame{challenge:challenge.to_vec(),..auth.native_frame(role,CHALLENGE,
            body(b"ZZTC",&[&auth.owner_hint,&state.nonce,&cap,&observed.encode()]))};
        let signed=root_sign(c,challenge_frame)?;
        let expires=entry.expires.min(now.checked_add(Duration::from_millis(CHALLENGE_MAX_MS)).ok_or(Fault::Expired)?);
        state.challenges+=1;
        state.pending=Some(Pending{conn,challenge,observed,expires});
        Ok(signed)
    }
    pub fn prove<C:Crypto>(&mut self,c:&C,now:Instant,auth:&CurrentAuthority,conn:ConnectionToken,
        got:&Frame)->Result<ProofProgress>{
        let role=Role::from_wire(got.role)?;let i=role.index();
        let entry=self.entries.get_mut(&auth.session).ok_or(Fault::NoGrant)?;
        entry.live(auth,now)?;
        let other=entry.roles[1-i].observed.as_ref().map(|o|o.endpoint);
        let state=&mut entry.roles[i];
        if state.observed.is_some(){return Err(Fault::Replay);}
        let pending=state.pending.as_ref().ok_or(Fault::NoChallenge)?;
        if pending.conn!=conn{return Err(Fault::BadScope);}
        if pending.expires<=now{return Err(Fault::Expired);}
        let encoded=pending.observed.encode();
        let cap=Self::cap(c,got,b"ZZTC",auth,state,encoded.len())?;
        let expected=Frame{challenge:pending.challenge.to_vec(),..auth.native_frame(role,PROVE,
            body(b"ZZTC",&[&auth.owner_hint,&state.nonce,&cap,&encoded]))};
        exact_verified(c,got,&expected,&auth.keys[i])?;
        if other==Some(pending.observed){return Err(Fault::BadEndpoint);}
        let p=state.pending.take().ok_or(Fault::NoChallenge)?;
        state.observed=Some(Observed{conn:p.conn,challenge:p.challenge,endpoint:p.observed,ticket_taken:false,acked:false});
        // "Observed" consumes exactly one role capability. Never restore it,
        // even on disconnect. No root pair ticket before both roles proven.
        Ok(if entry.pair().is_some(){ProofProgress::PairReady}else{ProofProgress::OneObserved})
    }
    // Controller cannot receive a dial ticket until the controlled peer has
    // acknowledged its exact-source bound/listening socket. This is a signed
    // ordering barrier only, never evidence of successful TCP or app owner.
    pub fn controlled_ready_for_dial(&self,now:Instant,auth:&CurrentAuthority)->Result<bool>{
        let e=self.entries.get(&auth.session).ok_or(Fault::NoGrant)?;e.live(auth,now)?;
        Ok(e.roles[Role::Controlled.index()].observed.as_ref().map_or(false,|o|o.acked))
    }
    pub fn pair_ready(&self,now:Instant,auth:&CurrentAuthority,conn:ConnectionToken,role:Role)->Result<bool>{
        let e=self.entries.get(&auth.session).ok_or(Fault::NoGrant)?;
        e.live(auth,now)?;
        let o=e.roles[role.index()].observed.as_ref().ok_or(Fault::NotReady)?;
        if o.conn!=conn{return Err(Fault::BadScope);}
        if o.ticket_taken{return Err(Fault::Replay);}
        Ok(e.pair().is_some())
    }
    pub fn take_ticket<C:Crypto>(&mut self,c:&C,now:Instant,auth:&CurrentAuthority,conn:ConnectionToken,role:Role)->Result<Frame>{
        let i=role.index();let entry=self.entries.get_mut(&auth.session).ok_or(Fault::NoGrant)?;
        entry.live(auth,now)?;
        let pair=entry.pair_wire()?;
        let ttl=entry.expires.saturating_duration_since(now).as_millis().min(GRANT_MAX_MS as u128) as u32;
        if ttl==0{return Err(Fault::Expired);}
        let state=&mut entry.roles[i];
        let o=state.observed.as_mut().ok_or(Fault::NotReady)?;
        if o.conn!=conn{return Err(Fault::BadScope);}
        if o.ticket_taken{return Err(Fault::Replay);}
        let ticket=Frame{challenge:o.challenge.to_vec(),..auth.native_frame(role,TICKET,
            body(b"ZZTR",&[&auth.owner_hint,&state.nonce,&pair,&ttl.to_be_bytes()]))};
        let f=root_sign(c,ticket)?;o.ticket_taken=true;Ok(f)
    }
    pub fn ack<C:Crypto>(&mut self,c:&C,now:Instant,auth:&CurrentAuthority,conn:ConnectionToken,got:&Frame)->Result<AckProgress>{
        let role=Role::from_wire(got.role)?;let i=role.index();
        let e=self.entries.get_mut(&auth.session).ok_or(Fault::NoGrant)?;
        e.live(auth,now)?;let pair=e.pair_wire()?;
        let o=e.roles[i].observed.as_mut().ok_or(Fault::NotReady)?;
        if o.conn!=conn{return Err(Fault::BadScope);}
        if !o.ticket_taken{return Err(Fault::NotReady);}
        if o.acked{return Err(Fault::Replay);}
        let expected=Frame{challenge:o.challenge.to_vec(),..auth.native_frame(role,ACK,body(b"ZZTK",&[&c.hash(&pair)]))};
        exact_verified(c,got,&expected,&auth.keys[i])?;
        o.acked=true;
        if e.roles.iter().all(|r|r.observed.as_ref().map_or(false,|o|o.acked)){
            // ACK means bound candidate only; it never authorizes an app route.
            self.entries.remove(&auth.session);Ok(AckProgress::BothAcked)
        }else{Ok(AckProgress::OneAcked)}
    }
    pub fn connection_closed(&mut self,conn:ConnectionToken)->Vec<ConnectionToken>{
        // Only actual accepted-socket guard calls this. A failed pre-proof
        // handshake releases that unconsumed challenge. After valid proof,
        // peer disconnect before ACK retires the whole lot (never revive cap).
        let mut cancel=None;
        for (id,e) in self.entries.iter_mut(){
            for r in &mut e.roles{
                if r.pending.as_ref().map_or(false,|p|p.conn==conn){r.pending=None;return Vec::new();}
                if r.observed.as_ref().map_or(false,|o|o.conn==conn&&!o.acked){cancel=Some(*id);}
            }
        }
        if let Some(id)=cancel{self.cancel(&id)}else{Vec::new()}
    }
}
