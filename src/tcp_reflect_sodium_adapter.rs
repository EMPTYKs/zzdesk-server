//! Proposed server adapter (requires applying native_reflection_proto.patch,
//! regenerating protobuf, and integrating into live WSS/HBBS).
//! NOT compiled in standalone test; production dependency names copied from
//! rtc_control.rs, hbb_common generated protobuf and sodiumoxide0.2.7.
//! This module has no network IO and does not implement Hub routing/cancellation.

use super::tcp_reflect_ledger::{Crypto,Fault,Frame,Id,Signature,NATIVE_MAX_WIRE,NATIVE_UNION_FIELD,single_control_payload};
use hbb_common::{
    protobuf::Message as _,
    rendezvous_proto::{rendezvous_message,RendezvousMessage,RtcControl},
};
use sodiumoxide::{crypto::{hash::sha256,sign},randombytes,utils};
type Result<T>=std::result::Result<T,Fault>;

pub(super) struct SodiumCrypto{
    root:sign::SecretKey,
    root_pk:Id,
}
impl SodiumCrypto{
    pub(super) fn new(root:sign::SecretKey)->Self{
        let root_pk=root.public_key().0;
        Self{root,root_pk}
    }
}
impl Crypto for SodiumCrypto {
    fn root_pk(&self)->Id{self.root_pk}
    fn sign_root(&self,data:&[u8])->Result<Signature>{
        Ok(sign::sign_detached(data,&self.root).to_bytes())
    }
    fn verify(&self,pk:&Id,data:&[u8],signature:&Signature)->bool{
        let Some(key)=sign::PublicKey::from_slice(pk) else{return false;};
        let Ok(sig)=sign::Signature::from_bytes(signature) else{return false;};
        sign::verify_detached(&sig,data,&key)
    }
    fn hash(&self,data:&[u8])->Id{sha256::hash(data).0}
    fn compare(&self,a:&Id,b:&Id)->bool{utils::memcmp(a,b)}
    fn random(&self)->Result<Id>{
        randombytes::randombytes(32).try_into().map_err(|_|Fault::Crypto)
    }
}

// Existing generated RtcControl supports Bytes and strings; unknown fields
// are not interpreted in this isolated purpose. Require V1 exact canonical
// known-field semantics, bounded serialized record before new wire effects.
pub(super) fn from_rtc(m:&RtcControl)->Result<Frame>{
    let sizes=[m.peer_id.len(),m.target_id.len(),m.nonce.len(),m.channel.len(),
        m.challenge.len(),m.session.len(),m.payload.len(),m.signature.len(),m.peer_pk.len(),
        m.reason.len(),m.other_channel.len(),m.signed_id_pk.len()];
    let total=sizes.into_iter().try_fold(0usize,usize::checked_add).ok_or(Fault::BadFrame)?;
    if total>NATIVE_MAX_WIRE{return Err(Fault::BadFrame);}
    let f=Frame{version:m.version,kind:m.kind,peer_id:m.peer_id.clone(),target_id:m.target_id.clone(),
        nonce:m.nonce.to_vec(),channel:m.channel.to_vec(),challenge:m.challenge.to_vec(),session:m.session.to_vec(),
        role:m.role,seq:m.seq,payload:m.payload.to_vec(),signature:m.signature.to_vec(),peer_pk:m.peer_pk.to_vec(),
        capabilities:m.capabilities,reason:m.reason.clone(),other_channel:m.other_channel.to_vec(),
        signed_id_pk:m.signed_id_pk.to_vec()};
    f.canonical()?;
    Ok(f)
}
pub(super) fn to_rtc(f:Frame)->Result<RtcControl>{
    f.canonical()?;
    Ok(RtcControl{version:f.version,kind:f.kind,peer_id:f.peer_id,target_id:f.target_id,
        nonce:f.nonce.into(),channel:f.channel.into(),challenge:f.challenge.into(),session:f.session.into(),
        role:f.role,seq:f.seq,payload:f.payload.into(),signature:f.signature.into(),peer_pk:f.peer_pk.into(),
        capabilities:f.capabilities,reason:f.reason,other_channel:f.other_channel.into(),
        signed_id_pk:f.signed_id_pk.into(),..Default::default()})
}

// Add this only to existing native ByteCodec receive branch. WSS continues
// to require rtc_control (field30), never this field31. Parent must gate purpose,
// grant and trusted registered identity state before taking ANY effect.
// Do not call on WebSocket ingress or substitute proxy source for accepted tuple.
pub(super) fn decode_native(raw:&[u8],ws:bool)->Result<Frame>{
    if ws||raw.is_empty()||raw.len()>NATIVE_MAX_WIRE{return Err(Fault::BadFrame);}
    single_control_payload(raw,NATIVE_UNION_FIELD)?;
    let env=RendezvousMessage::parse_from_bytes(raw).map_err(|_|Fault::BadFrame)?;
    match env.union{
        Some(rendezvous_message::Union::TcpReflect(m))=> {
            let f=from_rtc(&m)?;
            if f.version!=1||!matches!(f.kind,14|16|18){return Err(Fault::BadFrame);}
            Ok(f)
        },
        _=>Err(Fault::BadFrame),
    }
}
pub(super) fn encode_native(f:Frame)->Result<Vec<u8>>{
    if f.version!=1||!matches!(f.kind,15|17){return Err(Fault::BadFrame);}
    let mut env=RendezvousMessage::new();
    env.set_tcp_reflect(to_rtc(f)?);
    let b=env.write_to_bytes().map_err(|_|Fault::BadFrame)?;
    single_control_payload(&b,NATIVE_UNION_FIELD)?;Ok(b)
}
