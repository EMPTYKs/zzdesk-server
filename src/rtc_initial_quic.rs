//! Separate signed initial QUIC signaling purpose. This module validates
//! wire shapes only; the parent ledger authenticates all identities, session
//! roles, sequence numbers, deadlines and current registered device keys.
use std::net::IpAddr;

pub(super) const CAP: u64 = 8;
pub(super) const OPEN_MAGIC: &[u8;4] = b"ZZQI";
const HELLO_MAGIC:&[u8;4]=b"ZZQH";
const CANDIDATE_MAGIC:&[u8;4]=b"ZZQC";
const END:&[u8;4]=b"ZZQE";
const READY:&[u8;4]=b"ZZQR";
pub(super) const MAX_CANDIDATES:usize=16;

pub(super) fn purpose(payload:&[u8])->bool{payload.starts_with(OPEN_MAGIC)}
pub(super) fn duration(payload:&[u8])->Option<u32>{
    if payload.len()!=8||!purpose(payload){return None;}
    let value=u32::from_be_bytes(payload[4..8].try_into().ok()?);
    (10_000..=30_000).contains(&value).then_some(value)
}
fn field<'a>(wire:&mut &'a [u8],min:usize,max:usize)->Option<&'a [u8]>{
    let len=u16::from_be_bytes(wire.get(..2)?.try_into().ok()?) as usize;
    if len<min||len>max{return None;}
    let value=wire.get(2..2+len)?;
    *wire=wire.get(2+len..)?;
    Some(value)
}
fn ice_credential(value:&[u8])->bool{
    value.iter().all(|c|c.is_ascii_alphanumeric()||b"+/-_".contains(c))
}
pub(super) fn hello(wire:&[u8],role:u8)->bool{
    if wire.get(..4)!=Some(HELLO_MAGIC.as_slice())||wire.get(4)!=Some(&role){return false;}
    let mut tail=&wire[5..];
    let Some(ufrag)=field(&mut tail,4,128) else{return false;};
    let Some(pwd)=field(&mut tail,22,256) else{return false;};
    let Some(cert)=field(&mut tail,32,4096) else{return false;};
    tail.is_empty()&&ice_credential(ufrag)&&ice_credential(pwd)&&cert.first()==Some(&0x30)
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum IceKind{Candidate,End,Ready}
fn public_ip(ip:IpAddr)->bool{
    // Explicit loopback-only fixture is compiled into test binaries only.
    // Production keeps the exact public-only policy with no env override.
    #[cfg(test)]
    if ip.is_loopback()&&std::env::var("ZZDESK_QA_INITIAL_LOOPBACK").as_deref()==Ok("1"){return true;}
    match ip {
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
pub(super) fn ice(wire:&[u8])->Option<IceKind>{
    if wire==END{return Some(IceKind::End);}
    if wire==READY{return Some(IceKind::Ready);}
    if wire.len()>516||!wire.starts_with(CANDIDATE_MAGIC){return None;}
    let txt=std::str::from_utf8(&wire[4..]).ok()?;
    if !txt.bytes().all(|c|c==b' '||c.is_ascii_graphic()){return None;}
    let t:Vec<_>=txt.split_ascii_whitespace().collect();
    if t.len()<8||t.len()>20||t[0].len()>64||t[1]!="1"||!t[2].eq_ignore_ascii_case("udp")
        ||t[3].parse::<u32>().ok()?==0||t[5].parse::<u16>().ok()?<1024
        ||t[6]!="typ"||!matches!(t[7],"host"|"srflx"|"prflx")||!public_ip(t[4].parse().ok()?){
        return None;
    }
    // Only recognized related-address/component extensions are accepted.
    // The client additionally parses the candidate and revalidates its public
    // endpoint before sending any UDP. Related address is never a target.
    let tail=&t[8..];
    if tail.len()%2!=0{return None;}
    for pair in tail.chunks_exact(2){
        match pair[0]{
            "raddr" => {pair[1].parse::<IpAddr>().ok()?;},
            "rport" => {pair[1].parse::<u16>().ok()?;},
            "generation"|"network-id"|"network-cost" => {pair[1].parse::<u32>().ok()?;},
            _=>return None,
        }
    }
    Some(IceKind::Candidate)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn purpose_hello_and_trickle_are_strict(){
        assert_eq!(duration(b"ZZQI\0\0\x27\x10"),Some(10_000));
        assert!(duration(b"ZZQI\0\0\0\0").is_none());
        assert!(duration(b"ZZQI\0\0\x27\x10x").is_none());
        let mut h=b"ZZQH\x01".to_vec();
        for f in [b"abcd".as_slice(),b"abcdefghijklmnopqrstuv".as_slice(),&[0x30;32]]{
            h.extend((f.len() as u16).to_be_bytes());h.extend(f);
        }
        assert!(hello(&h,1));assert!(!hello(&h,2));h.push(0);assert!(!hello(&h,1));
        assert_eq!(ice(b"ZZQCabc 1 udp 100 93.184.216.34 32000 typ srflx raddr 10.0.0.1 rport 40000"),Some(IceKind::Candidate));
        assert!(ice(b"ZZQCabc 1 udp 100 192.168.1.1 32000 typ host").is_none());
        assert!(ice(b"ZZQCabc 1 udp 100 192.0.2.1 32000 typ host").is_none());
        assert!(ice(b"ZZQCabc 1 tcp 100 93.184.216.34 32000 typ host").is_none());
        for ip in ["192.0.0.9","192.88.99.1","100.64.0.1","2001::1","2001:1ff::1","2002::1","2001:db8::1","3fff::1"] {
            let candidate=format!("ZZQCabc 1 udp 100 {ip} 32000 typ host");
            assert!(ice(candidate.as_bytes()).is_none(),"special-scope address must not enter initial lease");
        }
        assert!(ice(b"ZZQCabc 1 udp 100 2606:4700::1111 53 typ host").is_none());
        assert_eq!(ice(END),Some(IceKind::End));assert_eq!(ice(READY),Some(IceKind::Ready));
    }
}
