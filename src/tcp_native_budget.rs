//! Native reflection admission budget; std-only, before packet parsing or DB.
//! Insert only on dedicated first-frame dispatch, after bounded first read.
use std::{collections::HashMap,net::IpAddr,sync::{Arc,Mutex},time::{Duration,Instant}};
const MAX_ACTIVE:usize=64;
const MAX_PER_IP:usize=4;
const MAX_BUCKETS:usize=4096;
const BURST:u32=8;
const REFILL:Duration=Duration::from_secs(1);
const IDLE:Duration=Duration::from_secs(60);
#[derive(Debug,PartialEq,Eq)]pub enum Reject{Capacity,PeerBusy,Rate,Unavailable}
#[derive(Clone,Copy,Eq,PartialEq,Hash)]enum Source{V4([u8;4]),V6([u8;8])}
fn source(ip:IpAddr)->Source{match ip{
 IpAddr::V4(v)=>Source::V4(v.octets()),
 IpAddr::V6(v)=>if let Some(v4)=v.to_ipv4_mapped(){Source::V4(v4.octets())}else{let b=v.octets();Source::V6([b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7]])}
}}
struct Bucket{active:usize,tokens:u32,last:Instant,seen:Instant}
#[derive(Default)]struct State{total:usize,buckets:HashMap<Source,Bucket>}
#[derive(Clone)]pub struct Admission{state:Arc<Mutex<State>>,max_active:usize}
impl Default for Admission{fn default()->Self{Self::with_limit(MAX_ACTIVE)}}
pub struct Permit{state:Arc<Mutex<State>>,source:Source}
impl Admission{
 pub fn with_limit(limit:usize)->Self{Self{state:Arc::new(Mutex::new(State::default())),max_active:limit.clamp(1,MAX_ACTIVE)}}
 pub fn acquire(&self,ip:IpAddr,now:Instant)->Result<Permit,Reject>{
  let key=source(ip);let mut s=self.state.lock().map_err(|_|Reject::Unavailable)?;
  // Never evict active buckets or recent rate history, even at capacity.
  s.buckets.retain(|_,b|b.active!=0||now.saturating_duration_since(b.seen)<IDLE);
  if s.total>=self.max_active||(!s.buckets.contains_key(&key)&&s.buckets.len()>=MAX_BUCKETS){return Err(Reject::Capacity);}
  let b=s.buckets.entry(key).or_insert(Bucket{active:0,tokens:BURST,last:now,seen:now});
  let elapsed=now.saturating_duration_since(b.last);
  let add=(elapsed.as_secs()).min(BURST as u64)as u32;
  if add>0{b.tokens=b.tokens.saturating_add(add).min(BURST);b.last=if elapsed.as_secs()>=BURST as u64{now}else{b.last+REFILL*add};}
  b.seen=now.max(b.seen);
  if b.active>=MAX_PER_IP{return Err(Reject::PeerBusy);}
  if b.tokens==0{return Err(Reject::Rate);}
  b.tokens-=1;b.active+=1;s.total+=1;
  Ok(Permit{state:self.state.clone(),source:key})
 }
}
impl Drop for Permit{fn drop(&mut self){if let Ok(mut s)=self.state.lock(){if let Some(b)=s.buckets.get_mut(&self.source){if b.active>0{b.active-=1;s.total-=1;}}}}}
#[cfg(test)]mod tests{
 use super::*;use std::net::{Ipv4Addr,Ipv6Addr};
 fn ip(n:u16)->IpAddr{IpAddr::V4(Ipv4Addr::new(127,10,(n>>8)as u8,n as u8))}
 #[test]fn same_ip_cap_and_drop(){let a=Admission::default();let t=Instant::now();let mut p=vec![];for _ in 0..4{p.push(a.acquire(ip(1),t).unwrap());}assert!(matches!(a.acquire(ip(1),t),Err(Reject::PeerBusy)));let q=a.acquire(ip(2),t).unwrap();p.pop();assert!(a.acquire(ip(1),t).is_ok());drop(q);}
 #[test]fn burst_refill_no_refund(){let a=Admission::default();let t=Instant::now();for _ in 0..8{drop(a.acquire(ip(2),t).unwrap());}assert!(matches!(a.acquire(ip(2),t),Err(Reject::Rate)));assert!(matches!(a.acquire(ip(2),t+Duration::from_millis(999)),Err(Reject::Rate)));drop(a.acquire(ip(2),t+REFILL).unwrap());assert!(matches!(a.acquire(ip(2),t+REFILL),Err(Reject::Rate)));}
 #[test]fn ipv4_mapped_and_v6_prefix_share(){let a=Admission::default();let t=Instant::now();let mut p=vec![];for _ in 0..4{p.push(a.acquire(ip(1),t).unwrap());}let mapped=IpAddr::V6(Ipv4Addr::new(127,10,0,1).to_ipv6_mapped());assert!(matches!(a.acquire(mapped,t),Err(Reject::PeerBusy)));for n in 1..=4{p.push(a.acquire(IpAddr::V6(Ipv6Addr::new(0xfd00,1,2,3,0,0,0,n)),t).unwrap());}assert!(matches!(a.acquire(IpAddr::V6(Ipv6Addr::new(0xfd00,1,2,3,4,5,6,7)),t),Err(Reject::PeerBusy)));}
 #[test]fn open_native_cap(){let a=Admission::with_limit(16);let t=Instant::now();let mut p=vec![];for n in 0..16{p.push(a.acquire(ip(n),t).unwrap());}assert!(matches!(a.acquire(ip(90),t),Err(Reject::Capacity)));p.pop();assert!(a.acquire(ip(90),t).is_ok());}
 #[test]fn global_cap_and_recovery(){let a=Admission::default();let t=Instant::now();let mut p=vec![];for n in 0..MAX_ACTIVE as u16{p.push(a.acquire(ip(n),t).unwrap());}assert!(matches!(a.acquire(ip(90),t),Err(Reject::Capacity)));p.pop();assert!(a.acquire(ip(90),t).is_ok());}
 #[test]fn bounded_recent_table_no_eviction(){let a=Admission::default();let t=Instant::now();for n in 0..MAX_BUCKETS as u16{drop(a.acquire(ip(n),t).unwrap());}assert!(matches!(a.acquire(ip(5000),t),Err(Reject::Capacity)));assert!(a.acquire(ip(5000),t+IDLE).is_ok());}
 #[test]fn concurrent_exact_cap(){let a=Admission::default();let t=Instant::now();let handles=(0..16).map(|_|{let a=a.clone();std::thread::spawn(move||a.acquire(ip(1),t))}).collect::<Vec<_>>();let held=handles.into_iter().filter_map(|h|h.join().unwrap().ok()).collect::<Vec<_>>();assert_eq!(held.len(),MAX_PER_IP);}
}
