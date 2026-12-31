//! Real native accepted TCP and existing Hub/WebSocket fixture; loopback ONLY.
//! Separate from production WSS reverse-proxy TLS and independent app KX.
use super::*;
use hbb_common::{bytes_codec::BytesCodec,tokio_util::codec::Framed};
use super::super::tcp_reflect_ledger as core;
use super::super::{RendezvousServer,Inner};
use sodiumoxide::crypto::hash::sha256;
type Native=Framed<TcpStream,BytesCodec>;
fn qa_pair(a:&str,ap:&sign::PublicKey,b:&str,bp:&sign::PublicKey)->serde_json::Value{
    let hex=|pk:&sign::PublicKey|pk.0.iter().map(|b|format!("{b:02x}")).collect::<String>();
    serde_json::json!({"controller":{"id":a,"pk":hex(ap)},"controlled":{"id":b,"pk":hex(bp)}})
}

async fn encode_native_peer(m:&RtcControl)->Vec<u8>{
    let mut envelope=RendezvousMessage::new();envelope.set_tcp_reflect(m.clone());
    envelope.write_to_bytes().unwrap()
}
async fn native_write(sock:&mut Native,m:&RtcControl){
    sock.send(Bytes::from(encode_native_peer(m).await)).await.unwrap();
}
async fn native_read(sock:&mut Native)->RtcControl{
    let data=timeout(Duration::from_secs(3),sock.next()).await.unwrap().unwrap().unwrap();
    core::single_control_payload(&data,31).unwrap();
    let env=RendezvousMessage::parse_from_bytes(&data).unwrap();assert!(env.has_tcp_reflect());
    env.tcp_reflect().clone()
}
fn signals(base:&RtcControl,side:u32,id:&str,target:&str,kind:u32,nonce:Bytes,body:Vec<u8>)->RtcControl{
    RtcControl{version:VERSION,kind,role:side,peer_id:id.into(),target_id:target.into(),channel:base.channel.clone(),
       other_channel:base.other_channel.clone(),session:base.session.clone(),nonce,payload:body.into(),..Default::default()}
}
#[tokio::test]
async fn native_tcp_reflection_real_hub_signed_two_party_ticket_loopback(){
    sodiumoxide::init().unwrap();
    let capture=diag::Capture::start();
    let tmp=tempfile::tempdir().unwrap();let db=tmp.path().join("tcp-reflect.sqlite");
    let mut pm=PeerMap::isolated_test_map(db.to_str().unwrap()).await.unwrap();
    let(ap,ask)=sign::gen_keypair();let(bp,bsk)=sign::gen_keypair();let(root,root_sk)=sign::gen_keypair();
    let aid="qa-tcp-controller";let bid="qa-tcp-controlled";let cid="qa-tcp-controller-two";let did="qa-tcp-controlled-two";
    let (cp,_csk)=sign::gen_keypair();let(dp,dsk)=sign::gen_keypair();let(wrong_cp,_)=sign::gen_keypair();
    for(id,pk,n)in[(aid,ap,1u8),(bid,bp,2u8),(cid,wrong_cp,3u8),(did,dp,4u8)]{
        let peer=pm.get_or(id).await;
        assert_eq!(pm.update_pk(id.into(),peer,"127.0.0.1:42111".parse().unwrap(),
            vec![n;16].into(),pk.0.to_vec().into(),"127.0.0.1".into()).await,
            hbb_common::rendezvous_proto::register_pk_response::Result::OK);
    }
    let allowed=serde_json::json!([qa_pair(aid,&ap,bid,&bp),qa_pair(cid,&cp,did,&dp)]).to_string();
    let runtime=Arc::new(TcpReflectRuntime::new_scoped_local_fixture(pm.clone(),root_sk.clone(),&allowed).unwrap());
    let (tx,_rx)=mpsc::unbounded_channel();
    let rs=RendezvousServer{tcp_punch:Default::default(),tcp_reflect:Some(runtime.clone()),pm:pm.clone(),tx,
      relay_servers:Default::default(),relay_servers0:Default::default(),rendezvous_servers:Default::default(),
      inner:Arc::new(Inner{serial:0,version:String::new(),software_url:String::new(),mask:None,local_ip:"127.0.0.1".into(),sk:Some(root_sk.clone())})};
    let hub=Arc::new(Hub{pm,sk:root_sk,ledger:Mutex::new(Ledger{tcp_runtime:Some(runtime.clone()),..Default::default()}),enrollment_enabled:false,enrollment_budget:Mutex::new(EnrollmentBudget::default())});
    let ws_listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr=ws_listener.local_addr().unwrap();
    let h=hub.clone();
    let ws_accept=tokio::spawn(async move{
        for _ in 0..10{
            let(sock,addr)=ws_listener.accept().await.unwrap();assert!(addr.ip().is_loopback());
            let h=h.clone();tokio::spawn(async move{let _=h.serve(sock).await;});
        }
    });
    let join=|id:&'static str,role,sk:sign::SecretKey,caps:u64|async move{
        let sock=TcpStream::connect(ws_addr).await.unwrap();
        let(mut ws,_)=tokio_tungstenite::client_async(format!("ws://{ws_addr}/ws/rtc"),sock).await.unwrap();
        send_control(&mut ws,RtcControl{version:VERSION,kind:HELLO,role,peer_id:id.into(),nonce:random_id(),capabilities:caps,..Default::default()}).await.unwrap();
        let challenge=read_control(&mut ws).await.unwrap();assert_eq!(challenge.kind,CHALLENGE);assert!(verify(&challenge,&root));
        assert_eq!(challenge.capabilities,CAP|caps);
        let prove=signed(RtcControl{kind:PROVE,..challenge},&sk);send_control(&mut ws,prove.clone()).await.unwrap();
        let ready=read_control(&mut ws).await.unwrap();assert_eq!(ready.kind,READY);assert!(verify(&ready,&root));
        (ws,prove.channel)
    };
    for (id,role) in [(bid,CONTROLLER),("unknown-qa-device",CONTROLLER),(cid,CONTROLLER)]{
        let sock=TcpStream::connect(ws_addr).await.unwrap();
        let(mut ws,_)=tokio_tungstenite::client_async(format!("ws://{ws_addr}/ws/rtc"),sock).await.unwrap();
        send_control(&mut ws,RtcControl{version:VERSION,kind:HELLO,role,peer_id:id.into(),nonce:random_id(),capabilities:CAP_DURATION|CAP_TCP_REFLECT,..Default::default()}).await.unwrap();
        assert!(timeout(Duration::from_secs(2),read_control(&mut ws)).await.unwrap().is_err());
    }
    // A real canonical ID with another peer's signing key is also rejected.
    // No authenticated diagnostic record can be associated before key proof.
    let sock=TcpStream::connect(ws_addr).await.unwrap();
    let(mut bad_ws,_)=tokio_tungstenite::client_async(format!("ws://{ws_addr}/ws/rtc"),sock).await.unwrap();
    send_control(&mut bad_ws,RtcControl{version:VERSION,kind:HELLO,role:CONTROLLER,peer_id:aid.into(),nonce:random_id(),capabilities:CAP_DURATION|CAP_TCP_REFLECT,..Default::default()}).await.unwrap();
    let bad_challenge=read_control(&mut bad_ws).await.unwrap();assert_eq!(bad_challenge.kind,CHALLENGE);
    send_control(&mut bad_ws,signed(RtcControl{kind:PROVE,..bad_challenge},&bsk)).await.unwrap();
    assert!(timeout(Duration::from_secs(2),read_control(&mut bad_ws)).await.unwrap().is_err());
    assert!(hub.ledger.lock().await.channels.is_empty());
    assert!(capture.snapshot().iter().all(|line|!line.contains(" trace=")));
    // Both directed roles are allowed individually, but their cross-pair OPEN is not.
    let(mut cross_b,_)=join(did,CONTROLLED,dsk.clone(),CAP_DURATION|CAP_TCP_REFLECT).await;
    let(mut cross_a,cross_ch)=join(aid,CONTROLLER,ask.clone(),CAP_DURATION|CAP_TCP_REFLECT).await;
    let payload=OpenPurpose{requested_ms:10_000,owner_hint:[88;32]}.encode();
    send_control(&mut cross_a,signed(RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,peer_id:aid.into(),target_id:did.into(),channel:cross_ch,nonce:random_id(),payload:payload.into(),..Default::default()},&ask)).await.unwrap();
    let denied=read_control(&mut cross_a).await.unwrap();assert_eq!(denied.kind,ERROR);assert!(verify(&denied,&root));
    assert!(timeout(Duration::from_millis(100),read_control(&mut cross_b)).await.is_err());
    assert!(hub.ledger.lock().await.sessions.is_empty());
    cross_b.close(None).await.unwrap();
    let(mut old_b,_)=join(bid,CONTROLLED,bsk.clone(),CAP_DURATION).await;
    let(mut old_a,old_ac)=join(aid,CONTROLLER,ask.clone(),CAP_DURATION).await;
    send_control(&mut old_a,signed(RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,peer_id:aid.into(),target_id:bid.into(),channel:old_ac,nonce:random_id(),..Default::default()},&ask)).await.unwrap();
    let old_ai=read_control(&mut old_a).await.unwrap();let old_bi=read_control(&mut old_b).await.unwrap();assert_eq!(old_ai.session,old_bi.session);
    let(mut b,bc)=join(bid,CONTROLLED,bsk.clone(),CAP_DURATION|CAP_TCP_REFLECT).await;
    let(mut a,ac)=join(aid,CONTROLLER,ask.clone(),CAP_DURATION|CAP_TCP_REFLECT).await;
    let owner:[u8;32]=[90;32];
    let attempt=random_id();
    let purpose=OpenPurpose{requested_ms:10_000,owner_hint:owner}.encode();
    send_control(&mut a,signed(RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,peer_id:aid.into(),target_id:bid.into(),channel:ac,nonce:attempt.clone(),payload:purpose.into(),..Default::default()},&ask)).await.unwrap();
    let ai=read_control(&mut a).await.unwrap();let bi=read_control(&mut b).await.unwrap();
    assert_eq!(ai.kind,INVITE);assert_eq!(ai.session,bi.session);assert_eq!(ai.other_channel,bc);
    assert!(verify(&ai,&root));assert!(verify(&bi,&root));assert_ne!(old_ai.session,ai.session);
    assert_eq!(hub.ledger.lock().await.sessions.len(),2);
    let diagnostic_id=hub.ledger.lock().await.sessions.get(&ai.session).unwrap().diag.to_string();
    // 68-byte role magic + independent nonce + authenticated SHA256 certificate pin.
    // Synthetic independent DER *hashes* only, no TLS in this test.
    let mut offer=b"ZZTO".to_vec();offer.extend_from_slice(&[3;32]);offer.extend_from_slice(&[5;32]);
    let offer=signed(signals(&ai,CONTROLLER,aid,bid,OFFER,Bytes::new(),offer),&ask);
    send_control(&mut a,offer.clone()).await.unwrap();
    assert_eq!(read_control(&mut b).await.unwrap(),offer);
    let mut answer=b"ZZTA".to_vec();answer.extend_from_slice(&[4;32]);answer.extend_from_slice(&[6;32]);
    let answer=signed(signals(&bi,CONTROLLED,bid,aid,ANSWER,Bytes::new(),answer),&bsk);
    send_control(&mut b,answer.clone()).await.unwrap();
    assert_eq!(read_control(&mut a).await.unwrap(),answer);
    let ga=read_control(&mut a).await.unwrap();let gb=read_control(&mut b).await.unwrap();
    for g in [&ga,&gb]{assert_eq!(g.kind,core::GRANT);assert!(verify(g,&root));assert_eq!(&g.payload[..4],b"ZZTG");assert_eq!(&g.payload[4..36],&owner);}
    let native_listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr=native_listener.local_addr().unwrap();
    let native_rs=rs.clone();
    let native_accept=tokio::spawn(async move{
        let mut tasks=Vec::new();
        for i in 0..7{
            let(sock,actual)=native_listener.accept().await.unwrap();assert!(actual.ip().is_loopback());
            let mut rs=native_rs.clone();
            if i==0 {rs.tcp_reflect=None;} // default-OFF old branch, same exact route.
            tasks.push(tokio::spawn(async move{rs.handle_listener_inner(sock,actual,"",false).await}));
        }
        let mut ok=0;let mut bad=0;for t in tasks{if t.await.unwrap().is_ok(){ok+=1}else{bad+=1}}
        (ok,bad)
    });
    // Existing native NAT request stays compatible default OFF and ON.
    for _ in 0..2 {
        let raw=TcpStream::connect(addr).await.unwrap();let local=raw.local_addr().unwrap();
        let mut framed=Framed::new(raw,BytesCodec::new());
        let mut env=RendezvousMessage::new();env.set_test_nat_request(Default::default());
        framed.send(env.write_to_bytes().unwrap().into()).await.unwrap();
        let resp=timeout(Duration::from_secs(2),framed.next()).await.unwrap().unwrap().unwrap();
        let resp=RendezvousMessage::parse_from_bytes(&resp).unwrap();
        assert!(resp.has_test_nat_response());assert_eq!(resp.test_nat_response().port,local.port() as i32);
        drop(framed);
    }
    // Real malformed mixed union must fail at envelope gate and not consume grant.
    let mut invalid=Framed::new(TcpStream::connect(addr).await.unwrap(),BytesCodec::new());
    let mut bbody=b"ZZTB".to_vec();bbody.extend_from_slice(&ga.payload[4..100]);
    let ba=signed(signals(&ai,CONTROLLER,aid,bid,core::BEGIN,attempt.clone(),bbody),&ask);
    let mut mixed=encode_native_peer(&ba).await;mixed.extend_from_slice(&[0xf2,1,1,0]);
    invalid.send(Bytes::from(mixed)).await.unwrap();
    assert!(timeout(Duration::from_secs(2),invalid.next()).await.unwrap().is_none());
    // A valid session/capability wrapped in the wrong role's signature
    // cannot cause a per-session NativeBegin log, consume a grant, or reach
    // the observed source challenge. The subsequent genuine pair succeeds.
    let mut forged=Framed::new(TcpStream::connect(addr).await.unwrap(),BytesCodec::new());
    native_write(&mut forged,&signed(ba.clone(),&bsk)).await;
    assert!(timeout(Duration::from_secs(2),forged.next()).await.unwrap().is_none());
    assert!(!capture.snapshot().iter().any(|line|line.contains(&diagnostic_id)&&line.contains("stage=NativeBegin")));
    // A valid already-authorized BEGIN may be traced, but a forged PROVE
    // remains rejected and cannot consume the observed-source capability.
    let mut invalid_prove=Framed::new(TcpStream::connect(addr).await.unwrap(),BytesCodec::new());
    native_write(&mut invalid_prove,&ba).await;
    let bad_native_challenge=native_read(&mut invalid_prove).await;
    assert_eq!(bad_native_challenge.kind,core::CHALLENGE);
    native_write(&mut invalid_prove,&signed(RtcControl{kind:core::PROVE,signature:Bytes::new(),..bad_native_challenge},&bsk)).await;
    assert!(timeout(Duration::from_secs(2),invalid_prove.next()).await.unwrap().is_none());
    assert!(capture.snapshot().iter().any(|line|line.contains(&diagnostic_id)&&line.contains("stage=NativeRejected")&&line.contains("reason=Authentication")&&line.contains("last_stage=ObservedChallenge")));
    let round=|role,id:&'static str,target:&'static str,invite:RtcControl,grant:RtcControl,sk:sign::SecretKey,attempt:Bytes|async move{
        let raw=TcpStream::connect(addr).await.unwrap();let local=raw.local_addr().unwrap();let mut sock=Framed::new(raw,BytesCodec::new());
        let mut begin=b"ZZTB".to_vec();begin.extend_from_slice(&grant.payload[4..100]);
        native_write(&mut sock,&signed(signals(&invite,role,id,target,core::BEGIN,attempt.clone(),begin),&sk)).await;
        let challenge=native_read(&mut sock).await;assert_eq!(challenge.kind,core::CHALLENGE);assert!(verify(&challenge,&root));
        assert_eq!(&challenge.payload[100..103],&[4,127,0]);assert_eq!(&challenge.payload[105..107],&local.port().to_be_bytes());
        let proof=signed(RtcControl{kind:core::PROVE,signature:Bytes::new(),..challenge},&sk);
        native_write(&mut sock,&proof).await;
        let ticket=native_read(&mut sock).await;assert_eq!(ticket.kind,core::TICKET);assert!(verify(&ticket,&root));
        assert_eq!(&ticket.payload[..4],b"ZZTR");
        let pair=ticket.payload[68..ticket.payload.len()-4].to_vec();assert_eq!(pair.len(),14);
        let mut ack=b"ZZTK".to_vec();ack.extend_from_slice(&sha256::hash(&pair).0);
        let ack=signed(RtcControl{challenge:ticket.challenge.clone(),..signals(&invite,role,id,target,core::ACK,attempt,ack)},&sk);
        native_write(&mut sock,&ack).await;
        // Native handler closes after verified ACK; it does not authorize app route.
        let _=timeout(Duration::from_secs(2),sock.next()).await.unwrap();
        (local,pair)
    };
    let((al,apair),(bl,bpair))=tokio::join!(round(CONTROLLER,aid,bid,ai.clone(),ga,ask.clone(),attempt.clone()),round(CONTROLLED,bid,aid,bi.clone(),gb,bsk.clone(),attempt.clone()));
    assert_eq!(apair,bpair);
    assert_eq!(&apair[5..7],&al.port().to_be_bytes());assert_eq!(&apair[12..14],&bl.port().to_be_bytes());
    assert_ne!(al,bl);
    assert_eq!(native_accept.await.unwrap(),(4,3));assert!(hub.ledger.lock().await.sessions.contains_key(&old_ai.session));
    // Close only new purpose; old independent signaling still retained.
    let close=signed(RtcControl{seq:1,..signals(&ai,CONTROLLER,aid,bid,CLOSE,Bytes::new(),vec![])},&ask);
    send_control(&mut a,close).await.unwrap();assert_eq!(read_control(&mut b).await.unwrap().kind,CLOSE);
    assert!(hub.ledger.lock().await.sessions.contains_key(&old_ai.session));assert!(!hub.ledger.lock().await.sessions.contains_key(&ai.session));
    a.close(None).await.unwrap();b.close(None).await.unwrap();old_a.close(None).await.unwrap();old_b.close(None).await.unwrap();
    ws_accept.await.unwrap();
    let lines=capture.snapshot();
    let trace_lines:Vec<_>=lines.iter().filter(|line|line.contains(&format!("trace={diagnostic_id} "))).collect();
    let stages=[("Scheduled",1),("OfferForwarded",1),("AnswerForwarded",1),("GrantIssued",1),
        ("NativeBegin",3),("ObservedChallenge",3),("NativeRejected",1),("SourceVerified",2),("PairObserved",1),
        ("TicketSent",2),("ReflectorAck",2),("NativeFinished",2),("CoordinationClosed",1)];
    for (stage,count) in stages {
        assert_eq!(trace_lines.iter().filter(|line|line.contains(&format!("stage={stage} "))).count(),count,"missing/duplicate stage {stage}");
    }
    assert!(trace_lines.iter().any(|line|line.contains("stage=Scheduled")&&line.contains("controller_trace=")&&line.contains("controlled_trace=")));
    assert!(trace_lines.iter().all(|line|line.contains("data_route_confirmed=false")));
    let wire_hex=|bytes:&[u8]|bytes.iter().map(|b|format!("{b:02x}")).collect::<String>();
    let protected=[wire_hex(&owner),wire_hex(&attempt[..]),wire_hex(&ai.session[..]),wire_hex(&ai.channel[..]),wire_hex(&bi.channel[..])];
    for line in &lines{
        for id in [aid,bid,cid,did,"unknown-qa-device","127.0.0.1"]{assert!(!line.contains(id));}
        for secret in &protected{assert!(!line.contains(secret));}
    }
    // Sanitized, actual INFO messages emitted by the real Hub/native fixture.
    for line in trace_lines{println!("{line}");}
}


// Explicit opt-in two-process fixture: actual Hub + native server, ephemeral
// DB and keys, loopback only. TLS termination is the client fixture's local
// pinned reverse proxy. No production config/keys loaded.
#[tokio::test]
#[ignore="requires isolated paired actual client fixture"]
async fn native_tcp_reflection_live_client_fixture(){
    sodiumoxide::init().unwrap();
    let dir=std::path::PathBuf::from(std::env::var("ZZLINK_TCP_E2E_DIR").expect("fixture dir"));
    assert!(dir.is_absolute()&&dir.is_dir()&&dir.to_string_lossy().contains("zzlink-tcp-direct-20261230"));
    let tmp=tempfile::tempdir_in(&dir).unwrap();let db=tmp.path().join("tcp-reflect.sqlite");
    let mut pm=PeerMap::isolated_test_map(db.to_str().unwrap()).await.unwrap();
    let multi=std::env::var("ZZLINK_TCP_E2E_CASE").unwrap_or_else(|_|"single".into());assert!(matches!(multi.as_str(),"single"|"same"|"different"|"enroll"));
    let(ap,ask)=sign::gen_keypair();let(bp,bsk)=sign::gen_keypair();let(root,root_sk)=sign::gen_keypair();
    let(cp,csk)=sign::gen_keypair();let(dp,dsk)=sign::gen_keypair();
    let aid=if multi=="enroll"{"1234567890"}else{"qa-tcp-controller"};let bid="qa-tcp-controlled";let cid="qa-tcp-controller-two";let did="qa-tcp-controlled-two";
    let mut peers=vec![(bid,bp,2u8)];if multi!="enroll"{peers.push((aid,ap,1));}if matches!(multi.as_str(),"same"|"different"){peers.push((cid,cp,3));if multi=="different"{peers.push((did,dp,4));}}
    for(id,pk,n)in peers{
        let peer=pm.get_or(id).await;
        assert_eq!(pm.update_pk(id.into(),peer,"127.0.0.1:42111".parse().unwrap(),
            vec![n;16].into(),pk.0.to_vec().into(),"127.0.0.1".into()).await,
            hbb_common::rendezvous_proto::register_pk_response::Result::OK);
    }
    let runtime=Arc::new(if multi=="enroll"{TcpReflectRuntime::new_local_fixture(pm.clone(),root_sk.clone()).unwrap()}else{
        TcpReflectRuntime::new_open_local_fixture(pm.clone(),root_sk.clone()).unwrap()
    });
    let (tx,_rx)=mpsc::unbounded_channel();
    let rs=RendezvousServer{tcp_punch:Default::default(),tcp_reflect:Some(runtime.clone()),pm:pm.clone(),tx,
      relay_servers:Default::default(),relay_servers0:Default::default(),rendezvous_servers:Default::default(),
      inner:Arc::new(Inner{serial:0,version:String::new(),software_url:String::new(),mask:None,local_ip:"127.0.0.1".into(),sk:Some(root_sk.clone())})};
    let hub=Arc::new(Hub{pm,sk:root_sk,ledger:Mutex::new(Ledger{tcp_runtime:Some(runtime.clone()),..Default::default()}),enrollment_enabled:multi=="enroll",enrollment_budget:Mutex::new(EnrollmentBudget::default())});
    let ws=TcpListener::bind("127.0.0.1:0").await.unwrap();let native=TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metadata=|a:&sign::SecretKey,b:&sign::SecretKey|{let mut data=b"ZZF1".to_vec();data.extend(ws.local_addr().unwrap().port().to_be_bytes());data.extend(native.local_addr().unwrap().port().to_be_bytes());data.extend(root.0);data.extend(&a.0);data.extend(&b.0);data};
    let count=if matches!(multi.as_str(),"same"|"different"){4}else{2};
    if count==4{let second=metadata(&csk,if multi=="same"{&bsk}else{&dsk});std::fs::write(dir.join("fixture-ready-1.bin"),second).unwrap();}
    let data=metadata(&ask,&bsk);std::fs::write(dir.join("fixture-ready.tmp"),data).unwrap();std::fs::rename(dir.join("fixture-ready.tmp"),dir.join("fixture-ready.bin")).unwrap();
    let serve_ws=async{let mut tasks=tokio::task::JoinSet::new();for _ in 0..count{let(sock,addr)=ws.accept().await.unwrap();assert!(addr.ip().is_loopback());let h=hub.clone();tasks.spawn(async move{let _=h.serve(sock).await;});}while let Some(t)=tasks.join_next().await{t.unwrap();}};
    let serve_native=async{let mut tasks=tokio::task::JoinSet::new();for _ in 0..count{let(sock,addr)=native.accept().await.unwrap();assert!(addr.ip().is_loopback());let mut r=rs.clone();tasks.spawn(async move{r.handle_listener_inner(sock,addr,"",false).await});}while let Some(t)=tasks.join_next().await{t.unwrap().unwrap();}};
    timeout(Duration::from_secs(30),async{tokio::join!(serve_ws,serve_native);}).await.unwrap();
    if multi=="enroll"{let row=hub.pm.db.get_peer(aid).await.unwrap().unwrap();assert_eq!(row.uuid,ap.0);assert_eq!(row.pk,ap.0);assert!(hub.pm.get_in_memory(aid).await.is_none());assert!(hub.registered(aid,CONTROLLED).await.is_err());}
}


#[tokio::test]
async fn open_qa_still_requires_persisted_proof_and_capable_other_role(){
    sodiumoxide::init().unwrap();
    let tmp=tempfile::tempdir().unwrap();let db=tmp.path().join("tcp-open-qa.sqlite");
    let mut pm=PeerMap::isolated_test_map(db.to_str().unwrap()).await.unwrap();
    let(ap,ask)=sign::gen_keypair();let(bp,bsk)=sign::gen_keypair();let(root,root_sk)=sign::gen_keypair();let(_,wrong_sk)=sign::gen_keypair();
    let aid="qa-open-controller";let bid="qa-open-controlled";
    for(id,pk,n)in[(aid,ap,1u8),(bid,bp,2u8)]{
        let peer=pm.get_or(id).await;assert_eq!(pm.update_pk(id.into(),peer,"127.0.0.1:42111".parse().unwrap(),vec![n;16].into(),pk.0.to_vec().into(),"127.0.0.1".into()).await,hbb_common::rendezvous_proto::register_pk_response::Result::OK);
    }
    let runtime=Arc::new(TcpReflectRuntime::new_open_local_fixture(pm.clone(),root_sk.clone()).unwrap());
    assert_eq!(runtime.channel_limit(),16);assert_eq!(runtime.session_limit(),8);
    let hub=Arc::new(Hub{pm,sk:root_sk,ledger:Mutex::new(Ledger{tcp_runtime:Some(runtime),..Default::default()}),enrollment_enabled:true,enrollment_budget:Mutex::new(EnrollmentBudget::default())});
    let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();let addr=listener.local_addr().unwrap();let h=hub.clone();
    let accept=tokio::spawn(async move{for _ in 0..6{let(sock,peer)=listener.accept().await.unwrap();assert!(peer.ip().is_loopback());let h=h.clone();tokio::spawn(async move{let _=h.serve(sock).await;});}});
    let hello=|id:&'static str,role,caps|async move{let sock=TcpStream::connect(addr).await.unwrap();let(mut ws,_)=tokio_tungstenite::client_async(format!("ws://{addr}/ws/rtc"),sock).await.unwrap();send_control(&mut ws,RtcControl{version:VERSION,kind:HELLO,role,peer_id:id.into(),nonce:random_id(),capabilities:caps,..Default::default()}).await.unwrap();ws};
    let qa=CAP_DURATION|CAP_TCP_REFLECT;
    let mut unknown=hello("1234567890",CONTROLLER,qa).await;assert!(timeout(Duration::from_secs(2),read_control(&mut unknown)).await.unwrap().is_err());assert!(hub.pm.db.get_peer("1234567890").await.unwrap().is_none());
    let mut wrong=hello(aid,CONTROLLER,qa).await;let ch=read_control(&mut wrong).await.unwrap();assert!(verify(&ch,&root));send_control(&mut wrong,signed(RtcControl{kind:PROVE,..ch},&wrong_sk)).await.unwrap();assert!(timeout(Duration::from_secs(2),read_control(&mut wrong)).await.unwrap().is_err());
    let join=|id,role,caps,sk:sign::SecretKey|async move{let mut ws=hello(id,role,caps).await;let ch=read_control(&mut ws).await.unwrap();assert!(verify(&ch,&root));let proof=signed(RtcControl{kind:PROVE,..ch},&sk);send_control(&mut ws,proof.clone()).await.unwrap();assert_eq!(read_control(&mut ws).await.unwrap().kind,READY);(ws,proof.channel)};
    let(mut old_b,_)=join(bid,CONTROLLED,CAP_DURATION,bsk.clone()).await;
    let(mut master,ch)=join(aid,CONTROLLER,qa,ask.clone()).await;
    let begin=|channel:Bytes|signed(RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,peer_id:aid.into(),target_id:bid.into(),channel,nonce:random_id(),payload:OpenPurpose{requested_ms:10_000,owner_hint:[7;32]}.encode().into(),..Default::default()},&ask);
    send_control(&mut master,begin(ch)).await.unwrap();assert_eq!(read_control(&mut master).await.unwrap().kind,ERROR);assert!(timeout(Duration::from_millis(100),read_control(&mut old_b)).await.is_err());assert!(hub.ledger.lock().await.sessions.is_empty());
    // Wait for rejected channel to retire; old channel is unaffected.
    for _ in 0..20{if !hub.ledger.lock().await.channels.values().any(|c|c.role==CONTROLLER&&c.id==aid){break;}tokio::time::sleep(Duration::from_millis(10)).await;}
    let(mut b,_)=join(bid,CONTROLLED,qa,bsk).await;
    let(mut a,ch)=join(aid,CONTROLLER,qa,ask.clone()).await;
    send_control(&mut a,begin(ch)).await.unwrap();let ai=read_control(&mut a).await.unwrap();let bi=read_control(&mut b).await.unwrap();assert_eq!(ai.kind,INVITE);assert_eq!(ai.session,bi.session);assert!(verify(&ai,&root));assert!(verify(&bi,&root));
    // A signed controller offer alone is insufficient: no controlled answer, no grant.
    let mut offer=b"ZZTO".to_vec();offer.extend_from_slice(&[3;32]);offer.extend_from_slice(&[5;32]);
    send_control(&mut a,signed(signals(&ai,CONTROLLER,aid,bid,OFFER,Bytes::new(),offer),&ask)).await.unwrap();assert_eq!(read_control(&mut b).await.unwrap().kind,OFFER);
    assert!(timeout(Duration::from_millis(100),read_control(&mut a)).await.is_err());
    a.close(None).await.unwrap();b.close(None).await.unwrap();old_b.close(None).await.unwrap();accept.await.unwrap();
}

#[tokio::test]
async fn open_qa_channel_and_session_capacity_does_not_consume_legacy(){
    sodiumoxide::init().unwrap();let tmp=tempfile::tempdir().unwrap();let db=tmp.path().join("tcp-open-cap.sqlite");
    let pm=PeerMap::isolated_test_map(db.to_str().unwrap()).await.unwrap();let(_root,sk)=sign::gen_keypair();
    let rt=Arc::new(TcpReflectRuntime::new_open_local_fixture(pm,sk.clone()).unwrap());let mut ledger=Ledger{tcp_runtime:Some(rt),..Default::default()};
    let mut receivers=Vec::new();
    let mut mk=|id:String,role,capabilities|{let(ch,pk)=(random_id(),sign::gen_keypair().0);let(tx,rx)=mpsc::channel(64);receivers.push(rx);(ch,Channel{diag:Trace::new(),id,role,capabilities,pk,tx,cancel:Arc::new(Notify::new()),next:0,opened:false,last_ping:None})};
    let qa=CAP|CAP_DURATION|CAP_TCP_REFLECT;
    for i in 0..8{
        let a=format!("qa-cap-controller-{i}");let b=format!("qa-cap-controlled-{i}");
        let (ac,ca)=mk(a.clone(),CONTROLLER,qa);let (bc,cb)=mk(b.clone(),CONTROLLED,qa);
        assert!(ledger.register(ac.clone(),ca,&sk));assert!(ledger.register(bc,cb,&sk));
        let open=RtcControl{version:VERSION,kind:OPEN,role:CONTROLLER,peer_id:a,target_id:b,channel:ac,nonce:random_id(),payload:OpenPurpose{requested_ms:10_000,owner_hint:[17;32]}.encode().into(),..Default::default()};
        ledger.open_with_policy(&open,&sk,false).unwrap();
    }
    assert_eq!(ledger.sessions.len(),8);assert_eq!(ledger.channels.len(),16);
    let (extra,ch)=mk("qa-cap-overflow".into(),CONTROLLER,qa);assert!(!ledger.register(extra,ch,&sk));
    // Legacy mode retains independent capacity even at open QA saturation.
    let (a,c)=mk("qa-cap-old-controller".into(),CONTROLLER,CAP|CAP_DURATION);assert!(ledger.register(a,c,&sk));
    assert_eq!(ledger.channels.len(),17);assert_eq!(ledger.sessions.len(),8);
    drop(receivers);
}
