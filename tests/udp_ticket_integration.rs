//! Local loopback-only integration test for the actual rendezvous service.
//! No installed server, remote user, or existing server configuration is used.
use hbb_common::{protobuf::Message, rendezvous_proto::*};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const CHILD: &str = "ZZDESK_UDP_TICKET_TEST_CHILD";
const PORT: &str = "ZZDESK_UDP_TICKET_TEST_PORT";
const TEST_KEY: &str = "isolated-ticket-test-only";
const PEER: &str = "ticket-test-peer-001";

fn wire(message: RendezvousMessage) -> Vec<u8> {
    message.write_to_bytes().unwrap()
}

fn probe(stage: i32, token: &[u8], challenge: &[u8], peer: &str) -> Vec<u8> {
    probe_family(stage, token, challenge, peer, 0)
}

fn probe_family(stage: i32, token: &[u8], challenge: &[u8], peer: &str, family: i32) -> Vec<u8> {
    let mut m = RendezvousMessage::new();
    m.set_test_nat_request(TestNatRequest {
        udp_probe_stage: stage,
        udp_probe_token: token.to_vec().into(),
        udp_probe_challenge: challenge.to_vec().into(),
        udp_peer_id: peer.into(),
        udp_probe_family: family,
        ..Default::default()
    });
    wire(m)
}

fn send_tcp(s: &mut TcpStream, data: &[u8]) {
    let (n, flag) = if data.len() <= 0x3f {
        (1, 0)
    } else {
        assert!(data.len() <= 0x3fff);
        (2, 1)
    };
    let header = (((data.len() as u16) << 2) | flag).to_le_bytes();
    s.write_all(&header[..n]).unwrap();
    s.write_all(data).unwrap();
}

fn recv_tcp(s: &mut TcpStream) -> RendezvousMessage {
    let mut h = [0u8; 4];
    s.read_exact(&mut h[..1]).unwrap();
    let n = (h[0] as usize & 3) + 1;
    s.read_exact(&mut h[1..n]).unwrap();
    let len = (u32::from_le_bytes(h) >> 2) as usize;
    assert!(len < 4096);
    let mut data = vec![0; len];
    s.read_exact(&mut data).unwrap();
    RendezvousMessage::parse_from_bytes(&data).unwrap()
}

fn recv_udp(s: &UdpSocket) -> RendezvousMessage {
    let mut data = [0u8; 4096];
    let n = s.recv(&mut data).unwrap();
    RendezvousMessage::parse_from_bytes(&data[..n]).unwrap()
}

fn quiet(s: &UdpSocket) {
    let mut data = [0; 256];
    let err = s.recv(&mut data).unwrap_err();
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "{err}"
    );
}

fn udp(ip: &str) -> UdpSocket {
    let s = UdpSocket::bind((ip, 0)).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    s
}

fn register(b: &UdpSocket, server: SocketAddr, id: &str) {
    let mut m = RendezvousMessage::new();
    m.set_register_peer(RegisterPeer {
        id: id.into(),
        ..Default::default()
    });
    b.send_to(&wire(m.clone()), server).unwrap();
    let _ = recv_udp(b);
    let mut pk = RendezvousMessage::new();
    let (public, _) = sodiumoxide::crypto::sign::gen_keypair();
    pk.set_register_pk(RegisterPk {
        id: id.into(),
        uuid: format!("zzdesk-local-test-uuid-{id}").into_bytes().into(),
        pk: public.0.to_vec().into(),
        ..Default::default()
    });
    b.send_to(&wire(pk), server).unwrap();
    let _ = recv_udp(b);
    b.send_to(&wire(m), server).unwrap();
    let _ = recv_udp(b);
}

#[test]
fn secure_udp_ticket_local_loopback() {
    if std::env::var_os(CHILD).is_some() {
        let port = std::env::var(PORT).unwrap().parse::<i32>().unwrap();
        // Default test still binds loopback only. The dual-stack variant is
        // only for an isolated container with --network none.
        let bind = if std::env::var_os("ZZDESK_TEST_DUAL_STACK").is_some() {
            None
        } else {
            Some(Ipv4Addr::LOCALHOST.into())
        };
        hbbs::RendezvousServer::start_with_bind(
            bind,
            port,
            0,
            TEST_KEY,
            0,
        )
        .unwrap();
        return;
    }

    sodiumoxide::init().unwrap();
    // Pick a private loopback port; never launch against a real server.
    let port = (40000..40100)
        .find(|p| {
            let listeners: Option<Vec<_>> = [p - 1, *p, p + 1, p + 2]
                .iter()
                .map(|v| TcpListener::bind(("127.0.0.1", *v)).ok())
                .collect();
            listeners.is_some() && UdpSocket::bind(("127.0.0.1", *p)).is_ok()
        })
        .unwrap();
    let server: SocketAddr = ("127.0.0.1".parse::<Ipv4Addr>().unwrap(), port).into();
    let tmp = tempfile::tempdir().unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "secure_udp_ticket_local_loopback", "--nocapture"])
        .env(CHILD, "1")
        .env(PORT, port.to_string())
        .current_dir(tmp.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    struct Stop(std::process::Child);
    impl Drop for Stop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _stop = Stop(child);
    let start = Instant::now();
    let mut tcp = loop {
        match TcpStream::connect_timeout(&server, Duration::from_millis(150)) {
            Ok(s) => break s,
            Err(e) => {
                assert!(
                    start.elapsed() < Duration::from_secs(8),
                    "isolated server: {e}"
                );
                thread::sleep(Duration::from_millis(100));
            }
        }
    };
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();

    let a = udp("127.0.0.1");
    let wrong = udp("127.0.0.1");
    let b = udp("127.0.0.2");
    register(&b, server, PEER);

    // Same public IP via normal ID rendezvous must return an already-listening
    // private endpoint, not relay or the control TCP port. No direct-IP input.
    let lan_peer = udp("127.0.0.1");
    let lan_id = "lan-test-peer-001";
    register(&lan_peer, server, lan_id);
    let mut lan_controller = TcpStream::connect(server).unwrap();
    lan_controller.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut lan_request = RendezvousMessage::new();
    lan_request.set_punch_hole_request(PunchHoleRequest {
        id: lan_id.into(),
        licence_key: TEST_KEY.into(),
        nat_type: NatType::SYMMETRIC.into(),
        ..Default::default()
    });
    send_tcp(&mut lan_controller, &wire(lan_request));
    let fetch = recv_udp(&lan_peer).take_fetch_local_addr();
    assert!(!fetch.socket_addr.is_empty());
    let lan_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let lan_endpoint = lan_listener.local_addr().unwrap();
    let mut lan_control = TcpStream::connect(server).unwrap();
    assert_ne!(lan_endpoint.port(), lan_control.local_addr().unwrap().port());
    let mut lan_reply = RendezvousMessage::new();
    lan_reply.set_local_addr(LocalAddr {
        id: lan_id.into(),
        socket_addr: fetch.socket_addr,
        local_addr: hbb_common::AddrMangle::encode(lan_endpoint).into(),
        relay_server: fetch.relay_server,
        ..Default::default()
    });
    send_tcp(&mut lan_control, &wire(lan_reply));
    let lan_route = recv_tcp(&mut lan_controller).take_punch_hole_response();
    assert!(lan_route.is_local() && !lan_route.is_udp);
    assert_eq!(hbb_common::AddrMangle::decode(&lan_route.socket_addr), lan_endpoint);
    let mut direct = TcpStream::connect_timeout(&lan_endpoint, Duration::from_secs(2)).unwrap();
    let (mut accepted, _) = lan_listener.accept().unwrap();
    direct.write_all(b"normal-id-lan").unwrap();
    accepted.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut buf = [0; 13];
    accepted.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"normal-id-lan");


    // Legacy unauthenticated three-byte probes must remain silent.
    a.send_to(&probe(0, &[], &[], ""), server).unwrap();
    quiet(&a);
    wrong
        .send_to(&probe(2, &[99; 32], &[0; 32], ""), server)
        .unwrap();
    quiet(&wrong);

    send_tcp(&mut tcp, &probe(1, &[], &[], PEER));
    let issue = recv_tcp(&mut tcp).test_nat_response().clone();
    let token = issue.udp_probe_token;
    assert_eq!(token.len(), 32);
    assert_eq!(issue.port, 0);

    let req = probe(2, &token, &[0; 32], "");
    a.send_to(&req, server).unwrap();
    let challenge_msg = recv_udp(&a);
    assert!(challenge_msg.write_to_bytes().unwrap().len() <= req.len());
    let challenge = challenge_msg
        .test_nat_response()
        .udp_probe_challenge
        .clone();
    assert_eq!(challenge.len(), 32);

    // A challenge copied to another UDP source port cannot validate it.
    wrong
        .send_to(&probe(3, &token, &challenge, ""), server)
        .unwrap();
    quiet(&wrong);
    send_tcp(&mut tcp, &probe(4, &token, &[], ""));
    assert_eq!(recv_tcp(&mut tcp).test_nat_response().port, 0);

    a.send_to(&probe(3, &token, &challenge, ""), server)
        .unwrap();
    quiet(&a);
    // Wait for proof to be visible to the TCP handler.
    send_tcp(&mut tcp, &probe(4, &token, &[], ""));
    let result = recv_tcp(&mut tcp);
    assert_eq!(
        result.test_nat_response().port as u16,
        a.local_addr().unwrap().port()
    );

    // Stage 4 must not expose an observed port to another TCP connection.
    let mut other = TcpStream::connect(server).unwrap();
    other
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    send_tcp(&mut other, &probe(4, &token, &[], ""));
    assert_eq!(recv_tcp(&mut other).test_nat_response().port, 0);

    // Rendezvous must forward the verified UDP mapping, not caller-provided port.
    let mut punch = RendezvousMessage::new();
    punch.set_punch_hole_request(PunchHoleRequest {
        id: PEER.into(),
        licence_key: TEST_KEY.into(),
        udp_port: 1111, // deliberately wrong; verified mapping is authoritative
        // TCP NAT2 must not suppress a separately verified UDP candidate.
        nat_type: NatType::SYMMETRIC.into(),
        udp_probe_token: token.clone(),
        ..Default::default()
    });
    send_tcp(&mut tcp, &wire(punch));
    let received = recv_udp(&b).take_punch_hole();
    assert_eq!(received.udp_port as u16, a.local_addr().unwrap().port());
    assert_eq!(received.nat_type.enum_value(), Ok(NatType::SYMMETRIC));
    assert!(!received.force_relay);
    let b_ticket = received.udp_probe_token.clone();
    assert_eq!(b_ticket.len(), 32);

    // The controlled peer proves reachability using its actual data socket,
    // not the socket used for registration.
    let b_data = udp("127.0.0.2");
    b_data
        .send_to(&probe(2, &b_ticket, &[0; 32], ""), server)
        .unwrap();
    let b_challenge = recv_udp(&b_data)
        .test_nat_response()
        .udp_probe_challenge
        .clone();
    assert_eq!(b_challenge.len(), 32);
    b_data
        .send_to(&probe(3, &b_ticket, &b_challenge, ""), server)
        .unwrap();
    quiet(&b_data);

    let rt = hbb_common::tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut b_tcp = rt.block_on(async {
        let sk = hbb_common::tokio::net::TcpSocket::new_v4().unwrap();
        sk.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        sk.connect(server).await.unwrap().into_std().unwrap()
    });
    b_tcp.set_nonblocking(false).unwrap();
    b_tcp
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    send_tcp(&mut b_tcp, &probe(4, &b_ticket, &[], ""));
    assert_eq!(
        recv_tcp(&mut b_tcp).test_nat_response().port as u16,
        b_data.local_addr().unwrap().port()
    );

    let mut sent = RendezvousMessage::new();
    sent.set_punch_hole_sent(PunchHoleSent {
        id: PEER.into(),
        socket_addr: received.socket_addr.clone(),
        udp_probe_token: b_ticket,
        ..Default::default()
    });
    send_tcp(&mut b_tcp, &wire(sent));
    let route = recv_tcp(&mut tcp).take_punch_hole_response();
    assert!(
        route.is_udp,
        "server must report verified UDP, not a TCP route"
    );
    let target = hbb_common::AddrMangle::decode(&route.socket_addr);
    assert_eq!(target.port(), b_data.local_addr().unwrap().port());

    // Both proven UDP sockets exchange application-independent synthetic data.
    // This establishes the raw mapped transport; KCP is a separate client-layer test.
    a.send_to(b"controller-test", b_data.local_addr().unwrap())
        .unwrap();
    let mut data = [0u8; 32];
    let n = b_data.recv(&mut data).unwrap();
    assert_eq!(&data[..n], b"controller-test");
    b_data
        .send_to(b"controlled-test", a.local_addr().unwrap())
        .unwrap();
    let n = a.recv(&mut data).unwrap();
    assert_eq!(&data[..n], b"controlled-test");

    // Resending the valid echo cannot elicit a UDP response.
    a.send_to(&probe(3, &token, &challenge, ""), server)
        .unwrap();
    quiet(&a);

    // Legacy/unsupported UDP advertisements remain untrusted.
    let mut legacy = TcpStream::connect(server).unwrap();
    legacy
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut p = RendezvousMessage::new();
    p.set_punch_hole_request(PunchHoleRequest {
        id: PEER.into(),
        licence_key: TEST_KEY.into(),
        nat_type: NatType::SYMMETRIC.into(),
        udp_port: 1111,
        ..Default::default()
    });
    send_tcp(&mut legacy, &wire(p));
    let old = recv_udp(&b).take_punch_hole();
    assert_eq!(old.udp_port, 0);
    assert!(old.udp_probe_token.is_empty());
    assert_eq!(old.nat_type.enum_value(), Ok(NatType::SYMMETRIC));

    // Even a completely verified proof cannot override explicit force relay.
    let mut forced = TcpStream::connect(server).unwrap();
    forced
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    send_tcp(&mut forced, &probe(1, &[], &[], PEER));
    let t = recv_tcp(&mut forced)
        .test_nat_response()
        .udp_probe_token
        .clone();
    assert_eq!(t.len(), 32);
    let forced_udp = udp("127.0.0.1");
    forced_udp
        .send_to(&probe(2, &t, &[0; 32], ""), server)
        .unwrap();
    let ch = recv_udp(&forced_udp)
        .test_nat_response()
        .udp_probe_challenge
        .clone();
    forced_udp.send_to(&probe(3, &t, &ch, ""), server).unwrap();
    quiet(&forced_udp);
    send_tcp(&mut forced, &probe(4, &t, &[], ""));
    assert_eq!(
        recv_tcp(&mut forced).test_nat_response().port as u16,
        forced_udp.local_addr().unwrap().port()
    );
    let mut p = RendezvousMessage::new();
    p.set_punch_hole_request(PunchHoleRequest {
        id: PEER.into(),
        licence_key: TEST_KEY.into(),
        udp_port: forced_udp.local_addr().unwrap().port() as i32,
        udp_probe_token: t,
        force_relay: true,
        ..Default::default()
    });
    send_tcp(&mut forced, &wire(p));
    let policy = recv_udp(&b).take_punch_hole();
    assert_eq!(policy.udp_port, 0);
    assert!(policy.udp_probe_token.is_empty());
    assert!(policy.force_relay);

    // Same public IP normally selects FetchLocalAddr; mandatory relay policy
    // must not be bypassed by this branch.
    const SAME_IP_PEER: &str = "ticket-test-peer-same-ip";
    let same = udp("127.0.0.1");
    register(&same, server, SAME_IP_PEER);
    let mut normal_tcp = TcpStream::connect(server).unwrap();
    normal_tcp
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut normal = RendezvousMessage::new();
    normal.set_punch_hole_request(PunchHoleRequest {
        id: SAME_IP_PEER.into(),
        licence_key: TEST_KEY.into(),
        ..Default::default()
    });
    send_tcp(&mut normal_tcp, &wire(normal));
    assert!(recv_udp(&same).has_fetch_local_addr());
    let mut relay_tcp = TcpStream::connect(server).unwrap();
    relay_tcp
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut explicit = RendezvousMessage::new();
    explicit.set_punch_hole_request(PunchHoleRequest {
        id: SAME_IP_PEER.into(),
        licence_key: TEST_KEY.into(),
        force_relay: true,
        ..Default::default()
    });
    send_tcp(&mut relay_tcp, &wire(explicit));
    let same_policy = recv_udp(&same).take_punch_hole();
    assert!(same_policy.force_relay);
    assert_eq!(same_policy.udp_port, 0);
    assert!(same_policy.udp_probe_token.is_empty());
    assert_eq!(same_policy.nat_type.enum_value(), Ok(NatType::SYMMETRIC));

    // Requires only isolated Docker --network none, NET_ADMIN on that namespace,
    // and documentation-only IPv6 addresses assigned to loopback. No real
    // network or machine address is accessed.
    if std::env::var_os("ZZDESK_TEST_IPV6").is_some() {
        assert!(std::env::var_os("ZZDESK_TEST_DUAL_STACK").is_some());
        let server6: SocketAddr = format!("[2001:db8:55::1]:{port}").parse().unwrap();
        let a6 = udp("2001:db8:55::a");
        let b6 = udp("2001:db8:55::b");
        let local6 = udp("::1");
        let b4 = udp("127.0.0.4");
        let id = "ticket-ipv6-target-001";
        register(&b4, server, id);
        let control = |ip: &str| {
            let tcp = rt.block_on(async {
                let sk = hbb_common::tokio::net::TcpSocket::new_v4().unwrap();
                sk.bind(format!("{ip}:0").parse().unwrap()).unwrap();
                sk.connect(server).await.unwrap().into_std().unwrap()
            });
            tcp.set_nonblocking(false).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
            tcp
        };
        let verify_v6 = |tcp: &mut TcpStream, data: &UdpSocket, token: &[u8]| {
            let req = probe_family(2, token, &[0; 32], "", 6);
            data.send_to(&req, server6).unwrap();
            let challenge = recv_udp(data);
            assert!(challenge.write_to_bytes().unwrap().len() <= req.len());
            let response = challenge.test_nat_response();
            assert_eq!(response.udp_probe_family, 6);
            assert_eq!(&response.udp_probe_token[..], token);
            assert_eq!(response.udp_probe_challenge.len(), 32);
            data.send_to(&probe_family(3, token, &response.udp_probe_challenge, "", 6), server6).unwrap();
            quiet(data);
            send_tcp(tcp, &probe_family(4, token, &[], "", 0));
            let denied = recv_tcp(tcp).take_test_nat_response();
            assert_eq!(denied.port, 0);
            assert!(denied.udp_probe_token.is_empty());
            send_tcp(tcp, &probe_family(4, token, &[], "", 6));
            let checked = recv_tcp(tcp).take_test_nat_response();
            assert_eq!(checked.udp_probe_family, 6);
            assert_eq!(checked.port as u16, data.local_addr().unwrap().port());
        };
        let mut a_tcp = control("127.0.0.3");
        send_tcp(&mut a_tcp, &probe_family(1, &[], &[], id, 6));
        let issued = recv_tcp(&mut a_tcp).take_test_nat_response();
        assert_eq!(issued.udp_probe_family, 6);
        let token = issued.udp_probe_token;
        assert_eq!(token.len(), 32);
        // Family confusion and non-global source are silent, even with a valid token.
        a6.send_to(&probe_family(2, &token, &[0; 32], "", 0), server6).unwrap();
        quiet(&a6);
        local6.send_to(&probe_family(2, &token, &[0; 32], "", 6), server6).unwrap();
        quiet(&local6);
        let req = probe_family(2, &token, &[0; 32], "", 6);
        a6.send_to(&req, server6).unwrap();
        let challenge = recv_udp(&a6);
        assert!(challenge.write_to_bytes().unwrap().len() <= req.len());
        assert_eq!(challenge.test_nat_response().udp_probe_family, 6);
        let ch = challenge.test_nat_response().udp_probe_challenge.clone();
        b6.send_to(&probe_family(3, &token, &ch, "", 6), server6).unwrap();
        quiet(&b6);
        send_tcp(&mut a_tcp, &probe_family(4, &token, &[], "", 6));
        assert_eq!(recv_tcp(&mut a_tcp).test_nat_response().port, 0);
        a6.send_to(&probe_family(3, &token, &ch, "", 6), server6).unwrap();
        quiet(&a6);
        send_tcp(&mut a_tcp, &probe_family(4, &token, &[], "", 6));
        let confirmed = recv_tcp(&mut a_tcp).take_test_nat_response();
        assert_eq!(confirmed.udp_probe_family, 6);
        assert_eq!(confirmed.port as u16, a6.local_addr().unwrap().port());
        let mut other = control("127.0.0.3");
        send_tcp(&mut other, &probe_family(4, &token, &[], "", 6));
        assert_eq!(recv_tcp(&mut other).test_nat_response().port, 0);

        let mut request = RendezvousMessage::new();
        request.set_punch_hole_request(PunchHoleRequest {
            id: id.into(),
            licence_key: TEST_KEY.into(),
            nat_type: NatType::SYMMETRIC.into(),
            udp_probe_token: token,
            // deliberately false endpoint, it must never be forwarded
            socket_addr_v6: hbb_common::AddrMangle::encode(b6.local_addr().unwrap()).into(),
            udp_port: 1111,
            ..Default::default()
        });
        send_tcp(&mut a_tcp, &wire(request));
        let received = recv_udp(&b4).take_punch_hole();
        assert_eq!(received.udp_probe_family, 6);
        assert!(received.direct_only, "family6 never owns another relay");
        assert_eq!(received.udp_port, 0);
        assert!(!received.force_relay);
        assert_eq!(hbb_common::AddrMangle::decode(&received.socket_addr_v6), a6.local_addr().unwrap());
        assert_eq!(hbb_common::AddrMangle::decode(&received.socket_addr), a_tcp.local_addr().unwrap());
        let b_ticket = received.udp_probe_token.clone();
        assert_eq!(b_ticket.len(), 32);
        let mut b_tcp = control("127.0.0.4");
        verify_v6(&mut b_tcp, &b6, &b_ticket);
        let mut sent = RendezvousMessage::new();
        sent.set_punch_hole_sent(PunchHoleSent {
            id: id.into(),
            socket_addr: received.socket_addr,
            udp_probe_token: b_ticket,
            socket_addr_v6: hbb_common::AddrMangle::encode(a6.local_addr().unwrap()).into(),
            ..Default::default()
        });
        send_tcp(&mut b_tcp, &wire(sent));
        let route = recv_tcp(&mut a_tcp).take_punch_hole_response();
        assert!(route.is_udp);
        assert_eq!(hbb_common::AddrMangle::decode(&route.socket_addr), b6.local_addr().unwrap());
        a6.send_to(b"ipv6-normal-id-data", b6.local_addr().unwrap()).unwrap();
        let n = b6.recv(&mut data).unwrap();
        assert_eq!(&data[..n], b"ipv6-normal-id-data");
        b6.send_to(b"ipv6-peer-reply", a6.local_addr().unwrap()).unwrap();
        let n = a6.recv(&mut data).unwrap();
        assert_eq!(&data[..n], b"ipv6-peer-reply");

        // Even a validated IPv6 ticket cannot override explicit forced relay.
        let mut forced = control("127.0.0.3");
        send_tcp(&mut forced, &probe_family(1, &[], &[], id, 6));
        let tok = recv_tcp(&mut forced).take_test_nat_response().udp_probe_token;
        verify_v6(&mut forced, &a6, &tok);
        let mut msg = RendezvousMessage::new();
        msg.set_punch_hole_request(PunchHoleRequest {
            id: id.into(), licence_key: TEST_KEY.into(), force_relay: true,
            direct_only: true,
            udp_probe_token: tok, socket_addr_v6: hbb_common::AddrMangle::encode(a6.local_addr().unwrap()).into(),
            ..Default::default()
        });
        send_tcp(&mut forced, &wire(msg));
        let policy = recv_udp(&b4).take_punch_hole();
        assert!(policy.force_relay);
        assert!(policy.direct_only);
        assert_eq!(policy.udp_probe_family, 0);
        assert!(policy.udp_probe_token.is_empty() && policy.socket_addr_v6.is_empty());
        assert_eq!(policy.udp_port, 0);
        // Shared IPv4 egress does not suppress a separately proved IPv6
        // path, but the normal family0 ID remains the original LAN route.
        let shared_id = "ticket-ipv6-shared-egress";
        let shared_reg = udp("127.0.0.3");
        register(&shared_reg, server, shared_id);
        let mut shared = control("127.0.0.3");
        send_tcp(&mut shared, &probe_family(1, &[], &[], shared_id, 6));
        let tok = recv_tcp(&mut shared).take_test_nat_response().udp_probe_token;
        verify_v6(&mut shared, &a6, &tok);
        let mut msg = RendezvousMessage::new();
        msg.set_punch_hole_request(PunchHoleRequest {
            id: shared_id.into(), licence_key: TEST_KEY.into(), udp_probe_token: tok,
            ..Default::default()
        });
        send_tcp(&mut shared, &wire(msg));
        let p = recv_udp(&shared_reg).take_punch_hole();
        assert!(p.direct_only && !p.force_relay && p.udp_probe_family == 6);
        assert_eq!(hbb_common::AddrMangle::decode(&p.socket_addr_v6), a6.local_addr().unwrap());
        let mut legacy = control("127.0.0.3");
        let mut msg = RendezvousMessage::new();
        msg.set_punch_hole_request(PunchHoleRequest {
            id: shared_id.into(), licence_key: TEST_KEY.into(),
            ..Default::default()
        });
        send_tcp(&mut legacy, &wire(msg));
        assert!(recv_udp(&shared_reg).has_fetch_local_addr());

        // Normal IPv4 direct-only attempt flags survive rendezvous even
        // without a candidate. The server still never forwards self-reported v6.
        let mut only = control("127.0.0.3");
        let mut msg = RendezvousMessage::new();
        msg.set_punch_hole_request(PunchHoleRequest {
            id: id.into(), licence_key: TEST_KEY.into(), direct_only: true,
            socket_addr_v6: hbb_common::AddrMangle::encode(a6.local_addr().unwrap()).into(),
            ..Default::default()
        });
        send_tcp(&mut only, &wire(msg));
        let p = recv_udp(&b4).take_punch_hole();
        assert!(p.direct_only && !p.force_relay);
        assert_eq!(p.udp_probe_family, 0);
        assert!(p.socket_addr_v6.is_empty() && p.udp_probe_token.is_empty());
        println!("IPv6 cross-family normal-ID proof, real bidirectional data, family confusion, shared egress, direct-only and force-relay: PASS");
    }

    // The directly exposed WebSocket port cannot trust forwarding headers.
    // Verify the actual forwarded TCP address on a real WS handshake.
    use tungstenite::client::IntoClientRequest;
    let ws_tcp = TcpStream::connect(("127.0.0.1", port + 2)).unwrap();
    ws_tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    ws_tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    let actual = ws_tcp.local_addr().unwrap();
    let mut req = format!("ws://127.0.0.1:{}", port + 2).into_client_request().unwrap();
    req.headers_mut().insert("X-Real-IP", "192.0.2.55".parse().unwrap());
    req.headers_mut().insert("X-Forwarded-For", "192.0.2.56".parse().unwrap());
    let (mut ws, _) = tungstenite::client(req, ws_tcp).unwrap();
    let mut msg = RendezvousMessage::new();
    msg.set_punch_hole_request(PunchHoleRequest {
        id: PEER.into(), licence_key: TEST_KEY.into(), force_relay: true,
        ..Default::default()
    });
    ws.send(tungstenite::Message::Binary(wire(msg).into())).unwrap();
    let p = recv_udp(&b).take_punch_hole();
    assert!(p.force_relay);
    assert_eq!(hbb_common::AddrMangle::decode(&p.socket_addr), actual);
    println!("HBBS WebSocket actual peer address preserved despite forged forwarding headers: PASS");
}
