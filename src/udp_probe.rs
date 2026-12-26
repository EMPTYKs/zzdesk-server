//! Bounded, return-routable UDP rendezvous capability state.
//! A ticket is not a login credential. All ordinary remote-control authentication remains.
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

const TTL: Duration = Duration::from_secs(20);
const MAX_TICKETS: usize = 1024;
const MAX_PER_IP: usize = 8;
const MAX_RATE_IPS: usize = 4096;
const RATE_WINDOW: Duration = Duration::from_secs(30);
type Token = [u8; 32];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Controller {
        tcp: SocketAddr,
        peer: String,
    },
    Controlled {
        controller: SocketAddr,
        peer: String,
        tcp: Option<SocketAddr>,
    },
}

struct Ticket {
    role: Role,
    ip: IpAddr,
    family: i32,
    deadline: Instant,
    endpoint: Option<SocketAddr>,
    challenge: Option<Token>,
    verified: bool,
}

#[derive(Default)]
pub(crate) struct Probes {
    tickets: HashMap<Token, Ticket>,
    rates: HashMap<IpAddr, (Instant, usize)>,
}

fn random_token() -> Token {
    // UUIDv4 uses OS randomness. Two independent UUIDs yield 244 random bits.
    let mut value = [0u8; 32];
    value[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    value[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    value
}

impl Probes {
    fn purge(&mut self, now: Instant) {
        self.tickets.retain(|_, t| t.deadline > now);
        self.rates.retain(|_, (deadline, _)| *deadline > now);
    }

    #[cfg(test)]
    pub(crate) fn issue(&mut self, role: Role, ip: IpAddr) -> Option<Token> {
        self.issue_family(role, ip, 0)
    }

    pub(crate) fn issue_family(&mut self, role: Role, ip: IpAddr, family: i32) -> Option<Token> {
        if !matches!(family, 0 | 6) {
            return None;
        }
        let now = Instant::now();
        self.purge(now);
        if self.tickets.len() >= MAX_TICKETS
            || self.tickets.values().filter(|t| t.ip == ip).count() >= MAX_PER_IP
            || (!self.rates.contains_key(&ip) && self.rates.len() >= MAX_RATE_IPS)
        {
            return None;
        }
        let rate = self.rates.entry(ip).or_insert((now + RATE_WINDOW, 0));
        if rate.1 >= MAX_PER_IP {
            return None;
        }
        rate.1 += 1;
        let mut token = random_token();
        while self.tickets.contains_key(&token) {
            token = random_token();
        }
        self.tickets.insert(
            token,
            Ticket {
                role,
                ip,
                family,
                deadline: now + TTL,
                endpoint: None,
                challenge: None,
                verified: false,
            },
        );
        Some(token)
    }

    fn get(&self, token: &[u8]) -> Option<&Ticket> {
        let token: &Token = token.try_into().ok()?;
        self.tickets
            .get(token)
            .filter(|t| t.deadline > Instant::now())
    }

    // A cross-family proof permits only globally routable unicast IPv6,
    // never an IPv4-mapped, scoped, multicast, private or local endpoint.
    fn valid_v6(addr: SocketAddr) -> bool {
        matches!(addr, SocketAddr::V6(v6) if v6.scope_id() == 0
            && v6.port() != 0 && (v6.ip().segments()[0] & 0xe000 == 0x2000))
    }

    // Once only; caller checks response size before returning anything on UDP.
    #[cfg(test)]
    pub(crate) fn challenge(&mut self, token: &[u8], addr: SocketAddr) -> Option<Token> {
        self.challenge_family(token, addr, 0)
    }

    pub(crate) fn challenge_family(&mut self, token: &[u8], addr: SocketAddr, family: i32) -> Option<Token> {
        let token: &Token = token.try_into().ok()?;
        let t = self.tickets.get_mut(token)?;
        if t.deadline <= Instant::now()
            || t.family != family
            || (if family == 6 { !Self::valid_v6(addr) } else { t.ip != addr.ip() })
            || t.endpoint.is_some()
            || addr.port() == 0
        {
            return None;
        }
        let challenge = random_token();
        t.endpoint = Some(addr);
        t.challenge = Some(challenge);
        Some(challenge)
    }

    #[cfg(test)]
    pub(crate) fn echo(&mut self, token: &[u8], challenge: &[u8], addr: SocketAddr) -> bool {
        self.echo_family(token, challenge, addr, 0)
    }

    pub(crate) fn echo_family(&mut self, token: &[u8], challenge: &[u8], addr: SocketAddr, family: i32) -> bool {
        let Ok(token): Result<&Token, _> = token.try_into() else {
            return false;
        };
        let Some(t) = self.tickets.get_mut(token) else {
            return false;
        };
        if t.deadline <= Instant::now() || t.family != family || t.endpoint != Some(addr) || t.verified {
            return false;
        }
        if let Some(expected) = t.challenge {
            if challenge.len() == expected.len() && sodiumoxide::utils::memcmp(&expected, challenge)
            {
                t.challenge = None;
                t.verified = true;
                return true;
            }
        }
        false
    }

    pub(crate) fn controller_query(&self, token: &[u8], tcp: SocketAddr) -> Option<SocketAddr> {
        let t = self.get(token)?;
        match &t.role {
            Role::Controller { tcp: expected, .. } if *expected == tcp && t.verified => t.endpoint,
            _ => None,
        }
    }

    /// Outer Option means an authorized query; inner Option is pending/verified.
    #[cfg(test)]
    pub(crate) fn query(&mut self, token: &[u8], tcp: SocketAddr) -> Option<Option<SocketAddr>> {
        self.query_family(token, tcp, 0)
    }

    pub(crate) fn query_family(&mut self, token: &[u8], tcp: SocketAddr, family: i32) -> Option<Option<SocketAddr>> {
        let key: &Token = token.try_into().ok()?;
        let t = self.tickets.get_mut(key)?;
        if t.deadline <= Instant::now() || t.family != family {
            return None;
        }
        match &mut t.role {
            Role::Controller { tcp: expected, .. } if *expected == tcp => {}
            Role::Controlled { tcp: bound, .. } if t.ip == tcp.ip() => {
                if let Some(expected) = *bound {
                    if expected != tcp {
                        return None;
                    }
                } else {
                    *bound = Some(tcp);
                }
            }
            _ => return None,
        }
        Some(if t.verified { t.endpoint } else { None })
    }

    #[cfg(test)]
    pub(crate) fn controller_take(
        &mut self,
        token: &[u8],
        tcp: SocketAddr,
        id: &str,
    ) -> Option<SocketAddr> {
        self.controller_take_family(token, tcp, id).map(|(endpoint, _)| endpoint)
    }

    pub(crate) fn controller_take_family(
        &mut self,
        token: &[u8],
        tcp: SocketAddr,
        id: &str,
    ) -> Option<(SocketAddr, i32)> {
        let t = self.get(token)?;
        let family = t.family;
        let endpoint = self.controller_query(token, tcp)?;
        if !matches!(&t.role, Role::Controller { peer, .. } if peer == id) {
            return None;
        }
        let token: &Token = token.try_into().ok()?;
        self.tickets.remove(token)?;
        Some((endpoint, family))
    }

    pub(crate) fn controlled_take(
        &mut self,
        token: &[u8],
        tcp: SocketAddr,
        id: &str,
    ) -> Option<(SocketAddr, SocketAddr)> {
        let t = self.get(token)?;
        if t.ip != tcp.ip() || !t.verified {
            return None;
        }
        let controller = match &t.role {
            Role::Controlled {
                controller,
                peer,
                tcp: Some(bound),
            } if peer == id && *bound == tcp => *controller,
            _ => return None,
        };
        let endpoint = t.endpoint?;
        let token: &Token = token.try_into().ok()?;
        self.tickets.remove(token)?;
        Some((controller, endpoint))
    }

    pub(crate) fn revoke(&mut self, tcp: SocketAddr) {
        self.tickets.retain(|_, t| match &t.role {
            Role::Controller { tcp: bound, .. } => *bound != tcp,
            Role::Controlled {
                controller,
                tcp: bound,
                ..
            } => *controller != tcp && *bound != Some(tcp),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    #[test]
    fn verify_exact_route_consume_and_reject_replay() {
        let mut p = Probes::default();
        let tcp = addr("127.0.0.1:4000");
        let udp = addr("127.0.0.1:5000");
        let tok = p
            .issue(
                Role::Controller {
                    tcp,
                    peer: "target".into(),
                },
                tcp.ip(),
            )
            .unwrap();
        assert!(p.challenge(&tok, addr("127.0.0.2:5000")).is_none());
        let challenge = p.challenge(&tok, udp).unwrap();
        assert!(p.challenge(&tok, udp).is_none());
        assert!(!p.echo(&tok, &challenge, addr("127.0.0.1:5001")));
        assert!(!p.echo(&tok, &[0; 32], udp));
        assert!(p.controller_query(&tok, tcp).is_none());
        assert_eq!(p.query(&tok, tcp), Some(None));
        assert!(p.echo(&tok, &challenge, udp));
        assert!(!p.echo(&tok, &challenge, udp));
        assert!(p.controller_take(&tok, tcp, "wrong").is_none());
        assert!(p.controller_query(&tok, addr("127.0.0.1:4001")).is_none());
        assert_eq!(p.controller_take(&tok, tcp, "target"), Some(udp));
        assert!(p.controller_take(&tok, tcp, "target").is_none());
    }
    #[test]
    fn controlled_ticket_scoped_to_controller_and_id() {
        let mut p = Probes::default();
        let controller = addr("127.0.0.1:4000");
        let udp = addr("127.0.0.2:5000");
        let tok = p
            .issue(
                Role::Controlled {
                    controller,
                    peer: "target".into(),
                    tcp: None,
                },
                udp.ip(),
            )
            .unwrap();
        let ch = p.challenge(&tok, udp).unwrap();
        assert!(p.echo(&tok, &ch, udp));
        let tcp = addr("127.0.0.2:6000");
        assert!(p.controlled_take(&tok, tcp, "target").is_none());
        assert!(p.query(&tok, controller).is_none());
        assert_eq!(p.query(&tok, tcp), Some(Some(udp)));
        assert!(p.query(&tok, addr("127.0.0.2:6001")).is_none());
        assert!(p
            .controlled_take(&tok, addr("127.0.0.2:6001"), "target")
            .is_none());
        assert!(p.controlled_take(&tok, tcp, "wrong").is_none());
        assert_eq!(
            p.controlled_take(&tok, tcp, "target"),
            Some((controller, udp))
        );
        assert!(p.controlled_take(&tok, tcp, "target").is_none());
    }
    #[test]
    fn expired_and_unverified_capabilities_cannot_enable_udp() {
        let mut p = Probes::default();
        let tcp = addr("127.0.0.1:4000");
        let udp = addr("127.0.0.1:5000");
        let t = p
            .issue(
                Role::Controller {
                    tcp,
                    peer: "target".into(),
                },
                tcp.ip(),
            )
            .unwrap();
        let challenge = p.challenge(&t, udp).unwrap();
        assert!(p.controller_take(&t, tcp, "target").is_none());
        p.tickets.get_mut(&t).unwrap().deadline = Instant::now();
        assert!(!p.echo(&t, &challenge, udp));
        assert!(p.query(&t, tcp).is_none());
        assert!(p.controller_take(&t, tcp, "target").is_none());
        p.purge(Instant::now());
        assert!(p.tickets.is_empty());
    }

    #[test]
    fn global_caps_and_unknown_tokens_are_fail_closed() {
        let mut p = Probes::default();
        let udp = addr("127.0.0.1:5000");
        assert!(p.challenge(&[0; 32], udp).is_none());
        assert!(!p.echo(&[0; 32], &[0; 32], udp));
        assert!(p.challenge(&[0; 31], udp).is_none());
        for i in 0..MAX_TICKETS {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a000001u32 + i as u32));
            let tcp = SocketAddr::new(ip, 4000);
            assert!(p
                .issue(
                    Role::Controller {
                        tcp,
                        peer: "target".into()
                    },
                    ip
                )
                .is_some());
        }
        let tcp = addr("10.255.255.255:4000");
        assert!(p
            .issue(
                Role::Controller {
                    tcp,
                    peer: "target".into()
                },
                tcp.ip()
            )
            .is_none());
        assert_eq!(p.tickets.len(), MAX_TICKETS);
        assert_eq!(p.rates.len(), MAX_TICKETS);
    }

    #[test]
    fn same_public_ip_different_tcp_and_udp_ports_remain_separate() {
        let mut p = Probes::default();
        let a = addr("127.0.0.1:4000");
        let b = addr("127.0.0.1:4001");
        let u = addr("127.0.0.1:5000");
        let v = addr("127.0.0.1:5001");
        let t = p
            .issue(
                Role::Controller {
                    tcp: a,
                    peer: "peerA".into(),
                },
                a.ip(),
            )
            .unwrap();
        let w = p
            .issue(
                Role::Controller {
                    tcp: b,
                    peer: "peerB".into(),
                },
                b.ip(),
            )
            .unwrap();
        let c = p.challenge(&t, u).unwrap();
        let d = p.challenge(&w, v).unwrap();
        assert!(!p.echo(&t, &d, u));
        assert!(!p.echo(&w, &d, u));
        assert!(p.echo(&t, &c, u));
        assert!(p.echo(&w, &d, v));
        assert!(p.query(&t, b).is_none());
        assert!(p.query(&w, a).is_none());
        assert!(p.controller_take(&t, a, "peerB").is_none());
        assert_eq!(p.controller_take(&w, b, "peerB"), Some(v));
        assert_eq!(p.controller_take(&t, a, "peerA"), Some(u));
    }

    #[test]
    fn ipv6_capability_is_separate_and_cross_family_return_routable() {
        let mut p = Probes::default();
        let tcp = addr("192.0.2.1:4000");
        let udp = addr("[2001:db8::a]:5000");
        let role = Role::Controller { tcp, peer: "target".into() };
        assert!(p.issue_family(role.clone(), tcp.ip(), 4).is_none());
        let legacy = p.issue_family(role.clone(), tcp.ip(), 0).unwrap();
        assert!(p.challenge_family(&legacy, udp, 6).is_none());
        assert!(p.challenge_family(&legacy, udp, 0).is_none());
        let tok = p.issue_family(role, tcp.ip(), 6).unwrap();
        for invalid in [
            "192.0.2.1:5000", "[::ffff:192.0.2.1]:5000", "[::1]:5000",
            "[::]:5000", "[fe80::a]:5000", "[ff02::1]:5000", "[fd00::a]:5000",
            "[2001:db8::a]:0", "[2001:db8::a%2]:5000",
        ] {
            assert!(p.challenge_family(&tok, addr(invalid), 6).is_none(), "{invalid}");
        }
        assert!(p.challenge_family(&tok, udp, 0).is_none());
        let ch = p.challenge_family(&tok, udp, 6).unwrap();
        assert!(p.challenge_family(&tok, udp, 6).is_none());
        assert!(p.query_family(&tok, tcp, 0).is_none());
        assert_eq!(p.query_family(&tok, tcp, 6), Some(None));
        assert!(p.controller_take_family(&tok, tcp, "target").is_none());
        assert!(!p.echo_family(&tok, &ch, udp, 0));
        assert!(!p.echo_family(&tok, &ch, addr("[2001:db8::b]:5000"), 6));
        assert!(!p.echo_family(&tok, &ch, addr("[2001:db8::a]:5001"), 6));
        assert!(!p.echo_family(&tok, &[0; 32], udp, 6));
        assert!(p.echo_family(&tok, &ch, udp, 6));
        assert!(!p.echo_family(&tok, &ch, udp, 6));
        assert!(p.query_family(&tok, addr("192.0.2.1:4001"), 6).is_none());
        assert!(p.controller_take_family(&tok, tcp, "wrong").is_none());
        assert_eq!(p.controller_take_family(&tok, tcp, "target"), Some((udp, 6)));
        assert!(p.controller_take_family(&tok, tcp, "target").is_none());
    }

    #[test]
    fn ipv6_controlled_ticket_exact_control_and_expiry() {
        let mut p = Probes::default();
        let a = addr("192.0.2.1:4000");
        let b = addr("192.0.2.2:4000");
        let udp = addr("[2001:db8::b]:5000");
        let role = Role::Controlled { controller: a, peer: "target".into(), tcp: None };
        let tok = p.issue_family(role.clone(), b.ip(), 6).unwrap();
        let ch = p.challenge_family(&tok, udp, 6).unwrap();
        assert!(p.echo_family(&tok, &ch, udp, 6));
        assert!(p.controlled_take(&tok, b, "target").is_none());
        assert!(p.query_family(&tok, a, 6).is_none());
        assert!(p.query_family(&tok, b, 0).is_none());
        assert_eq!(p.query_family(&tok, b, 6), Some(Some(udp)));
        assert!(p.query_family(&tok, addr("192.0.2.2:4001"), 6).is_none());
        assert!(p.controlled_take(&tok, b, "wrong").is_none());
        assert_eq!(p.controlled_take(&tok, b, "target"), Some((a, udp)));
        assert!(p.controlled_take(&tok, b, "target").is_none());

        let expired = p.issue_family(role.clone(), b.ip(), 6).unwrap();
        let nonce = p.challenge_family(&expired, udp, 6).unwrap();
        p.tickets.get_mut(&expired).unwrap().deadline = Instant::now();
        assert!(!p.echo_family(&expired, &nonce, udp, 6));
        assert!(p.query_family(&expired, b, 6).is_none());
        let revoked = p.issue_family(role, b.ip(), 6).unwrap();
        p.revoke(a);
        assert!(p.challenge_family(&revoked, udp, 6).is_none());
    }

    #[test]
    fn revoked_and_limited() {
        let mut p = Probes::default();
        let tcp = addr("127.0.0.1:4000");
        for _ in 0..MAX_PER_IP {
            assert!(p
                .issue(
                    Role::Controller {
                        tcp,
                        peer: "target".into()
                    },
                    tcp.ip()
                )
                .is_some());
        }
        assert!(p
            .issue(
                Role::Controller {
                    tcp,
                    peer: "target".into()
                },
                tcp.ip()
            )
            .is_none());
        p.revoke(tcp);
        assert!(p.tickets.is_empty());
        assert!(p
            .issue(
                Role::Controller {
                    tcp,
                    peer: "target".into()
                },
                tcp.ip()
            )
            .is_none());
    }
}
