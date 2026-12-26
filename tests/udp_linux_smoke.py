"""Loopback-only deployment smoke test for an isolated HBBS staging namespace.

Run only inside an isolated test network with fresh data and synthetic key,
never against a production rendezvous server.
"""
import argparse
import os
import socket
import time


def vi(n):
    assert n >= 0
    out = bytearray()
    while n > 127:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return bytes(out)


def uv(b, i):
    v = shift = 0
    while i < len(b) and shift < 64:
        x = b[i]
        i += 1
        v |= (x & 127) << shift
        if x < 128:
            return v, i
        shift += 7
    raise ValueError("invalid varint")


def field(n, val):
    if isinstance(val, int):
        return vi(n << 3) + vi(val)
    if isinstance(val, str):
        val = val.encode()
    return vi((n << 3) | 2) + vi(len(val)) + val


def parse(data):
    out, i = {}, 0
    while i < len(data):
        t, i = uv(data, i)
        if t & 7 == 0:
            v, i = uv(data, i)
        elif t & 7 == 2:
            n, i = uv(data, i)
            v = data[i:i+n]
            assert len(v) == n
            i += n
        else:
            raise ValueError("unexpected wire type")
        out[t >> 3] = v
    return out


def packet(outer, **parts):
    return field(outer, b"".join(field(int(n), v) for n, v in parts.items()))


def test_nat(stage, token=b"", challenge=b"", peer=""):
    inner = field(5, stage) if stage else b""
    if token:
        inner += field(2, token)
    if challenge:
        inner += field(3, challenge)
    if peer:
        inner += field(4, peer)
    return field(20, inner)


def tcp_read(s, n):
    buf = bytearray()
    while len(buf) < n:
        part = s.recv(n - len(buf))
        assert part, "unexpected TCP EOF"
        buf += part
    return bytes(buf)


def tcp_send(s, data):
    for n in range(1, 5):
        if len(data) < (1 << (8*n - 2)):
            h = ((len(data) << 2) | (n-1)).to_bytes(n, "little")
            s.sendall(h + data)
            return
    raise ValueError("oversize fixture")


def tcp_recv(s, outer):
    h = tcp_read(s, 1)
    h += tcp_read(s, h[0] & 3)
    n = int.from_bytes(h, "little") >> 2
    assert n <= 4096
    return parse(parse(tcp_read(s, n))[outer])


def udp(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    s.settimeout(.4)
    return s


def no_udp(s):
    try:
        s.recv(4096)
    except socket.timeout:
        return
    raise AssertionError("unexpected UDP reply")


def tcp(ip, server):
    s = socket.socket()
    s.bind((ip, 0))
    s.settimeout(3)
    s.connect(server)
    return s


def natproof(control, data, server, token):
    req = test_nat(2, token, bytes(32))
    data.sendto(req, server)
    reply = data.recv(4096)
    assert len(reply) <= len(req), "amplified challenge"
    chal = parse(parse(reply)[21])
    assert chal[3] == token and len(chal[4]) == 32
    data.sendto(test_nat(3, token, chal[4]), server)
    no_udp(data)
    tcp_send(control, test_nat(4, token))
    response = tcp_recv(control, 21)
    assert response[3] == token
    assert response[1] == data.getsockname()[1]
    return response[1]


def run(port, key):
    server = ("127.0.0.1", port)
    a, b_reg, b = udp("127.0.0.1"), udp("127.0.0.2"), udp("127.0.0.2")
    peer = "stage-udp-only-" + os.urandom(6).hex()
    # The old bare request is deliberately ignored.
    a.sendto(test_nat(0), server)
    no_udp(a)
    a.sendto(test_nat(2, os.urandom(32), bytes(32)), server)
    no_udp(a)
    # Original TCP NAT test is still present.
    with tcp("127.0.0.1", server) as legacy:
        tcp_send(legacy, test_nat(0))
        assert tcp_recv(legacy, 21)[1] == legacy.getsockname()[1]
    # Register a synthetic controlled endpoint only in staging.
    for msg in (packet(6, **{"1": peer}),
                packet(15, **{"1": peer, "2": os.urandom(16), "3": os.urandom(32)}),
                packet(6, **{"1": peer})):
        b_reg.sendto(msg, server)
        b_reg.recv(4096)

    with tcp("127.0.0.1", server) as control:
        tcp_send(control, test_nat(1, peer=peer))
        token = tcp_recv(control, 21)[3]
        assert len(token) == 32
        port_a = natproof(control, a, server, token)
        tcp_send(control, packet(8, **{"1": peer, "3": key, "7": 1111, "13": token}))
        punch = parse(parse(b_reg.recv(4096))[9])
        assert punch[4] == port_a and len(punch[11]) == 32
        with tcp("127.0.0.2", server) as b_ctl:
            port_b = natproof(b_ctl, b, server, punch[11])
            tcp_send(b_ctl, packet(10, **{"1": punch[1], "2": peer, "9": punch[11]}))
            result = tcp_recv(control, 11)
            assert result[9] == 1, "must report verified UDP"
            assert port_b == b.getsockname()[1]
        a.sendto(b"stage-a", b.getsockname())
        assert b.recv(4096) == b"stage-a"
        b.sendto(b"stage-b", a.getsockname())
        assert a.recv(4096) == b"stage-b"

    # Existing old TCP control requests can still get a route; an arbitrary
    # caller-advertised UDP port without a secure ticket is ignored.
    with tcp("127.0.0.1", server) as old_a:
        tcp_send(old_a, packet(8, **{"1": peer, "3": key, "7": 1234}))
        punch = parse(parse(b_reg.recv(4096))[9])
        assert not punch.get(4, 0) and not punch.get(11, b"")
        with tcp("127.0.0.2", server) as old_b:
            tcp_send(old_b, packet(10, **{"1": punch[1], "2": peer}))
            assert not tcp_recv(old_a, 11).get(9, 0)
    for s in a, b_reg, b:
        s.close()
    print("PASS: legacy UDP silence, unknown token silence, legacy TCP NAT, "
          "bounded ticket proof, validated A/B route, bidirectional mapped UDP, "
          "old TCP punch stays non-UDP")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    run(args.port, "isolated-ticket-test-only")
