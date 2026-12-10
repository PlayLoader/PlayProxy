#!/usr/bin/env python3
"""
Independent WireGuard client for testing EMProxy (Python + `cryptography`).

Acts like the WireGuard app with SideStore's emp.conf: performs the
Noise_IKpsk2 handshake against the server on 127.0.0.1:51820, then sends
IPv4 packets and checks they come back with source and destination swapped.

    pip install cryptography
    python3 wg_client_test.py [host] [port]
"""

import base64
import hashlib
import hmac
import os
import socket
import struct
import sys
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 51820

# From em_proxy keys/emp.conf
CLIENT_PRIVATE = base64.b64decode("AIIeeUDvk3NeAFJ9BWCQvPJize/9WZibMnGJ/0rt5k4=")
SERVER_PUBLIC = base64.b64decode("kHDoekeYhBvfW9a9UQ+UCmpbG423eejTjcjW+DT+JF0=")
SERVER_PRIVATE_FOR_CHECK = base64.b64decode("UI+sCDEketXDq6vOAidLe0mYiHogMh1TA2zg3CqlxEA=")

CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
LABEL_MAC1 = b"mac1----"

failures = 0


def check(name, ok, detail=""):
    global failures
    print(("PASS " if ok else "FAIL ") + name + (f" ({detail})" if detail else ""))
    if not ok:
        failures += 1


def HASH(*parts):
    return hashlib.blake2s(b"".join(parts)).digest()


def MAC(key, data):
    return hashlib.blake2s(data, digest_size=16, key=key).digest()


def HMAC(key, data):
    return hmac.new(key, data, hashlib.blake2s).digest()


def KDF(key, data, n):
    t0 = HMAC(key, data)
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = HMAC(t0, prev + bytes([i]))
        out.append(prev)
    return out


def raw_pub(priv):
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def DH(priv, pub):
    return priv.exchange(X25519PublicKey.from_public_bytes(pub))


def nonce(n):
    return b"\x00" * 4 + struct.pack("<Q", n)


def AEAD(key, n, pt, aad):
    return ChaCha20Poly1305(key).encrypt(nonce(n), pt, aad)


def AEAD_OPEN(key, n, ct, aad):
    return ChaCha20Poly1305(key).decrypt(nonce(n), ct, aad)


def tai64n():
    t = time.time()
    return struct.pack(">QI", 0x400000000000000A + int(t), int((t % 1) * 1e9))


class Client:
    def __init__(self, sock, static_priv=CLIENT_PRIVATE):
        self.sock = sock
        self.si = X25519PrivateKey.from_private_bytes(static_priv)
        self.si_pub = raw_pub(self.si)

    def initiation(self, corrupt_mac=False):
        self.index = struct.unpack("<I", os.urandom(4))[0]
        ci = HASH(CONSTRUCTION)
        hi = HASH(ci + IDENTIFIER)
        hi = HASH(hi + SERVER_PUBLIC)
        self.ei = X25519PrivateKey.generate()
        ei_pub = raw_pub(self.ei)
        ci = KDF(ci, ei_pub, 1)[0]
        msg = struct.pack("<BxxxI", 1, self.index) + ei_pub
        hi = HASH(hi + ei_pub)
        ci, k = KDF(ci, DH(self.ei, SERVER_PUBLIC), 2)
        enc_static = AEAD(k, 0, self.si_pub, hi)
        msg += enc_static
        hi = HASH(hi + enc_static)
        ci, k = KDF(ci, DH(self.si, SERVER_PUBLIC), 2)
        enc_ts = AEAD(k, 0, tai64n(), hi)
        msg += enc_ts
        hi = HASH(hi + enc_ts)
        mac1 = MAC(HASH(LABEL_MAC1 + SERVER_PUBLIC), msg)
        if corrupt_mac:
            mac1 = bytes([mac1[0] ^ 1]) + mac1[1:]
        msg += mac1 + b"\x00" * 16
        assert len(msg) == 148
        self.ci, self.hi = ci, hi
        return msg

    def consume_response(self, r):
        assert len(r) == 92, f"response length {len(r)}"
        assert r[0] == 2 and r[1:4] == b"\0\0\0"
        their, mine = struct.unpack("<II", r[4:12])
        assert mine == self.index, "receiver index mismatch"
        assert MAC(HASH(LABEL_MAC1 + self.si_pub), r[:60]) == r[60:76], "bad mac1 on response"
        er_pub, enc_empty = r[12:44], r[44:60]
        ci, hi = self.ci, self.hi
        ci = KDF(ci, er_pub, 1)[0]
        hi = HASH(hi + er_pub)
        ci = KDF(ci, DH(self.ei, er_pub), 1)[0]
        ci = KDF(ci, DH(self.si, er_pub), 1)[0]
        ci, tau, k = KDF(ci, b"\x00" * 32, 3)
        hi = HASH(hi + tau)
        assert AEAD_OPEN(k, 0, enc_empty, hi) == b""
        self.send_key, self.recv_key = KDF(ci, b"", 2)
        self.their_index = their
        self.counter = 0

    def handshake(self):
        self.sock.sendto(self.initiation(), (HOST, PORT))
        r, _ = self.sock.recvfrom(4096)
        self.consume_response(r)

    def data(self, payload, counter=None):
        n = self.counter if counter is None else counter
        if counter is None:
            self.counter += 1
        pad = (16 - len(payload) % 16) % 16
        return struct.pack("<BxxxIQ", 4, self.their_index, n) + AEAD(self.send_key, n, payload + b"\0" * pad, b"")

    def open_data(self, r):
        assert r[0] == 4
        idx, n = struct.unpack("<IQ", r[4:16])
        assert idx == self.index, "reply sent to wrong receiver index"
        return AEAD_OPEN(self.recv_key, n, r[16:], b"")


def ipv4_udp(src, dst, payload):
    udp = struct.pack(">HHHH", 50000, 62078, 8 + len(payload), 0) + payload
    total = 20 + len(udp)
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0x1234, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
    s = sum(struct.unpack(">10H", hdr))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return hdr[:10] + struct.pack(">H", ~s & 0xFFFF) + hdr[12:] + udp


def swapped(pkt):
    return pkt[:12] + pkt[16:20] + pkt[12:16] + pkt[20:]


def expect_silence(sock, name):
    try:
        sock.recvfrom(4096)
        check(name, False, "got a reply")
    except socket.timeout:
        check(name, True)


def main():
    derived = raw_pub(X25519PrivateKey.from_private_bytes(SERVER_PRIVATE_FOR_CHECK))
    check("server private key matches emp.conf public key", derived == SERVER_PUBLIC)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.0)

    c = Client(sock)
    try:
        c.handshake()
        check("handshake", True)
    except Exception as e:
        check("handshake", False, repr(e))
        return

    sock.sendto(c.data(b""), (HOST, PORT))
    expect_silence(sock, "keepalive gets no reply")

    for size in (0, 1, 15, 16, 100, 1372):
        pkt = ipv4_udp("10.7.0.10", "10.7.0.1", os.urandom(size))
        sock.sendto(c.data(pkt), (HOST, PORT))
        r, _ = sock.recvfrom(4096)
        pt = c.open_data(r)
        total = struct.unpack(">H", pt[2:4])[0]
        check(f"IPv4 reflect payload={size}", pt[:total] == swapped(pkt) and len(pt) % 16 == 0)

    # Replay of an old counter must be dropped.
    pkt = ipv4_udp("10.7.0.10", "10.7.0.1", b"replay")
    sock.sendto(c.data(pkt, counter=1), (HOST, PORT))
    expect_silence(sock, "replayed counter dropped")

    # Out-of-order (but in-window) counter is accepted.
    c.counter += 5
    sock.sendto(c.data(pkt, counter=c.counter - 2), (HOST, PORT))
    r, _ = sock.recvfrom(4096)
    check("out-of-order counter accepted", c.open_data(r)[:len(pkt)] == swapped(pkt))

    # IPv6 is ignored, like the Rust version.
    v6 = bytes([0x60]) + b"\0" * 39
    sock.sendto(c.data(v6), (HOST, PORT))
    expect_silence(sock, "IPv6 ignored")

    # Bad mac1 is dropped.
    bad = Client(sock)
    sock.sendto(bad.initiation(corrupt_mac=True), (HOST, PORT))
    expect_silence(sock, "initiation with bad mac1 dropped")

    # A different client key is refused.
    stranger = Client(sock, static_priv=os.urandom(32))
    sock.sendto(stranger.initiation(), (HOST, PORT))
    expect_silence(sock, "unknown client key refused")

    # Replayed initiation (same timestamp) is refused.
    again = Client(sock)
    init = again.initiation()
    sock.sendto(init, (HOST, PORT))
    sock.recvfrom(4096)
    sock.sendto(init, (HOST, PORT))
    expect_silence(sock, "replayed initiation refused")

    # Rekey: new session works, old session still decrypts.
    time.sleep(0.01)
    old_send, old_index, old_recv, old_counter = c.send_key, c.their_index, c.recv_key, c.counter
    c2 = Client(sock)
    c2.handshake()
    pkt = ipv4_udp("10.7.0.10", "10.7.0.1", b"after rekey")
    sock.sendto(c2.data(pkt), (HOST, PORT))
    r, _ = sock.recvfrom(4096)
    check("new session after rekey", c2.open_data(r)[:len(pkt)] == swapped(pkt))
    sock.sendto(c.data(pkt), (HOST, PORT))
    r, _ = sock.recvfrom(4096)
    check("previous session still works", c.open_data(r)[:len(pkt)] == swapped(pkt))

    # Throughput: 3000 full-size packets, pipelined in a window of 64.
    payload = os.urandom(1372)
    pkt = ipv4_udp("10.7.0.10", "10.7.0.1", payload)
    want = swapped(pkt)
    count, inflight, got, bad_count = 3000, 0, 0, 0
    sent = 0
    t0 = time.time()
    while got + bad_count < count:
        while sent < count and inflight < 64:
            sock.sendto(c2.data(pkt), (HOST, PORT))
            sent += 1
            inflight += 1
        try:
            r, _ = sock.recvfrom(4096)
        except socket.timeout:
            break
        inflight -= 1
        if c2.open_data(r)[:len(pkt)] == want:
            got += 1
        else:
            bad_count += 1
    elapsed = time.time() - t0
    mbps = got * len(pkt) / elapsed / 1e6
    check("throughput run", got == count and bad_count == 0, f"{got}/{count} echoed, {mbps:.1f} MB/s")

    print(f"\n{failures} failure(s)")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
