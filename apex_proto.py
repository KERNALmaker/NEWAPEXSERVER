"""APEX server-side cryptography and token primitives (stdlib only).

Implements:
  * ECDH / ECDSA on NIST P-256 (secp256r1)
  * RFC 6979 deterministic ECDSA signing
  * AES-256-GCM (for the custom encrypted transport envelope)
  * HKDF-SHA256
  * signed, fixed-layout session and feature grant tokens

No third-party packages are required so the Railway service only needs Flask.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time

# ---------------------------------------------------------------------------
# P-256
# ---------------------------------------------------------------------------
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
G = (GX, GY)


def _inv(a: int, m: int) -> int:
    return pow(a % m, -1, m)


def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = ((3 * x1 * x1 + A) * _inv(2 * y1, P)) % P
    else:
        lam = ((y2 - y1) * _inv(x2 - x1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k: int, point=G):
    if k <= 0 or k >= N:
        k %= N
        if k == 0:
            return None
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def point_valid(pt) -> bool:
    if not pt:
        return False
    x, y = pt
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_to_raw(pt) -> bytes:
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def raw_to_point(raw: bytes):
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 65 or raw[0] != 4:
        return None
    pt = (int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:65], "big"))
    return pt if point_valid(pt) else None


def spki_from_raw(raw: bytes) -> bytes:
    """Wrap an uncompressed P-256 point in X.509 SubjectPublicKeyInfo DER."""
    return bytes.fromhex(
        "3059301306072a8648ce3d020106082a8648ce3d030107034200"
    ) + raw


def raw_from_spki(der: bytes):
    if not isinstance(der, (bytes, bytearray)) or len(der) != 91:
        return None
    if not der.startswith(bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")):
        return None
    return raw_to_point(bytes(der[26:]))


def ecdh(private_d: int, peer_raw: bytes):
    peer = raw_to_point(peer_raw)
    if peer is None:
        return None
    shared_pt = scalar_mult(private_d, peer)
    if shared_pt is None:
        return None
    return shared_pt[0].to_bytes(32, "big")


def _rfc6979_k(d: int, digest: bytes) -> int:
    """RFC 6979 deterministic nonce for P-256 / SHA-256."""
    x = d.to_bytes(32, "big")
    h1 = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    V = b"\x01" * 32
    K = b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x + h1, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + h1, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, "big")
        if 1 <= k < N:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def _der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def ecdsa_sign(d: int, payload: bytes) -> bytes:
    """Sign payload with SHA-256 + ECDSA; return ASN.1 DER signature."""
    digest = hashlib.sha256(payload).digest()
    z = int.from_bytes(digest, "big")
    k = _rfc6979_k(d, digest)
    R = scalar_mult(k, G)
    r = R[0] % N
    s = (_inv(k, N) * (z + r * d)) % N
    if r == 0 or s == 0:
        raise RuntimeError("bad ECDSA nonce")
    if s > N // 2:
        s = N - s  # low-S form (accepted by Android JCA)
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def ecdsa_verify(pub_xy, payload: bytes, der: bytes) -> bool:
    """Verification helper (used by protocol self-tests)."""
    x, y = pub_xy
    try:
        if len(der) < 8 or der[0] != 0x30 or der[1] != len(der) - 2:
            return False
        i = 2
        if der[i] != 2:
            return False
        rlen = der[i + 1]
        r = int.from_bytes(der[i + 2:i + 2 + rlen], "big")
        i += 2 + rlen
        if der[i] != 2:
            return False
        slen = der[i + 1]
        s = int.from_bytes(der[i + 2:i + 2 + slen], "big")
        if not (1 <= r < N and 1 <= s < N):
            return False
        z = int.from_bytes(hashlib.sha256(payload).digest(), "big")
        w = _inv(s, N)
        u1, u2 = (z * w) % N, (r * w) % N
        pt = point_add(scalar_mult(u1, G), scalar_mult(u2, (x, y)))
        return pt is not None and pt[0] % N == r
    except Exception:
        return False


# ---------------------------------------------------------------------------
# AES-256-GCM
# ---------------------------------------------------------------------------
_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _aes_key_expand(key: bytes):
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    w = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    rcon_i = 1
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[rcon_i], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
            rcon_i += 1
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    return w


def _aes_encrypt_block(block: bytes, w) -> bytes:
    s = list(block)
    def add_round_key(rnd):
        for c in range(4):
            for r in range(4):
                s[4 * c + r] ^= w[4 * rnd + c][r]
    add_round_key(0)
    for rnd in range(1, 15):
        # SubBytes + ShiftRows
        ns = [0] * 16
        for c in range(4):
            for r in range(4):
                ns[4 * c + r] = _SBOX[s[4 * ((c + r) % 4) + r]]
        s = ns
        if rnd != 14:
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                s[4 * c + 0] = a[0] ^ t ^ _xtime(a[0] ^ a[1])
                s[4 * c + 1] = a[1] ^ t ^ _xtime(a[1] ^ a[2])
                s[4 * c + 2] = a[2] ^ t ^ _xtime(a[2] ^ a[3])
                s[4 * c + 3] = a[3] ^ t ^ _xtime(a[3] ^ a[0])
        add_round_key(rnd)
    return bytes(s)


def _gf_mul(x: int, y: int) -> int:
    z, v = 0, x
    for i in range(128):
        if (y >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return z


def _ghash(h: int, aad: bytes, ct: bytes) -> bytes:
    def blocks(data: bytes):
        for i in range(0, len(data), 16):
            b = data[i:i + 16]
            if len(b) < 16:
                b = b + b"\x00" * (16 - len(b))
            yield int.from_bytes(b, "big")
    y = 0
    for b in blocks(aad):
        y = _gf_mul(y ^ b, h)
    for b in blocks(ct):
        y = _gf_mul(y ^ b, h)
    lenblock = (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    y = _gf_mul(y ^ int.from_bytes(lenblock, "big"), h)
    return y.to_bytes(16, "big")


def _gcm_ctr(key: bytes, nonce: bytes, data: bytes, start_counter: int = 2) -> bytes:
    w = _aes_key_expand(key)
    out = bytearray()
    ctr = start_counter
    for i in range(0, len(data), 16):
        ks = _aes_encrypt_block(nonce + ctr.to_bytes(4, "big"), w)
        chunk = data[i:i + 16]
        out.extend(a ^ b for a, b in zip(chunk, ks))
        ctr = (ctr + 1) & 0xFFFFFFFF
    return bytes(out)


def aes_gcm_encrypt(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes):
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be 12 bytes")
    w = _aes_key_expand(key)
    h = int.from_bytes(_aes_encrypt_block(b"\x00" * 16, w), "big")
    ct = _gcm_ctr(key, nonce, plaintext, 2)
    s = _ghash(h, aad, ct)
    e0 = _aes_encrypt_block(nonce + b"\x00\x00\x00\x01", w)
    tag = bytes(a ^ b for a, b in zip(s, e0))
    return ct, tag


def aes_gcm_decrypt(key: bytes, nonce: bytes, aad: bytes, ct: bytes, tag: bytes):
    if len(nonce) != 12 or len(tag) != 16:
        return None
    w = _aes_key_expand(key)
    h = int.from_bytes(_aes_encrypt_block(b"\x00" * 16, w), "big")
    s = _ghash(h, aad, ct)
    e0 = _aes_encrypt_block(nonce + b"\x00\x00\x00\x01", w)
    expected = bytes(a ^ b for a, b in zip(s, e0))
    if not hmac.compare_digest(expected, tag):
        return None
    return _gcm_ctr(key, nonce, ct, 2)


# ---------------------------------------------------------------------------
# KDF / helpers
# ---------------------------------------------------------------------------
def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, counter = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def b64u_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64u_decode(s: str) -> bytes:
    s = str(s)
    return base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))


def now_s() -> int:
    return int(time.time())


def now_ms() -> int:
    return int(time.time() * 1000)


def rand_bytes(n: int) -> bytes:
    return secrets.token_bytes(n)


def rand_hex(n: int) -> str:
    return secrets.token_hex(n)


# ---------------------------------------------------------------------------
# Server signing key
# ---------------------------------------------------------------------------
def load_signing_key(path: str, env_value: str | None = None) -> dict:
    if env_value:
        k = json.loads(env_value)
        return {"d": int(k["d"], 16), "x": int(k["x"], 16), "y": int(k["y"], 16)}
    with open(path, "r", encoding="utf-8") as f:
        k = json.load(f)
    d = int(k["d"], 16)
    pt = scalar_mult(d, G)
    if pt is None:
        raise ValueError("invalid signing key")
    return {"d": d, "x": pt[0], "y": pt[1]}


def generate_signing_key() -> dict:
    d = secrets.randbelow(N - 1) + 1
    pt = scalar_mult(d, G)
    return {
        "d": d.to_bytes(32, "big").hex(),
        "x": pt[0].to_bytes(32, "big").hex(),
        "y": pt[1].to_bytes(32, "big").hex(),
    }


# ---------------------------------------------------------------------------
# Tokens: fixed 99-byte payload + ECDSA SHA-256 DER signature
# ---------------------------------------------------------------------------
TOKEN_VER = 1
TOKEN_SESSION = ord("S")
TOKEN_GRANT = ord("G")
TOKEN_PAYLOAD_LEN = 99


def token_sign(key: dict, payload: bytes) -> str:
    if len(payload) != TOKEN_PAYLOAD_LEN:
        raise ValueError("token payload must be 99 bytes")
    sig = ecdsa_sign(key["d"], payload)
    return b64u_encode(payload) + "." + b64u_encode(sig)


def _common_prefix(ttype: int, sid: bytes, hid: bytes, install: bytes,
                   field: bytes, attr: int, iat: int, exp: int, nonce: bytes) -> bytes:
    if len(sid) != 16 or len(hid) != 16 or len(install) != 16 or len(field) != 16 or len(nonce) != 16:
        raise ValueError("bad token field size")
    return (bytes([TOKEN_VER, ttype]) + sid + hid + install + field +
            bytes([attr & 0xFF]) + struct.pack(">QQ", iat, exp) + nonce)


def make_session_token(key: dict, sid_hex: str, hid_hex: str, install_hex: str,
                       cert16: bytes, tier: str, iat: int | None = None,
                       ttl: int = 300) -> tuple[str, int]:
    iat = int(iat if iat is not None else now_s())
    exp = iat + int(ttl)
    payload = _common_prefix(TOKEN_SESSION, bytes.fromhex(sid_hex), bytes.fromhex(hid_hex),
                             bytes.fromhex(install_hex), cert16,
                             1 if tier == "paid" else 0, iat, exp, rand_bytes(16))
    return token_sign(key, payload), exp


def feature_hash(feature: str) -> bytes:
    return hashlib.sha256(b"apex-feature:" + feature.encode("utf-8")).digest()[:16]


def make_grant_token(key: dict, sid_hex: str, hid_hex: str, install_hex: str,
                     feature: str, action: str, ttl: int = 15) -> tuple[str, int, str]:
    iat = now_s()
    exp = iat + int(ttl)
    jti = rand_bytes(16)
    attr = 1 if str(action).lower() == "on" else 0
    payload = _common_prefix(TOKEN_GRANT, bytes.fromhex(sid_hex), bytes.fromhex(hid_hex),
                             bytes.fromhex(install_hex), feature_hash(feature),
                             attr, iat, exp, jti)
    return token_sign(key, payload), exp, jti.hex()


def parse_token_payload(token: str) -> bytes | None:
    try:
        p, s = token.split(".", 1)
        payload = b64u_decode(p)
        sig = b64u_decode(s)
        if len(payload) != TOKEN_PAYLOAD_LEN or not sig:
            return None
        return payload
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Custom encrypted transport envelope
# ---------------------------------------------------------------------------
ENV_REQ_MAGIC = b"AXQ1"
ENV_RESP_MAGIC = b"AXS1"
HANDSHAKE_CONTEXT = b"APEX-HS1"
HS_SALT_CONTEXT = b"APEX-HSALT1"


def derive_transport_key(shared_x: bytes, cid: bytes, hid: bytes, cpub: bytes, spub: bytes) -> bytes:
    salt = hashlib.sha256(HS_SALT_CONTEXT + cid + hid + cpub + spub).digest()
    return hkdf_sha256(shared_x, salt, b"APEX-TRANSPORT-v1", 32)


def handshake_sign_payload(cid: bytes, hid: bytes, cpub: bytes, spub: bytes) -> bytes:
    return HANDSHAKE_CONTEXT + hid + cid + cpub + spub


def transport_req_key(k: bytes, hid: bytes) -> bytes:
    return hkdf_sha256(k, hid, b"apex-req-v1", 32)


def transport_resp_key(k: bytes, hid: bytes) -> bytes:
    return hkdf_sha256(k, hid, b"apex-resp-v1", 32)


def envelope_aad(direction: str, path: str, hid: bytes, seq: int) -> bytes:
    return b"AXE1|" + direction.encode("ascii") + b"|" + path.encode("utf-8") + b"|" + hid + struct.pack(">I", seq)


def seal_envelope(k: bytes, hid: bytes, seq: int, direction: str, path: str,
                  plaintext: bytes, magic: bytes) -> bytes:
    key = transport_req_key(k, hid) if direction == "req" else transport_resp_key(k, hid)
    nonce = rand_bytes(12)
    ct, tag = aes_gcm_encrypt(key, nonce, envelope_aad(direction, path, hid, seq), plaintext)
    return magic + hid + struct.pack(">I", seq) + nonce + ct + tag


def open_envelope(k: bytes, frame: bytes, direction: str, path: str, magic: bytes):
    if not isinstance(frame, (bytes, bytearray)) or len(frame) < 4 + 16 + 4 + 12 + 16:
        return None
    if bytes(frame[:4]) != magic:
        return None
    hid = bytes(frame[4:20])
    seq = struct.unpack(">I", frame[20:24])[0]
    nonce = bytes(frame[24:36])
    ct = bytes(frame[36:-16])
    tag = bytes(frame[-16:])
    key = transport_req_key(k, hid) if direction == "req" else transport_resp_key(k, hid)
    pt = aes_gcm_decrypt(key, nonce, envelope_aad(direction, path, hid, seq), ct, tag)
    if pt is None:
        return None
    return hid, seq, pt
