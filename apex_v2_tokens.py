"""Signed compact tokens and canonical request signing for APEX V2.

Uses the existing pure-Python P-256 primitives in apex_proto so the server
does not gain a second cryptography dependency. Tokens are JWS-like compact
strings: base64url(header).base64url(payload).base64url(DER signature).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

import apex_proto as P

TOKEN_VERSION = 2
ACCESS_TTL = 600
REFRESH_GRACE = 24 * 3600
GRANT_TTL = 15
CONFIG_TTL = 300
CHALLENGE_TTL = 60
RESPONSE_TTL = 120
CLOCK_LEEWAY = 60

_HEADER_FIELDS = {"alg", "typ", "kid", "v"}
_B64_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


class TokenError(ValueError):
    """Raised when a compact token or envelope is malformed or untrusted."""


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(value, expected_len: int | None = None) -> bytes:
    if not isinstance(value, str) or not value:
        raise TokenError("empty base64url value")
    if len(value) > 8192 or any(ch not in _B64_CHARS for ch in value):
        raise TokenError("invalid base64url characters")
    if len(value) % 4 == 1:
        raise TokenError("invalid base64url length")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except Exception as exc:
        raise TokenError("invalid base64url") from exc
    # Reject non-canonical encodings (leftover bits) and embedded padding.
    if b64u_encode(raw) != value:
        raise TokenError("non-canonical base64url")
    if expected_len is not None and len(raw) != expected_len:
        raise TokenError("unexpected decoded length")
    return raw


def _json_no_duplicates(data: bytes) -> dict:
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise TokenError("duplicate JSON key")
            out[key] = value
        return out

    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=pairs)
    except TokenError:
        raise
    except Exception as exc:
        raise TokenError("invalid JSON") from exc
    if not isinstance(value, dict):
        raise TokenError("JSON object required")
    return value


def canonical_json(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def der_parts(der: bytes) -> tuple[int, int]:
    """Parse a strict two-integer DER ECDSA signature."""
    if not isinstance(der, (bytes, bytearray)) or len(der) < 8 or len(der) > 80:
        raise TokenError("bad DER length")
    der = bytes(der)
    if der[0] != 0x30 or der[1] != len(der) - 2:
        raise TokenError("bad DER sequence")
    i = 2
    values = []
    for _ in range(2):
        if i + 2 > len(der) or der[i] != 0x02:
            raise TokenError("bad DER integer")
        length = der[i + 1]
        if length == 0 or length > 33 or i + 2 + length > len(der):
            raise TokenError("bad DER integer length")
        raw = der[i + 2:i + 2 + length]
        if raw[0] & 0x80:
            raise TokenError("negative DER integer")
        if len(raw) > 1 and raw[0] == 0 and not (raw[1] & 0x80):
            raise TokenError("non-minimal DER integer")
        values.append(int.from_bytes(raw, "big"))
        i += 2 + length
    if i != len(der):
        raise TokenError("trailing DER data")
    return values[0], values[1]


def low_s_check(der: bytes) -> None:
    r, s = der_parts(der)
    if not (1 <= r < P.N and 1 <= s <= P.N // 2):
        raise TokenError("non-canonical ECDSA signature")


def sign_compact(typ: str, payload: dict, key: dict, kid: str) -> str:
    header = {"alg": "ES256", "typ": typ, "kid": kid, "v": TOKEN_VERSION}
    h = b64u_encode(canonical_json(header))
    p = b64u_encode(canonical_json(payload))
    signing_input = (h + "." + p).encode("ascii")
    sig = P.ecdsa_sign(key["d"], signing_input)
    low_s_check(sig)
    return h + "." + p + "." + b64u_encode(sig)


def verify_compact(token: str, pubkeys: dict, expected_typ: str | None = None,
                   now_s: int | None = None, check_time: bool = True,
                   leeway: int = CLOCK_LEEWAY):
    """Verify a compact token and return (header, payload).

    pubkeys maps kid -> (x, y) public coordinates. check_time=False is used
    only by refresh, which applies REFRESH_GRACE itself.
    """
    if not isinstance(token, str) or token.count(".") != 2 or len(token) > 16384:
        raise TokenError("malformed token")
    h_b64, p_b64, s_b64 = token.split(".")
    header = _json_no_duplicates(b64u_decode(h_b64))
    payload = _json_no_duplicates(b64u_decode(p_b64))
    sig = b64u_decode(s_b64)
    if set(header.keys()) != _HEADER_FIELDS:
        raise TokenError("unexpected header fields")
    if header.get("alg") != "ES256" or header.get("v") != TOKEN_VERSION:
        raise TokenError("unsupported token algorithm/version")
    if not isinstance(header.get("kid"), str) or not header["kid"]:
        raise TokenError("missing key id")
    if expected_typ is not None and header.get("typ") != expected_typ:
        raise TokenError("unexpected token type")
    if header.get("typ") not in {"APEX-ENT", "APEX-GRT", "APEX-CFG", "APEX-CHL", "APEX-RES"}:
        raise TokenError("unknown token type")
    pub = pubkeys.get(header["kid"])
    if not pub:
        raise TokenError("unknown key id")
    signing_input = (h_b64 + "." + p_b64).encode("ascii")
    if not P.ecdsa_verify(pub, signing_input, sig):
        raise TokenError("bad signature")
    low_s_check(sig)
    if payload.get("v") != TOKEN_VERSION:
        raise TokenError("unsupported payload version")
    now = int(time.time() if now_s is None else now_s)
    for field in ("iat", "exp"):
        value = payload.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise TokenError(f"invalid {field}")
    if payload["exp"] <= payload["iat"]:
        raise TokenError("invalid token lifetime")
    if check_time:
        if payload["exp"] <= now:
            raise TokenError("token expired")
        iat = payload["iat"]
        nbf = payload.get("nbf", iat)
        if not isinstance(nbf, int) or isinstance(nbf, bool):
            raise TokenError("invalid nbf")
        if iat > now + leeway or nbf > now + leeway:
            raise TokenError("token not yet valid")
        if payload["exp"] > payload["iat"] + max(ACCESS_TTL, REFRESH_GRACE) + leeway:
            raise TokenError("token lifetime too long")
    return header, payload


def kref(secret: bytes, license_key: str) -> str:
    digest = hmac.new(secret, ("apex-kref-v1:" + license_key.upper()).encode("utf-8"), hashlib.sha256).digest()
    return b64u_encode(digest[:16])


def public_key_entry(kid: str, x: int, y: int) -> dict:
    return {
        "kid": kid,
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "x": b64u_encode(x.to_bytes(32, "big")),
        "y": b64u_encode(y.to_bytes(32, "big")),
        "x_hex": x.to_bytes(32, "big").hex(),
        "y_hex": y.to_bytes(32, "big").hex(),
    }
