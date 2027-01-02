"""Canonical device request signatures for APEX V2."""
from __future__ import annotations

import hashlib
import time

import apex_proto as P
import apex_v2_tokens as T

MAX_CLOCK_SKEW_MS = 120_000
HEADER_NAMES = (
    "X-Apex-Key-Id",
    "X-Apex-Timestamp",
    "X-Apex-Nonce",
    "X-Apex-Signature",
    "X-Apex-Install",
)


class RequestAuthError(ValueError):
    """Malformed, stale or invalid device-signed request."""


def spki_from_b64(value: str) -> tuple[bytes, str, tuple[int, int]]:
    der = T.b64u_decode(value, expected_len=91)
    point = P.raw_from_spki(der)
    if point is None:
        raise RequestAuthError("invalid device public key")
    thumb = T.b64u_encode(hashlib.sha256(der).digest())
    return der, thumb, point


def thumb_from_spki(der: bytes) -> str:
    return T.b64u_encode(hashlib.sha256(der).digest())


def canonical_request(method: str, path: str, timestamp_ms: int, nonce: str,
                      body_sha256_hex: str, token_jti: str = "-") -> bytes:
    return "\n".join(
        (
            "APEXREQ1",
            str(method or "").upper(),
            str(path or ""),
            str(int(timestamp_ms)),
            str(nonce or ""),
            str(body_sha256_hex or ""),
            str(token_jti or "-"),
        )
    ).encode("utf-8")


def verify_request_headers(headers, method: str, path: str, raw_body: bytes,
                           spki_der: bytes, point: tuple[int, int],
                           token_jti: str = "-", now_ms: int | None = None,
                           check_timestamp: bool = True) -> dict:
    """Verify X-Apex-* headers against the canonical request.

    The caller must already have consumed the nonce/challenge exactly once;
    this function only verifies the signature, timestamp and key id.
    """
    get = {str(k).lower(): str(v or "") for k, v in dict(headers).items()}
    thumb = thumb_from_spki(spki_der)
    try:
        key_id = get["x-apex-key-id"]
        timestamp = int(get["x-apex-timestamp"])
        nonce = get["x-apex-nonce"]
        sig = T.b64u_decode(get["x-apex-signature"])
    except (KeyError, ValueError) as exc:
        raise RequestAuthError("missing or invalid request signature headers") from exc
    if key_id != thumb:
        raise RequestAuthError("key id does not match device public key")
    nonce_raw = T.b64u_decode(nonce, expected_len=16)
    if T.b64u_encode(nonce_raw) != nonce:
        raise RequestAuthError("invalid nonce")
    now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if check_timestamp and abs(now - timestamp) > MAX_CLOCK_SKEW_MS:
        raise RequestAuthError("stale request timestamp")
    body_hash = hashlib.sha256(raw_body or b"").hexdigest()
    canonical = canonical_request(method, path, timestamp, nonce, body_hash, token_jti)
    if not P.ecdsa_verify(point, canonical, sig):
        raise RequestAuthError("invalid request signature")
    try:
        T.low_s_check(sig)
    except T.TokenError as exc:
        raise RequestAuthError("non-canonical request signature") from exc
    return {
        "thumb": thumb,
        "timestamp": timestamp,
        "nonce": nonce,
        "install": get.get("x-apex-install", ""),
        "token_jti": token_jti,
    }


def spki_b64_from_der(der: bytes) -> str:
    return T.b64u_encode(der)
