"""Server-side authentication, heartbeat and feature-token service.

Implements the APEX v2 client protocol on top of the existing NDX PANEL database:

  POST /api/v1/public/handshake   P-256 ECDH handshake (server ephemeral key + signature)
  POST /api/v1/public/gate        AES-256-GCM sealed envelope for every client operation

All request/response bodies on /gate are encrypted and authenticated with keys derived
from the handshake; every operation is bound to a strictly increasing sequence number
stored in SQLite (safe with multiple gunicorn workers). Critical feature logic (the
built-in patch descriptors) lives only on the server and is released only to a
session that presents a valid server-signed feature grant.

Patches are now organised into dedicated sections by category:
  - memory : AIM AWM, FAST SWITCH, FAST RELOAD (byte-pattern search/replace)
  - location : WHITE / PINK LOCATION (pdcache hash swaps via locholo action)
  - holo : WHITE HOLOGRAM / HOLOGRAM FFI (legacy pdcache hash references)
"""
from __future__ import annotations

from apex_switches import HOLO_OLD, PINK_OLD

import hashlib
import json
import os
import secrets
import time
from functools import wraps
from pathlib import Path

from flask import Blueprint, Response, jsonify, request

import apex_proto as P
from apex_settings import update_section, maintenance_section

BASE_DIR = Path(__file__).resolve().parent
GATE_PATH = "/api/v1/public/gate"
SESSION_TTL = 300
GRANT_TTL = 15
HANDSHAKE_TTL = 900
HEARTBEAT_SEC = 20
MAX_FRAME = 131072

# -------------------------------
# Memory patches (search/replace hex pairs)
# -------------------------------
_MEMORY_PATCHES: dict[str, list[dict[str, str]]] = {
    "aim_awm": [
        {
            "search": "E1031FAA9385E197801F00B4087040F9F60300AA881C00B40B5140BD6821201EC01E0054",
            "replace": "E1031FAA9385E1970B102E1E0C102C1E0D102C1E040000140B5140BD6821201EC01E0054",
        },
        {
            "search": "A01B0036C87240F9E84F00B4600240F90C5540BD0D6540BD84798694680240F9",
            "replace": "A01B00361F2003D51F2003D5600240F91F2003D51F2003D584798694680240F9",
        },
    ],
    "fast_switch": [
        {
            "search": "E80F1AFCFE6F01A9FA6702A9F85F03A9F65704A9F44F05A975D60190A80A4E39081CA04EF40301AA",
            "replace": "C0035FD6FE6F01A9FA6702A9F85F03A9F65704A9F44F05A975D60190A80A4E39081CA04EF40301AA",
        },
    ],
    "fast_reload": [
        {
            "search": "E80F1EFCFE0700F9F44F01A9F30300AAE0948A524000A072E1031FAA2520589480010036E0948A52",
            "replace": "0859A8520001271EC0035FD6F30300AAE0948A524000A072E1031FAA2520589480010036E0948A52",
        },
        {
            "search": "E80F1EFCFE4F01A9F30300AA60108552E1031FAAA2F655944001003660108552E1031FAACBF65594",
            "replace": "0859A8520001271EC0035FD6F30300AA60108552E1031FAAA2F655944001003660108552E1031FAACBF65594",
        },
    ],
}

# -------------------------------
# Location patch descriptors (pdcache hash references)
# These are not byte-pattern search/replace; the action = locholo swaps the
# pdcache hash referenced by the switch.  The original hash is stored in
# holoOld for roll-back / OFF restoration.
# -------------------------------
_LOCATION_HASHES: dict[str, str] = {
    "white_location_ffmax": HOLO_OLD,          # "a556904173b3c9f4bbda0fc38d2e760a"
    "pink_location_ffmax": PINK_OLD,          # "f00cef0f0b1ba2647be6f2e521768a72"
    "white_location_ffi": HOLO_OLD,
    "pink_location_ffi": PINK_OLD,
}

# -------------------------------
# Hologram patch descriptors (legacy pdcache hash references)
# The hologram action writes a fixed legacy hash; holoOld stores the original
# for OFF‑restoration.  These are not search/replace in the same sense as memory
# patches – they are single‑hash overrides.
# -------------------------------
_HOLO_HASHES: dict[str, str] = {
    "holo": HOLO_OLD,          # "a556904173b3c9f4bbda0fc38d2e760a"
    "holo_ffi": HOLO_OLD,
}

BUILTIN_PKG = {"ffmax": "com.dts.freefiremax", "ffi": "com.garena.game.ffi"}

# APK signer certificate SHA-256 prefixes (first 16 bytes, hex) accepted by the
# encrypted client protocol. Any tampered/re-signed build is rejected server-side.
DEFAULT_ALLOWED_CERTS = {
    "a40da80a59d170caa950cf15c18c454d",  # APEX V2 release/testkey signing cert
    "5d6a7ad652116fcebc08735cf54f617b",  # original APEX V2 cert (upgrade compatibility)
}


def _allowed_certs():
    allowed = set(DEFAULT_ALLOWED_CERTS)
    for item in str(os.environ.get("APEX_ALLOWED_CERTS", "")).split(","):
        value = item.strip().lower()
        if len(value) == 32 and all(ch in "0123456789abcdef" for ch in value):
            allowed.add(value)
    return allowed


def _now_s() -> int:
    return int(time.time())


def _now_ms() -> int:
    return int(time.time() * 1000)


def _b64d(value) -> bytes | None:
    try:
        return P.b64u_decode(str(value or ""))
    except Exception:
        return None


def _paid_required(sw: dict) -> bool:
    def norm(v):
        return " ".join(str(v or "").lower().replace("+", " ").replace("-", " ").replace("_", " ").split())

    rt = norm(sw.get("requiredTier"))
    ac = norm(sw.get("access"))
    return rt in ("paid", "paid only") or ac in ("paid", "paid only")


def _parse_token(token: str):
    """Return (claims dict, payload bytes, signature bytes) or None if malformed."""
    if not isinstance(token, str) or "." not in token:
        return None
    try:
        p64, s64 = token.split(".", 1)
        payload = P.b64u_decode(p64)
        sig = P.b64u_decode(s64)
    except Exception:
        return None
    if len(payload) != P.TOKEN_PAYLOAD_LEN or not sig:
        return None
    if payload[0] != P.TOKEN_VER:
        return None
    claims = {
        "type": payload[1],
        "sid": payload[2:18].hex(),
        "hid": payload[18:34].hex(),
        "install": payload[34:50].hex(),
        "field": payload[50:66],
        "attr": payload[66],
        "iat": int.from_bytes(payload[67:75], "big"),
        "exp": int.from_bytes(payload[75:83], "big"),
        "nonce": payload[83:99].hex(),
    }
    return claims, payload, sig


def create_apex_auth_blueprint(db, read_settings, all_switches, decrypt_json, encrypt_json, auth_db=None, audit=None):
    bp = Blueprint("apex_auth", __name__)
    if auth_db is None:
        auth_db = db

    def alog(category, action, **kw):
        if audit is not None:
            audit.record(category, action, **kw)

    def secret_ref(value, length=12):
        return hashlib.sha256(str(value or "").encode("utf-8")).hexdigest()[:length]

    def mask_key(key):
        key = str(key or "")
        if len(key) <= 10:
            return "key:" + secret_ref(key, 8)
        return key[:4] + "…" + key[-4:]
    key = P.load_signing_key(
        str(BASE_DIR / "apex_signing_key.json"),
        os_environ_signing_key(),
    )
    pub_xy = (key["x"], key["y"])

    with auth_db() as con:
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS apex_handshakes (
              hid TEXT PRIMARY KEY,
              k TEXT NOT NULL,
              exp INTEGER NOT NULL,
              install TEXT NOT NULL DEFAULT '',
              cert TEXT NOT NULL DEFAULT '',
              last_seq INTEGER NOT NULL DEFAULT 0,
              created INTEGER NOT NULL
            )
            """
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS apex_sessions (
              sid TEXT PRIMARY KEY,
              hid TEXT NOT NULL,
              install TEXT NOT NULL,
              cert TEXT NOT NULL,
              tier TEXT NOT NULL,
              key_hash TEXT NOT NULL DEFAULT '',
              exp INTEGER NOT NULL,
              last_seen INTEGER NOT NULL,
              active INTEGER NOT NULL DEFAULT 1
            )
            """
        )
        con.execute("CREATE INDEX IF NOT EXISTS idx_apex_hs_exp ON apex_handshakes(exp)")

    def _token_valid(acon, token: str, hid_hex: str, expected_type: int, need_session: bool = True):
        """Verify token signature + claims + (optionally) the session row."""
        parsed = _parse_token(token)
        if not parsed:
            return None
        claims, payload, sig = parsed
        if claims["type"] != expected_type:
            return None
        if claims["field"].hex() not in _allowed_certs():
            return None
        try:
            if not P.ecdsa_verify(pub_xy, payload, sig):
                return None
        except Exception:
            return None
        now = _now_s()
        if claims["exp"] <= now or claims["iat"] > now + 60:
            return None
        if claims["hid"] != hid_hex:
            return None
        if expected_type == P.TOKEN_SESSION:
            hs = acon.execute("SELECT install, cert, exp FROM apex_handshakes WHERE hid=?", (hid_hex,)).fetchone()
            if not hs or not hs["install"] or claims["install"] != hs["install"] or claims["field"].hex() != hs["cert"]:
                return None
            if hs["exp"] < now:
                return None
            if need_session:
                row = acon.execute(
                    "SELECT sid, hid, install, cert, tier, exp, active FROM apex_sessions WHERE sid=?",
                    (claims["sid"],),
                ).fetchone()
                if not row or not row["active"] or row["exp"] <= now:
                    return None
                if row["hid"] != hid_hex or row["install"] != claims["install"] or row["cert"] != claims["field"].hex():
                    return None
                if row["tier"] != ("paid" if claims["attr"] & 1 else "free"):
                    return None
        return claims

    def _new_session_token(acon, sid: str, hid: str, install: str, cert: str, tier: str):
        token, exp = P.make_session_token(
            key, sid, hid, install, bytes.fromhex(cert), tier, ttl=SESSION_TTL
        )
        now = _now_s()
        acon.execute(
            "INSERT INTO apex_sessions(sid,hid,install,cert,tier,key_hash,exp,last_seen,active) "
            "VALUES(?,?,?,?,?,?,?,?,1) ON CONFLICT(sid) DO UPDATE SET "
            "hid=excluded.hid, install=excluded.install, cert=excluded.cert, tier=excluded.tier, "
            "exp=excluded.exp, last_seen=excluded.last_seen, active=1",
            (sid, hid, install, cert, tier, "", exp, now),
        )
        return token, exp

    def _handle_verify(con, op: dict) -> dict:
        key_str = str(op.get("key", "")).strip().upper()
        device = "".join(c for c in str(op.get("device_id", "")).lower() if c.isalnum() or c in "_-")
        install = "".join(c for c in str(op.get("install", "")).lower() if c in "0123456789abcdef")
        cert = "".join(c for c in str(op.get("cert", "")).lower() if c in "0123456789abcdef")
        now = _now_ms()
        status_settings = read_settings(con)
        base_resp = {
            "valid": False,
            "status": "invalid_request",
            "message": "Key is required.",
            "tier": "free",
            "expiresAt": 0,
            "unlimited": True,
            "note": "",
            "deviceId": device,
            "serverTime": now,
            "retryAfter": 0,
            "heartbeat": HEARTBEAT_SEC,
            "update": update_section(status_settings.get("update")),
            "maintenance": maintenance_section(status_settings.get("maintenance")),
        }
        if not key_str:
            return base_resp
        if len(install) != 32 or len(cert) != 32:
            base_resp["message"] = "Device binding is required."
            return base_resp
        if cert not in _allowed_certs():
            base_resp.update(status="integrity", message="Unsupported app signature.")
            return base_resp
        row = con.execute("SELECT data FROM licenses WHERE key=?", (key_str,)).fetchone()
        if not row:
            base_resp.update(status="not_found", message="Invalid key.")
            return base_resp
        d = decrypt_json(row["data"], f"license:{key_str}")
        tier = "paid" if d.get("tier") == "paid" else "free"
        exp = int(d.get("expiresAt", 0) or 0)
        unlimited = bool(d.get("unlimited", True))
        base_resp.update(tier=tier, expiresAt=exp, unlimited=unlimited, note=str(d.get("note", "")))
        if not d.get("active", False):
            base_resp.update(status="disabled", message="Key disabled.")
            return base_resp
        if exp > 0 and now >= exp:
            base_resp.update(status="expired", message="Key expired.")
            return base_resp
        allowed = [x.strip().lower() for x in str(d.get("deviceId", "")).split(",") if x.strip()]
        if not unlimited:
            if not device:
                base_resp.update(status="device_mismatch", message="Device ID required.")
                return base_resp
            if not allowed:
                d["deviceId"] = device
                con.execute("UPDATE licenses SET data=? WHERE key=?", (encrypt_json(d, f"license:{key_str}"), key_str))
            elif device not in allowed:
                base_resp.update(status="device_mismatch", message="Device not authorized.")
                return base_resp
        base_resp.update(valid=True, status="active", message="License verified successfully.")
        return base_resp, (key_str, tier, install, cert)

    def _handle_op_inner(con, acon, op: dict, hid_hex: str) -> dict:
        action = str(op.get("op", ""))
        now = _now_s()

        if action == "verify":
            res = _handle_verify(con, op)
            if isinstance(res, dict):
                return {"ok": False, **res}
            base, (key_str, tier, install, cert) = res
            cur = acon.execute(
                "UPDATE apex_handshakes SET install=?, cert=?, exp=? WHERE hid=?",
                (install, cert, now + HANDSHAKE_TTL, hid_hex),
            )
            if cur.rowcount != 1:
                return {"ok": False, "error": "handshake_expired", "valid": False, "status": "error"}
            sid = secrets.token_hex(16)
            token, token_exp = _new_session_token(acon, sid, hid_hex, install, cert, tier)
            base.update(ok=True, token=token, tokenExp=token_exp, sid=sid, heartbeat=HEARTBEAT_SEC)
            return base

        if action == "config":
            token = str(op.get("token", ""))
            if token:
                _token_valid(acon, token, hid_hex, P.TOKEN_SESSION)
            settings = read_settings(con)
            switches = all_switches(con)
            cfg = {
                "global": settings.get("global", {}),
                "switches": switches,
                "update": update_section(settings.get("update")),
                "maintenance": maintenance_section(settings.get("maintenance")),
                "brand": settings.get("brand", {}),
                "overlay": settings.get("overlay", {}),
                "ui": settings.get("ui", {}),
                "remote": settings.get("remote", {}),
            }
            return {"ok": True, "APEX_CONFIG": cfg, "serverTime": _now_ms()}

        if action == "logo":
            settings = read_settings(con)
            brand = settings.get("brand", {})
            return {"ok": True, "logo": str(brand.get("logo", "")), "serverTime": _now_ms()}

        if action == "heartbeat":
            token = str(op.get("token", ""))
            claims = _token_valid(acon, token, hid_hex, P.TOKEN_SESSION)
            if not claims:
                return {"ok": False, "error": "session_invalid", "serverTime": _now_ms()}
            sid = claims["sid"]
            tier = "paid" if claims["attr"] & 1 else "free"
            row = acon.execute("SELECT install, cert, key_hash FROM apex_sessions WHERE sid=?", (sid,)).fetchone()
            if not row:
                return {"ok": False, "error": "session_invalid", "serverTime": _now_ms()}
            now_s = _now_s()
            acon.execute(
                "UPDATE apex_sessions SET exp=?, last_seen=? WHERE sid=?",
                (now_s + SESSION_TTL, now_s, sid),
            )
            acon.execute("UPDATE apex_handshakes SET exp=? WHERE hid=?", (now_s + HANDSHAKE_TTL, hid_hex))
            new_token, token_exp = _new_session_token(
                acon, sid, hid_hex, row["install"], row["cert"], tier
            )
            # _new_session_token refreshed exp; fetch license expiry/note for convenience
            lic_row = None
            # key_hash isn't reversible; attributes come from the signed session only
            status_settings = read_settings(con)
            return {
                "ok": True,
                "token": new_token,
                "tokenExp": token_exp,
                "serverTime": _now_ms(),
                "tier": tier,
                "heartbeat": HEARTBEAT_SEC,
                "sessionExp": token_exp,
                "update": update_section(status_settings.get("update")),
                "maintenance": maintenance_section(status_settings.get("maintenance")),
            }

        if action == "grant":
            token = str(op.get("token", ""))
            claims = _token_valid(acon, token, hid_hex, P.TOKEN_SESSION)
            if not claims:
                return {"ok": False, "error": "session_invalid", "status": "session_invalid", "serverTime": _now_ms()}
            feature = str(op.get("feature", "")).strip().lower()
            act = str(op.get("action", "on")).strip().lower()
            if not feature or act not in ("on", "off"):
                return {"ok": False, "error": "bad_request", "serverTime": _now_ms()}
            tier = "paid" if claims["attr"] & 1 else "free"
            base = feature
            if base.endswith("_ffmax"):
                base = base[:-6]
            elif base.endswith("_ffi"):
                base = base[:-4]
            switches = all_switches(con)
            sw = switches.get(feature) or switches.get(base)
            if sw is None:
                for candidate in (feature, base):
                    low = str(candidate).lower()
                    for switch_id, switch_data in switches.items():
                        if str(switch_id).lower() == low:
                            sw = switch_data
                            break
                    if sw is not None:
                        break
            if base not in BUILTIN_PATCHES and not isinstance(sw, dict):
                return {"ok": False, "error": "unknown_feature", "status": "unknown_feature", "serverTime": _now_ms()}
            if isinstance(sw, dict):
                if sw.get("enabled", True) is False:
                    return {"ok": False, "error": "feature_disabled", "status": "feature_disabled", "serverTime": _now_ms()}
                if act == "on" and _paid_required(sw) and tier != "paid":
                    return {"ok": False, "error": "PAID KEY REQUIRED", "status": "paid_required", "serverTime": _now_ms()}
            payload = {"pkg": "", "patches": []}
            # Memory patches (search/replace hex pairs)
            if base in _MEMORY_PATCHES:
                pkg_key = "ffi" if feature.endswith("_ffi") else "ffmax"
                payload = {"pkg": BUILTIN_PKG[pkg_key], "patches": _MEMORY_PATCHES[base]}
            # Location switches (locholo) – no byte‑pattern patches; payload empty
            elif base in _LOCATION_HASHES:
                payload = {"pkg": BUILTIN_PKG[pkg_key], "patches": []}
            # Hologram switches (holo) – no byte‑pattern patches; payload empty
            elif base in _HOLO_HASHES:
                payload = {"pkg": BUILTIN_PKG[pkg_key], "patches": []}
            else:
                payload = {"pkg": "", "patches": []}
            grant, exp, jti = P.make_grant_token(
                key, claims["sid"], hid_hex, claims["install"], feature, act, ttl=GRANT_TTL
            )
            return {
                "ok": True,
                "token": grant,
                "exp": exp,
                "jti": jti,
                "feature": feature,
                "action": act,
                "payload": payload,
                "tier": tier,
                "serverTime": _now_ms(),
            }

        return {"ok": False, "error": "unknown_op", "serverTime": _now_ms()}

    def _handle_op(con, acon, op: dict, hid_hex: str) -> dict:
        action = str(op.get("op", ""))
        resp = _handle_op_inner(con, acon, op, hid_hex)
        ok = bool(resp.get("ok"))
        if action == "verify":
            ok = ok and bool(resp.get("valid"))
        outcome = "success" if ok else "denied"
        details = {
            "op": action or "unknown",
            "ok": bool(resp.get("ok")),
            "hid": hid_hex[:12],
        }
        for field in ("error", "status", "tier", "feature", "action", "message"):
            if field in resp and resp.get(field) not in (None, ""):
                details[field] = str(resp.get(field))[:120]
        if action == "verify":
            key = str(op.get("key", ""))
            details.update({
                "keyMask": mask_key(key),
                "keyRef": secret_ref(key, 12),
                "deviceRef": secret_ref(op.get("device_id", ""), 12),
                "installRef": secret_ref(op.get("install", ""), 12),
                "sid": str(resp.get("sid", ""))[:12],
            })
        alog("bot", action or "unknown_op", actor_type="client", actor_id="hid:" + hid_hex[:12],
             subject=mask_key(op.get("key", "")) if action == "verify" else action or "gate",
             outcome=outcome, details=details)
        return resp

    @bp.post("/api/v1/public/handshake")
    def v1_handshake():
        p = request.get_json(silent=True) or {}
        cid = _b64d(p.get("cid"))
        cpub = _b64d(p.get("cpub"))
        if not cid or not cpub or len(cid) != 16 or len(cpub) != 65 or P.raw_to_point(cpub) is None:
            alog("bot", "handshake", actor_type="client", subject="handshake", outcome="denied",
                 details={"error": "bad_handshake"})
            return jsonify(ok=False, error="bad_handshake"), 400
        eph = secrets.randbelow(P.N - 1) + 1
        spub = P.point_to_raw(P.scalar_mult(eph))
        hid = secrets.token_bytes(16)
        hid_hex = hid.hex()
        shared = P.ecdh(eph, cpub)
        if not shared:
            alog("bot", "handshake", actor_type="client", subject="handshake", outcome="denied",
                 details={"error": "bad_handshake"})
            return jsonify(ok=False, error="bad_handshake"), 400
        k = P.derive_transport_key(shared, cid, hid, cpub, spub)
        sig = P.ecdsa_sign(key["d"], P.handshake_sign_payload(cid, hid, cpub, spub))
        now = _now_s()
        with auth_db() as con:
            con.execute("DELETE FROM apex_handshakes WHERE exp < ?", (now - 60,))
            con.execute(
                "INSERT INTO apex_handshakes(hid,k,exp,install,cert,last_seq,created) VALUES(?,?,?,'','',0,?)",
                (hid_hex, P.b64u_encode(k), now + HANDSHAKE_TTL, now),
            )
        alog("bot", "handshake", actor_type="client", actor_id="hid:" + hid_hex[:12], subject="handshake",
             outcome="success", details={"hid": hid_hex[:12], "ttl": HANDSHAKE_TTL})
        return jsonify(
            ok=True,
            hid=P.b64u_encode(hid),
            spub=P.b64u_encode(spub),
            sig=P.b64u_encode(sig),
            ttl=HANDSHAKE_TTL,
            heartbeat=HEARTBEAT_SEC,
            serverTime=_now_ms(),
        )

    @bp.post("/api/v1/public/gate")
    def v1_gate():
        def gate_deny(error, code, hid_hex="", outcome="denied"):
            alog("bot", "gate", actor_type="client", actor_id=("hid:" + hid_hex[:12]) if hid_hex else "",
                 subject=error, outcome=outcome, details={"error": error, "hid": hid_hex[:12], "status": code})
            return jsonify(ok=False, error=error), code

        frame = request.get_data(cache=False)
        if not frame or len(frame) < 52 or len(frame) > MAX_FRAME:
            return gate_deny("bad_frame", 400)
        if frame[:4] != P.ENV_REQ_MAGIC:
            return gate_deny("bad_magic", 400)
        hid_hex = frame[4:20].hex()
        with auth_db() as con:
            hs = con.execute("SELECT k FROM apex_handshakes WHERE hid=?", (hid_hex,)).fetchone()
        if not hs:
            return gate_deny("handshake_expired", 409, hid_hex)
        try:
            k = P.b64u_decode(hs["k"])
            opened = P.open_envelope(k, frame, "req", GATE_PATH, P.ENV_REQ_MAGIC)
        except Exception:
            opened = None
        if not opened:
            return gate_deny("bad_envelope", 403, hid_hex)
        _, seq, pt = opened
        try:
            op = json.loads(pt.decode("utf-8"))
            if not isinstance(op, dict):
                raise ValueError("not object")
        except Exception:
            return gate_deny("bad_json", 400, hid_hex)

        now = _now_s()
        with auth_db() as acon:
            acon.execute("BEGIN IMMEDIATE")
            hs = acon.execute(
                "SELECT exp FROM apex_handshakes WHERE hid=? AND exp >= ?", (hid_hex, now)
            ).fetchone()
            if not hs:
                return gate_deny("handshake_expired", 409, hid_hex)
            cur = acon.execute(
                "UPDATE apex_handshakes SET last_seq=? WHERE hid=? AND last_seq < ?",
                (seq, hid_hex, seq),
            )
            if cur.rowcount != 1:
                return gate_deny("replay", 409, hid_hex)
            try:
                with db() as con:
                    resp = _handle_op(con, acon, op, hid_hex)
            except Exception as exc:  # fail closed, never leak details
                alog("bot", "gate", actor_type="client", actor_id="hid:" + hid_hex[:12], subject="server_error",
                     outcome="error", details={"error": "server_error", "errorType": type(exc).__name__})
                resp = {"ok": False, "error": "server_error", "serverTime": _now_ms()}
        body = json.dumps(resp, separators=(",", ":")).encode("utf-8")
        try:
            out = P.seal_envelope(k, bytes.fromhex(hid_hex), seq, "resp", GATE_PATH, body, P.ENV_RESP_MAGIC)
        except Exception:
            return gate_deny("seal_failed", 500, hid_hex, outcome="error")
        return Response(out, mimetype="application/octet-stream", headers={"Cache-Control": "no-store"})

    return bp


def os_environ_signing_key():
    return os.environ.get("APEX_SIGNING_KEY", "")
