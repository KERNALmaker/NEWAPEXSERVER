"""APEX V2 public authentication API: signed device-bound tokens and grants.

All responses that carry license/entitlement authority are HTTP 200 and wrap a
compact ES256-signed envelope. A payload field such as ``valid:true`` is never
trusted unless its envelope signature, audience, type, key id and lifetime
verify.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path

from flask import Blueprint, jsonify, make_response, request

import apex_proto as P
import apex_v2_request_auth as A
import apex_v2_store as S
import apex_v2_tokens as T
from secure_store import derive_key
from apex_settings import update_section as _update_section, maintenance_section as _maintenance_section

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_KID = "apex-2027-01"
# Current APEX V2 signing certificate (full SHA-256). Override in production.
DEFAULT_RELEASE_CERT = "6db62f9183b2173a0870dbe7703f34a5dc5a9430cbb1c612527eb4ade8c3da9b"
MAX_BODY = 16 * 1024

_PEPPER = derive_key("apex-v2-kref-v1")


def _enabled() -> bool:
    return os.environ.get("APEX_V2_ENABLED", "1").strip() != "0"


def _signing_material():
    key = P.load_signing_key(
        str(BASE_DIR / "apex_signing_key.json"),
        os.environ.get("APEX_SIGNING_KEY", "").strip() or None,
    )
    kid = os.environ.get("APEX_TOKEN_KID", DEFAULT_KID).strip() or DEFAULT_KID
    pubkeys = {kid: (key["x"], key["y"])}
    raw_extra = os.environ.get("APEX_VERIFY_KEYS", "").strip()
    if raw_extra:
        try:
            extra = json.loads(raw_extra)
        except Exception as exc:
            raise RuntimeError("APEX_VERIFY_KEYS must be a JSON object") from exc
        if isinstance(extra, dict):
            for extra_kid, item in extra.items():
                if not isinstance(item, dict):
                    continue
                x = int(str(item.get("x", "")), 16)
                y = int(str(item.get("y", "")), 16)
                if not (0 <= x < P.P and 0 <= y < P.P and P.point_valid((x, y))):
                    raise RuntimeError(f"APEX_VERIFY_KEYS has an invalid public key for {extra_kid}")
                pubkeys[str(extra_kid)] = (x, y)
    return key, kid, pubkeys


def _allowed_certs() -> tuple[str, ...]:
    raw = os.environ.get("APEX_ALLOWED_CERTS", "").strip()
    items = [x.strip().lower() for x in raw.split(",") if x.strip()] if raw else [DEFAULT_RELEASE_CERT]
    out = []
    for item in items:
        if len(item) in (32, 64) and all(ch in "0123456789abcdef" for ch in item):
            out.append(item)
    return tuple(out)


def cert_allowed(cert: str) -> bool:
    cert = str(cert or "").strip().lower()
    if len(cert) != 64 or any(ch not in "0123456789abcdef" for ch in cert):
        return False
    for allowed in _allowed_certs():
        if (len(allowed) == 64 and cert == allowed) or (len(allowed) == 32 and cert.startswith(allowed)):
            return True
    return False


def _paid_required(sw: dict) -> bool:
    def norm(value):
        return " ".join(str(value or "").lower().replace("+", " ").replace("-", " ").replace("_", " ").split())

    return norm(sw.get("requiredTier")) in ("paid", "paid only") or norm(sw.get("access")) in ("paid", "paid only")


def _fver(switches: dict) -> int:
    return int(hashlib.sha256(T.canonical_json(switches)).hexdigest()[:8], 16)


def _max_devices(data: dict) -> int:
    raw = data.get("maxDevices", os.environ.get("APEX_DEFAULT_MAX_DEVICES", "1"))
    try:
        return max(1, min(16, int(raw)))
    except (TypeError, ValueError):
        return 1


def _entitlements(switches: dict, tier: str) -> list[str]:
    values = []
    for sid, sw in switches.items():
        if not isinstance(sw, dict):
            continue
        if sw.get("enabled", True) is False:
            continue
        if tier != "paid" and _paid_required(sw):
            continue
        values.append(str(sid))
    return sorted(set(values))


def _client_ip() -> str:
    return str(request.remote_addr or "")


def _rate_response(exc: S.RateLimitError):
    resp = make_response(jsonify(ok=False, error="rate_limited", retryAfter=exc.retry_after), 429)
    resp.headers["Retry-After"] = str(exc.retry_after)
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _json_response(payload, status=200):
    resp = make_response(jsonify(payload), status)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Content-Type"] = "application/json; charset=utf-8"
    return resp


def _raw_json():
    raw = request.get_data(cache=True) or b""
    if len(raw) > MAX_BODY:
        return None, raw
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return None, raw
    return (data if isinstance(data, dict) else None), raw


def _bearer_token() -> str:
    auth = str(request.headers.get("Authorization", "") or "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def create_apex_v2_blueprint(db, read_settings, all_switches, decrypt_json, encrypt_json, audit=None):
    bp = Blueprint("apex_v2", __name__)
    key, kid, pubkeys = _signing_material()

    def alog(category, action, **kw):
        if audit is not None:
            audit.record(category, action, **kw)

    def secret_ref(value: str) -> str:
        return S.ref(_PEPPER, value, 16)

    def signed(typ: str, body: dict, ttl: int = T.RESPONSE_TTL) -> str:
        now = int(time.time())
        payload = {
            "v": T.TOKEN_VERSION, "iss": "apex-auth", "aud": "com.apex.v2",
            **body, "iat": now, "exp": now + int(ttl),
        }
        return T.sign_compact(typ, payload, key, kid)

    def error_envelope(status: str, message: str, *, valid: bool = False, **extra) -> str:
        return signed("APEX-RES", {
            "valid": bool(valid),
            "status": status,
            "message": message,
            "serverTime": S.now_ms(),
            **extra,
        }, ttl=T.RESPONSE_TTL)

    def error_response(status: str, message: str, **extra):
        return _json_response({"ok": True, "envelope": error_envelope(status, message, **extra)})

    def issue_access_token(*, lid: str, license_key: str, thumb: str, cert: str, install: str,
                           tier: str, switches: dict, tv: int, nonce: str) -> tuple[str, int]:
        now = int(time.time())
        fver = _fver(switches)
        exp = now + T.ACCESS_TTL
        payload = {
            "v": T.TOKEN_VERSION,
            "iss": "apex-auth",
            "aud": "com.apex.v2",
            "sub": lid,
            "kref": T.kref(_PEPPER, license_key),
            "dev": thumb,
            "cert": cert,
            "inst": install,
            "tier": tier,
            "ents": _entitlements(switches, tier),
            "fver": fver,
            "tv": int(tv),
            "jti": T.b64u_encode(secrets.token_bytes(16)),
            "nonce": nonce,
            "st": S.now_ms(),
            "iat": now,
            "nbf": now,
            "exp": exp,
        }
        return T.sign_compact("APEX-ENT", payload, key, kid), exp

    def verify_access(token: str, *, check_time: bool = True):
        return T.verify_compact(token, pubkeys, expected_typ="APEX-ENT", check_time=check_time)

    def authenticate(con, purpose: str, raw_body: bytes, *, token_required: bool = True,
                     require_live: bool = True, check_token_time: bool = True):
        """Authenticate a device-signed request and return a context dict.

        Raises A.RequestAuthError for any auth failure. The caller owns the
        surrounding transaction so challenge/nonce consumption is atomic with
        the requested state change.
        """
        token = _bearer_token()
        claims = None
        if token:
            try:
                _, claims = verify_access(token, check_time=check_token_time)
            except T.TokenError as exc:
                raise A.RequestAuthError("invalid_token") from exc
            if claims.get("iss") != "apex-auth" or claims.get("aud") != "com.apex.v2":
                raise A.RequestAuthError("invalid_token_audience")
            if not isinstance(claims.get("sub"), str) or not isinstance(claims.get("dev"), str):
                raise A.RequestAuthError("invalid_token_claims")
        elif token_required:
            raise A.RequestAuthError("missing_token")

        if claims is not None:
            lid = claims["sub"]
            thumb = claims["dev"]
            dev = S.get_device(con, lid, thumb)
            if not dev or dev["status"] != "active":
                raise A.RequestAuthError("device_revoked")
            point = P.raw_from_spki(T.b64u_decode(dev["pubkey_spki"], expected_len=91))
            if point is None:
                raise A.RequestAuthError("device_key_invalid")
            if A.thumb_from_spki(T.b64u_decode(dev["pubkey_spki"], expected_len=91)) != thumb:
                raise A.RequestAuthError("device_key_mismatch")
            if claims.get("cert") != dev["cert"]:
                raise A.RequestAuthError("cert_mismatch")
            state = S.get_state(con, lid)
            if not state or int(state["token_version"]) != int(claims.get("tv", -1)):
                raise A.RequestAuthError("token_revoked")
            row = con.execute("SELECT key,data FROM licenses WHERE lid=?", (lid,)).fetchone()
            if not row:
                raise A.RequestAuthError("license_missing")
            data = decrypt_json(row["data"], f"license:{row['key']}")
            if require_live:
                now = S.now_ms()
                if not data.get("active", False):
                    raise A.RequestAuthError("license_disabled")
                exp = int(data.get("expiresAt") or 0)
                if exp > 0 and now >= exp:
                    raise A.RequestAuthError("license_expired")
            info = A.verify_request_headers(
                request.headers, request.method, request.path, raw_body,
                T.b64u_decode(dev["pubkey_spki"], expected_len=91), point,
                token_jti=str(claims.get("jti") or "-"),
            )
            if not S.consume_challenge(con, info["nonce"], purpose):
                raise A.RequestAuthError("challenge_invalid")
            if not S.consume_nonce(con, info["nonce"], thumb, purpose):
                raise A.RequestAuthError("nonce_replayed")
            return {
                "claims": claims, "token": token, "lid": lid, "thumb": thumb,
                "device": dev, "state": state, "license_key": row["key"],
                "license": data, "nonce": info["nonce"],
            }

        # Initial device registration: verify against the public key in the body.
        try:
            body = json.loads((raw_body or b"{}").decode("utf-8"))
        except Exception as exc:
            raise A.RequestAuthError("bad_json") from exc
        if not isinstance(body, dict):
            raise A.RequestAuthError("bad_json")
        try:
            spki_b64 = str(body.get("device_pubkey_spki", ""))
            spki_der, thumb, point = A.spki_from_b64(spki_b64)
        except Exception as exc:
            raise A.RequestAuthError("invalid_device_key") from exc
        info = A.verify_request_headers(
            request.headers, request.method, request.path, raw_body,
            spki_der, point, token_jti="-",
        )
        if not S.consume_challenge(con, info["nonce"], purpose):
            raise A.RequestAuthError("challenge_invalid")
        if not S.consume_nonce(con, info["nonce"], thumb, purpose):
            raise A.RequestAuthError("nonce_replayed")
        return {
            "claims": None, "token": None, "lid": None, "thumb": thumb,
            "spki_b64": spki_b64, "spki_der": spki_der, "point": point,
            "install": str(body.get("install_id", ""))[:80],
            "cert": str(body.get("app_cert_sha256", "")).strip().lower(),
            "nonce": info["nonce"],
        }

    def current_switches(con):
        return all_switches(con) if callable(all_switches) else {}

    @bp.post("/api/v1/public/challenge")
    def v2_challenge():
        if not _enabled():
            return _json_response({"ok": False, "error": "v2_disabled"}, 503)
        try:
            with db() as con:
                S.rate_limit(con, "challenge:ip:" + secret_ref(_client_ip()), 60, 60)
        except S.RateLimitError as exc:
            return _rate_response(exc)
        data, _ = _raw_json()
        if data is None:
            return _json_response({"ok": False, "error": "bad_json"}, 400)
        purpose = str(data.get("purpose", "verify")).strip().lower()
        if purpose not in {"verify", "refresh", "grant"}:
            return _json_response({"ok": False, "error": "bad_purpose"}, 400)
        with db() as con:
            ch = S.create_challenge(con, purpose, T.CHALLENGE_TTL)
        env = signed("APEX-CHL", {
            "nonce": ch["nonce"], "purpose": purpose,
            "st": ch["st"], "challengeExp": ch["exp"],
        }, ttl=T.CHALLENGE_TTL)
        return _json_response({"ok": True, "envelope": env, "kid": kid})

    @bp.post("/api/v1/public/verify-key")
    def v2_verify_key():
        if not _enabled():
            return _json_response({"ok": False, "error": "v2_disabled"}, 503)
        try:
            with db() as con:
                S.rate_limit(con, "verify:ip:" + secret_ref(_client_ip()), 30, 60)
        except S.RateLimitError as exc:
            return _rate_response(exc)
        data, raw = _raw_json()
        if len(raw) > MAX_BODY:
            return _json_response({"ok": False, "error": "body_too_large"}, 413)
        if data is None:
            return error_response("invalid_request", "JSON object required.")
        license_key = str(data.get("key", "")).strip().upper()
        install = str(data.get("install_id", "")).strip()[:80]
        cert = str(data.get("app_cert_sha256", "")).strip().lower()
        legacy_device = data.get("legacy_device_id")
        legacy_device = str(legacy_device).strip().lower()[:128] if legacy_device is not None else None

        if not license_key:
            return error_response("invalid_request", "Key is required.")
        if not cert_allowed(cert):
            alog("bot", "verify_key", actor_type="client", subject="key:" + secret_ref(license_key),
                 outcome="denied", details={"status": "integrity"})
            return error_response("integrity", "Unsupported app signature.")
        if not re.fullmatch(r"[0-9a-f]{32}", install):
            return error_response("invalid_request", "Install id is required.")

        try:
            with db() as con:
                S.rate_limit(con, "verify:key:" + secret_ref(license_key), 8, 60)
                S.rate_limit(con, "verify:thumb:" + secret_ref(str(data.get("device_pubkey_spki", ""))), 12, 60)
        except S.RateLimitError as exc:
            return _rate_response(exc)

        try:
            with db() as con:
                con.execute("BEGIN IMMEDIATE")
                ctx = authenticate(con, "verify", raw, token_required=False, require_live=False)
                thumb = ctx["thumb"]
                row = con.execute("SELECT data, lid FROM licenses WHERE key=?", (license_key,)).fetchone()
                if not row:
                    alog("bot", "verify_key", actor_type="client", subject="key:" + secret_ref(license_key),
                         outcome="denied", details={"status": "not_found"})
                    return error_response("not_found", "Invalid key.")
                lic = decrypt_json(row["data"], f"license:{license_key}")
                now = S.now_ms()
                if not lic.get("active", False):
                    return error_response("disabled", "Key disabled.")
                exp_ms = int(lic.get("expiresAt") or 0)
                if exp_ms > 0 and now >= exp_ms:
                    return error_response("expired", "Key expired.")

                # One stable random license id, never the raw license key.
                lid, lic = S.ensure_license_id(
                    con, license_key, lic, encrypt_json, f"license:{license_key}",
                    max_devices=_max_devices(lic),
                )
                state = S.get_state(con, lid)
                max_devices = _max_devices(lic)
                if int(state["max_devices"]) != max_devices:
                    con.execute(
                        "UPDATE apex_license_state SET max_devices=?, updated_at=? WHERE lid=?",
                        (max_devices, now, lid),
                    )
                    state = S.get_state(con, lid)

                # Legacy deviceId lists are a migration hint only, never authority.
                active_before = S.active_devices(con, lid)
                if not active_before and legacy_device is not None:
                    allowed_legacy = [x.strip().lower() for x in str(lic.get("deviceId", "")).split(",") if x.strip()]
                    if allowed_legacy and legacy_device not in allowed_legacy:
                        return error_response("device_mismatch", "Device not authorized.", resetRequired=True)

                if not S.bind_device(con, lid, thumb, ctx["spki_b64"], ctx["install"], cert, max_devices, now):
                    return error_response("device_mismatch", "This key is bound to another device.", resetRequired=True)

                switches = current_switches(con)
                tier = "paid" if lic.get("tier") == "paid" else "free"
                token, token_exp = issue_access_token(
                    lid=lid, license_key=license_key, thumb=thumb, cert=cert,
                    install=ctx["install"], tier=tier, switches=switches,
                    tv=int(state["token_version"]), nonce=ctx["nonce"],
                )
                alog("bot", "verify_key", actor_type="client", subject="key:" + secret_ref(license_key),
                     outcome="success", details={"status": "active", "thumb": thumb, "lid": lid[:12]})
                env = signed("APEX-RES", {
                    "valid": True, "status": "active", "message": "License verified successfully.",
                    "token": token, "tokenExp": token_exp, "tier": tier,
                    "expiresAt": exp_ms, "unlimited": bool(lic.get("unlimited", True)),
                    "note": str(lic.get("note", "")), "serverTime": now,
                    "heartbeat": 20, "retryAfter": 0, "kid": kid,
                })
                return _json_response({"ok": True, "envelope": env, "kid": kid})
        except S.RateLimitError as exc:
            return _rate_response(exc)
        except A.RequestAuthError as exc:
            alog("bot", "verify_key", actor_type="client", subject="key:" + secret_ref(license_key),
                 outcome="denied", details={"error": str(exc)[:80]})
            return error_response("auth_failed", "License verification failed.")
        except T.TokenError:
            return _json_response({"ok": False, "error": "token_error"}, 401)

    @bp.post("/api/v1/public/token/refresh")
    def v2_token_refresh():
        if not _enabled():
            return _json_response({"ok": False, "error": "v2_disabled"}, 503)
        try:
            with db() as con:
                S.rate_limit(con, "refresh:ip:" + secret_ref(_client_ip()), 60, 60)
        except S.RateLimitError as exc:
            return _rate_response(exc)
        data, raw = _raw_json()
        if data is None:
            return _json_response({"ok": False, "error": "bad_json"}, 400)
        token = _bearer_token()
        if not token:
            return _json_response({"ok": False, "error": "missing_token"}, 401)
        try:
            _, claims = verify_access(token, check_time=False)
        except T.TokenError:
            return _json_response({"ok": False, "error": "invalid_token"}, 401)
        now = int(time.time())
        if claims.get("exp", 0) + T.REFRESH_GRACE < now:
            return _json_response({"ok": False, "error": "refresh_expired"}, 401)
        if claims.get("nbf", claims.get("iat", 0)) > now + T.CLOCK_LEEWAY:
            return _json_response({"ok": False, "error": "token_not_yet_valid"}, 401)
        try:
            with db() as con:
                con.execute("BEGIN IMMEDIATE")
                S.rate_limit(con, "refresh:dev:" + secret_ref(str(claims.get("dev", ""))), 60, 60)
                ctx = authenticate(con, "refresh", raw, token_required=True, require_live=True,
                                   check_token_time=False)
                lic = ctx["license"]
                switches = current_switches(con)
                tier = "paid" if lic.get("tier") == "paid" else "free"
                exp_ms = int(lic.get("expiresAt") or 0)
                new_token, token_exp = issue_access_token(
                    lid=ctx["lid"], license_key=ctx["license_key"], thumb=ctx["thumb"],
                    cert=ctx["device"]["cert"], install=ctx["device"]["install_id"],
                    tier=tier, switches=switches, tv=int(ctx["state"]["token_version"]),
                    nonce=ctx["nonce"],
                )
                env = signed("APEX-RES", {
                    "valid": True, "status": "active", "token": new_token,
                    "tokenExp": token_exp, "tier": tier, "expiresAt": exp_ms,
                    "unlimited": bool(lic.get("unlimited", True)),
                    "note": str(lic.get("note", "")), "serverTime": S.now_ms(),
                    "heartbeat": 20, "kid": kid,
                })
                return _json_response({"ok": True, "envelope": env, "kid": kid})
        except S.RateLimitError as exc:
            return _rate_response(exc)
        except A.RequestAuthError as exc:
            return _json_response({"ok": False, "error": str(exc)}, 401)

    @bp.get("/api/v1/public/config")
    def v2_config():
        if not _enabled():
            return _json_response({"ok": False, "error": "v2_disabled"}, 503)
        try:
            with db() as con:
                S.rate_limit(con, "config:ip:" + secret_ref(_client_ip()), 120, 60)
                settings = read_settings(con)
                switches = current_switches(con)
        except S.RateLimitError as exc:
            return _rate_response(exc)
        remote = {} if os.environ.get("APEX_ENABLE_UNSIGNED_REMOTE", "0") != "1" else settings.get("remote", {})
        cfg = {
            "global": settings.get("global", {}),
            "switches": switches,
            "update": _update_section(settings.get("update")),
            "maintenance": _maintenance_section(settings.get("maintenance")),
            "brand": settings.get("brand", {}),
            "overlay": settings.get("overlay", {}),
            "ui": settings.get("ui", {}),
            "remote": remote,
        }
        fver = _fver(switches)
        env = signed("APEX-CFG", {"cfg": cfg, "cfgVer": fver, "st": S.now_ms()}, ttl=T.CONFIG_TTL)
        return _json_response({"ok": True, "envelope": env, "kid": kid, "cfgVer": fver})

    @bp.post("/api/v1/public/grant")
    def v2_grant():
        if not _enabled():
            return _json_response({"ok": False, "error": "v2_disabled"}, 503)
        try:
            with db() as con:
                S.rate_limit(con, "grant:ip:" + secret_ref(_client_ip()), 120, 60)
        except S.RateLimitError as exc:
            return _rate_response(exc)
        data, raw = _raw_json()
        if data is None:
            return _json_response({"ok": False, "error": "bad_json"}, 400)
        feature = str(data.get("feature", "")).strip().lower()[:80]
        action = str(data.get("action", "on")).strip().lower()
        if not feature or action not in ("on", "off"):
            return _json_response({"ok": False, "error": "bad_request"}, 400)
        try:
            with db() as con:
                con.execute("BEGIN IMMEDIATE")
                ctx = authenticate(con, "grant", raw, token_required=True, require_live=True)
                S.rate_limit(con, "grant:dev:" + secret_ref(ctx["thumb"]), 120, 60)
                lic = ctx["license"]
                switches = current_switches(con)
                fver = _fver(switches)
                body_fver = data.get("fver")
                if body_fver is not None and str(body_fver) != str(fver):
                    return _json_response({"ok": False, "error": "stale_feature", "fver": fver}, 409)
                base = feature
                if base.endswith("_ffmax"):
                    base = base[:-6]
                elif base.endswith("_ffi"):
                    base = base[:-4]

                from apex_auth import _MEMORY_PATCHES, _LOCATION_HASHES, _HOLO_HASHES, BUILTIN_PKG
                sw = switches.get(feature) or switches.get(base)
                if sw is None:
                    for sid, candidate in switches.items():
                        if str(sid).lower() in (feature, base):
                            sw = candidate
                            break
                builtins = set(_MEMORY_PATCHES) | set(_LOCATION_HASHES) | set(_HOLO_HASHES)
                if base not in builtins and not isinstance(sw, dict):
                    return _json_response({"ok": False, "error": "unknown_feature"}, 404)
                if isinstance(sw, dict) and sw.get("enabled", True) is False:
                    return _json_response({"ok": False, "error": "feature_disabled"}, 403)
                tier = "paid" if lic.get("tier") == "paid" else "free"
                if action == "on" and isinstance(sw, dict) and _paid_required(sw) and tier != "paid":
                    return _json_response({"ok": False, "error": "PAID KEY REQUIRED", "status": "paid_required"}, 403)
                if action == "on" and base not in builtins and tier != "paid" and str(data.get("required", "")).lower() == "paid":
                    # Client-supplied required is never authority; only server switches count.
                    return _json_response({"ok": False, "error": "PAID KEY REQUIRED", "status": "paid_required"}, 403)

                pkg_key = "ffi" if feature.endswith("_ffi") else "ffmax"
                if base in _MEMORY_PATCHES:
                    payload = {"pkg": BUILTIN_PKG[pkg_key], "patches": _MEMORY_PATCHES[base]}
                elif base in _LOCATION_HASHES or base in _HOLO_HASHES:
                    payload = {"pkg": BUILTIN_PKG[pkg_key], "patches": []}
                else:
                    payload = {"pkg": "", "patches": []}

                now = int(time.time())
                jti = T.b64u_encode(secrets.token_bytes(16))
                grant_claims = {
                    "v": T.TOKEN_VERSION, "iss": "apex-auth", "aud": "com.apex.v2",
                    "sub": ctx["lid"], "dev": ctx["thumb"], "tv": int(ctx["state"]["token_version"]),
                    "fver": fver, "feature": feature, "action": action, "jti": jti,
                    "nonce": ctx["nonce"], "st": S.now_ms(), "iat": now, "exp": now + T.GRANT_TTL,
                }
                grant = T.sign_compact("APEX-GRT", grant_claims, key, kid)
                env = signed("APEX-RES", {
                    "valid": True, "status": "granted", "grant": grant, "jti": jti,
                    "feature": feature, "action": action, "exp": now + T.GRANT_TTL,
                    "payload": payload, "tier": tier, "fver": fver,
                    "serverTime": S.now_ms(), "kid": kid,
                }, ttl=T.GRANT_TTL + 5)
                alog("bot", "grant", actor_type="client", subject=secret_ref(ctx["lid"]),
                     outcome="success", details={"feature": feature, "action": action, "tier": tier})
                return _json_response({"ok": True, "envelope": env, "kid": kid})
        except S.RateLimitError as exc:
            return _rate_response(exc)
        except A.RequestAuthError as exc:
            return _json_response({"ok": False, "error": str(exc)}, 401)

    @bp.get("/api/v1/public/keys")
    def v2_keys():
        active = T.public_key_entry(kid, key["x"], key["y"])
        entries = []
        for item_kid, (x, y) in pubkeys.items():
            if item_kid == kid:
                entries.append(active)
            else:
                entries.append(T.public_key_entry(item_kid, x, y))
        return _json_response({"ok": True, "active": kid, "keys": entries})

    return bp
