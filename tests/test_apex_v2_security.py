"""Security regression tests for the APEX V2 token/request protocol."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="apex_v2_test_")
os.environ.setdefault("DATA_DIR", _TMP)
os.environ.setdefault("DATA_ENCRYPTION_KEY", "11" * 32)
os.environ.setdefault("ADMIN_KEY", "test-admin-key-strong")
os.environ.setdefault("FLASK_SECRET_KEY", "22" * 32)
os.environ.setdefault("COOKIE_SECURE", "0")
os.environ.setdefault("APEX_V2_ENABLED", "1")
os.environ.setdefault("APEX_ENABLE_LEGACY_GATE", "0")
os.environ.setdefault("APEX_ENABLE_UNSIGNED_REMOTE", "0")
if "APEX_SIGNING_KEY" not in os.environ:
    os.environ["APEX_SIGNING_KEY"] = (ROOT / "apex_signing_key.json").read_text()

import app as server  # noqa: E402
import apex_proto as P  # noqa: E402
import apex_v2_request_auth as A  # noqa: E402
import apex_v2_store as S  # noqa: E402
import apex_v2_tokens as T  # noqa: E402

CERT = "6db62f9183b2173a0870dbe7703f34a5dc5a9430cbb1c612527eb4ade8c3da9b"
WRONG_CERT = "00" * 32
KID = os.environ.get("APEX_TOKEN_KID", "apex-2027-01")


def _signing_key():
    return P.load_signing_key(str(ROOT / "apex_signing_key.json"))


_KEY = _signing_key()
_PUB = {KID: (_KEY["x"], _KEY["y"])}


def make_device():
    d = secrets.randbelow(P.N - 1) + 1
    pt = P.scalar_mult(d)
    raw = P.point_to_raw(pt)
    spki = P.spki_from_raw(raw)
    return {
        "d": d,
        "point": pt,
        "spki": spki,
        "spki_b64": T.b64u_encode(spki),
        "thumb": T.b64u_encode(hashlib.sha256(spki).digest()),
    }


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = server.app.test_client()

    def setUp(self):
        self.admin = server.app.test_client()
        r = self.admin.post("/api/login", json={"admin_key": os.environ["ADMIN_KEY"]})
        self.assertEqual(r.status_code, 200)
        self.key = "TST-" + secrets.token_hex(4).upper()
        self._create_license(self.key, tier="paid")

    def _create_license(self, key, tier="paid", active=True, expires_at=0, extras=None):
        data = {
            "active": active,
            "tier": tier,
            "createdAt": int(time.time() * 1000),
            "expiresAt": expires_at,
            "deviceId": "",
            "unlimited": True,
            "note": "",
        }
        if extras:
            data.update(extras)
        with server.db() as con:
            con.execute(
                "INSERT INTO licenses(key,data,created_at) VALUES(?,?,?)",
                (key, server.encrypt_json(data, f"license:{key}"), int(time.time() * 1000)),
            )

    def _challenge(self, purpose="verify"):
        r = self.client.post("/api/v1/public/challenge", json={"purpose": purpose})
        self.assertEqual(r.status_code, 200, r.data)
        body = r.get_json()
        self.assertTrue(body["ok"])
        header, payload = T.verify_compact(body["envelope"], _PUB, expected_typ="APEX-CHL")
        self.assertEqual(payload["aud"], "com.apex.v2")
        self.assertEqual(payload["purpose"], purpose)
        return payload["nonce"]

    def _headers(self, device, method, path, raw_body, nonce, token_jti="-", timestamp=None):
        ts = int(time.time() * 1000) if timestamp is None else int(timestamp)
        sig = P.ecdsa_sign(
            device["d"],
            A.canonical_request(method, path, ts, nonce, hashlib.sha256(raw_body).hexdigest(), token_jti),
        )
        return {
            "X-Apex-Key-Id": device["thumb"],
            "X-Apex-Timestamp": str(ts),
            "X-Apex-Nonce": nonce,
            "X-Apex-Signature": T.b64u_encode(sig),
            "X-Apex-Install": "a" * 32,
            "Content-Type": "application/json",
        }

    def _verify(self, device, key=None, cert=CERT, install="a" * 32, timestamp=None, nonce=None,
                tamper_body=False):
        key = key or self.key
        nonce = nonce or self._challenge("verify")
        payload = {
            "key": key,
            "install_id": install,
            "app_cert_sha256": cert,
            "device_pubkey_spki": device["spki_b64"],
        }
        raw = json.dumps(payload, separators=(",", ":")).encode()
        headers = self._headers(device, "POST", "/api/v1/public/verify-key", raw, nonce, timestamp=timestamp)
        if tamper_body:
            raw = raw.replace(key.encode(), (key + "X").encode())
        r = self.client.post("/api/v1/public/verify-key", data=raw, headers=headers)
        return r

    def _verify_ok(self, device, key=None):
        r = self._verify(device, key=key)
        self.assertEqual(r.status_code, 200, r.data)
        body = r.get_json()
        self.assertTrue(body["ok"], body)
        header, env = T.verify_compact(body["envelope"], _PUB, expected_typ="APEX-RES")
        self.assertTrue(env["valid"], env)
        self.assertEqual(env["status"], "active")
        token = env["token"]
        theader, claims = T.verify_compact(token, _PUB, expected_typ="APEX-ENT")
        self.assertEqual(claims["aud"], "com.apex.v2")
        self.assertEqual(claims["sub"], env.get("sub", claims["sub"]))
        self.assertNotIn("key", claims)
        self.assertNotEqual(claims["sub"], (key or self.key).upper())
        return token, claims, env

    def _signed_token_post(self, path, device, token, claims, payload, purpose):
        nonce = self._challenge(purpose)
        raw = json.dumps(payload, separators=(",", ":")).encode()
        headers = self._headers(device, "POST", path, raw, nonce, token_jti=claims["jti"])
        headers["Authorization"] = "Bearer " + token
        return self.client.post(path, data=raw, headers=headers)

    def _grant_ok(self, device, token, claims, feature="aim_awm_ffmax", action="on"):
        r = self._signed_token_post(
            "/api/v1/public/grant", device, token, claims,
            {"feature": feature, "action": action}, "grant",
        )
        self.assertEqual(r.status_code, 200, r.data)
        body = r.get_json()
        self.assertTrue(body["ok"], body)
        header, env = T.verify_compact(body["envelope"], _PUB, expected_typ="APEX-RES")
        self.assertTrue(env["valid"], env)
        self.assertEqual(env["status"], "granted")
        _, grant = T.verify_compact(env["grant"], _PUB, expected_typ="APEX-GRT")
        self.assertEqual(grant["feature"], feature)
        self.assertEqual(grant["action"], action)
        self.assertEqual(grant["sub"], claims["sub"])
        self.assertEqual(grant["dev"], device["thumb"])
        self.assertLessEqual(grant["exp"] - grant["iat"], T.GRANT_TTL)
        return env, grant


class TokenAndLoginTests(Base):
    def test_valid_login_issues_signed_device_bound_token(self):
        device = make_device()
        token, claims, env = self._verify_ok(device)
        self.assertEqual(claims["dev"], device["thumb"])
        self.assertEqual(claims["tier"], "paid")
        self.assertEqual(claims["iss"], "apex-auth")
        self.assertIn("aim_awm_ffmax", claims["ents"])
        self.assertLessEqual(claims["exp"] - claims["iat"], T.ACCESS_TTL)
        self.assertTrue(env["token"].startswith("ey"))
        self.assertEqual(len(claims["jti"]), 22)

    def test_unknown_key_returns_signed_valid_false(self):
        device = make_device()
        r = self._verify(device, key="NOPE-NOPE-NOPE")
        self.assertEqual(r.status_code, 200)
        _, env = T.verify_compact(r.get_json()["envelope"], _PUB, expected_typ="APEX-RES")
        self.assertFalse(env["valid"])
        self.assertEqual(env["status"], "not_found")
        self.assertNotIn("token", env)

    def test_cert_mismatch_rejected(self):
        device = make_device()
        r = self._verify(device, cert=WRONG_CERT)
        self.assertEqual(r.status_code, 200)
        _, env = T.verify_compact(r.get_json()["envelope"], _PUB, expected_typ="APEX-RES")
        self.assertFalse(env["valid"])
        self.assertEqual(env["status"], "integrity")
        self.assertNotIn("token", env)

    def test_disabled_and_expired_keys_rejected(self):
        device = make_device()
        disabled = "TST-" + secrets.token_hex(4).upper()
        self._create_license(disabled, active=False)
        _, env = T.verify_compact(self._verify(device, key=disabled).get_json()["envelope"], _PUB,
                                  expected_typ="APEX-RES")
        self.assertFalse(env["valid"])
        self.assertEqual(env["status"], "disabled")

        expired = "TST-" + secrets.token_hex(4).upper()
        self._create_license(expired, expires_at=int(time.time() * 1000) - 1000)
        _, env = T.verify_compact(self._verify(device, key=expired).get_json()["envelope"], _PUB,
                                  expected_typ="APEX-RES")
        self.assertFalse(env["valid"])
        self.assertEqual(env["status"], "expired")

    def test_bad_signature_rejected(self):
        device = make_device()
        nonce = self._challenge("verify")
        payload = {
            "key": self.key, "install_id": "a" * 32, "app_cert_sha256": CERT,
            "device_pubkey_spki": device["spki_b64"],
        }
        raw = json.dumps(payload, separators=(",", ":")).encode()
        other = make_device()
        headers = self._headers(other, "POST", "/api/v1/public/verify-key", raw, nonce)
        headers["X-Apex-Key-Id"] = device["thumb"]
        r = self.client.post("/api/v1/public/verify-key", data=raw, headers=headers)
        self.assertEqual(r.status_code, 200)
        _, env = T.verify_compact(r.get_json()["envelope"], _PUB, expected_typ="APEX-RES")
        self.assertFalse(env["valid"])
        self.assertEqual(env["status"], "auth_failed")
        self.assertNotIn("token", env)

    def test_tampered_body_rejected(self):
        device = make_device()
        r = self._verify(device, tamper_body=True)
        self.assertEqual(r.status_code, 200)
        _, env = T.verify_compact(r.get_json()["envelope"], _PUB, expected_typ="APEX-RES")
        self.assertFalse(env["valid"])
        self.assertEqual(env["status"], "auth_failed")

    def test_replay_rejected(self):
        device = make_device()
        nonce = self._challenge("verify")
        payload = {
            "key": self.key, "install_id": "a" * 32, "app_cert_sha256": CERT,
            "device_pubkey_spki": device["spki_b64"],
        }
        raw = json.dumps(payload, separators=(",", ":")).encode()
        headers = self._headers(device, "POST", "/api/v1/public/verify-key", raw, nonce)
        first = self.client.post("/api/v1/public/verify-key", data=raw, headers=headers)
        _, env1 = T.verify_compact(first.get_json()["envelope"], _PUB, expected_typ="APEX-RES")
        self.assertTrue(env1["valid"])
        second = self.client.post("/api/v1/public/verify-key", data=raw, headers=headers)
        self.assertEqual(second.status_code, 200)
        _, env2 = T.verify_compact(second.get_json()["envelope"], _PUB, expected_typ="APEX-RES")
        self.assertFalse(env2["valid"])
        self.assertEqual(env2["status"], "auth_failed")
        self.assertNotIn("token", env2)

    def test_stale_timestamp_rejected(self):
        device = make_device()
        r = self._verify(device, timestamp=int(time.time() * 1000) - 600_000)
        self.assertEqual(r.status_code, 200)
        _, env = T.verify_compact(r.get_json()["envelope"], _PUB, expected_typ="APEX-RES")
        self.assertFalse(env["valid"])
        self.assertEqual(env["status"], "auth_failed")

    def test_second_device_rejected(self):
        d1, d2 = make_device(), make_device()
        self._verify_ok(d1)
        r = self._verify(d2)
        self.assertEqual(r.status_code, 200)
        _, env = T.verify_compact(r.get_json()["envelope"], _PUB, expected_typ="APEX-RES")
        self.assertFalse(env["valid"])
        self.assertEqual(env["status"], "device_mismatch")
        self.assertTrue(env.get("resetRequired"))


class GrantAndRefreshTests(Base):
    def test_grant_issue_and_tamper_rejection(self):
        device = make_device()
        token, claims, _ = self._verify_ok(device)
        env, grant = self._grant_ok(device, token, claims)
        self.assertEqual(env["payload"]["pkg"], "com.dts.freefiremax")
        self.assertEqual(len(env["payload"]["patches"]), 2)
        # Tampering the grant token invalidates it.
        parts = env["grant"].split(".")
        bad = parts[0] + "." + parts[1][:-1] + ("A" if parts[1][-1] != "A" else "B") + "." + parts[2]
        with self.assertRaises(T.TokenError):
            T.verify_compact(bad, _PUB, expected_typ="APEX-GRT")

    def test_free_key_paid_feature_denied_then_upgrade_invalidates_old_token(self):
        device = make_device()
        free = "TST-" + secrets.token_hex(4).upper()
        self._create_license(free, tier="free")
        r = self.admin.patch("/api/switches/aim_awm_ffmax", json={"requiredTier": "paid"})
        self.assertEqual(r.status_code, 200)
        token, claims, _ = self._verify_ok(device, key=free)
        self.assertEqual(claims["tier"], "free")
        denied = self._signed_token_post(
            "/api/v1/public/grant", device, token, claims,
            {"feature": "aim_awm_ffmax", "action": "on"}, "grant",
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.get_json()["status"], "paid_required")
        # Restore switch tier for other tests.
        self.admin.patch("/api/switches/aim_awm_ffmax", json={"requiredTier": "free"})

        r = self.admin.patch(f"/api/keys/{free}", json={"tier": "paid"})
        self.assertEqual(r.status_code, 200)
        stale = self._signed_token_post(
            "/api/v1/public/grant", device, token, claims,
            {"feature": "aim_awm_ffmax", "action": "on"}, "grant",
        )
        self.assertEqual(stale.status_code, 401)
        self.assertEqual(stale.get_json()["error"], "token_revoked")
        new_token, new_claims, _ = self._verify_ok(device, key=free)
        self.assertEqual(new_claims["tv"], claims["tv"] + 1)
        self._grant_ok(device, new_token, new_claims)

    def test_refresh_rotates_token_and_rejects_tampered_or_expired(self):
        device = make_device()
        token, claims, _ = self._verify_ok(device)
        r = self._signed_token_post("/api/v1/public/token/refresh", device, token, claims, {}, "refresh")
        self.assertEqual(r.status_code, 200, r.data)
        body = r.get_json()
        self.assertTrue(body["ok"])
        _, env = T.verify_compact(body["envelope"], _PUB, expected_typ="APEX-RES")
        self.assertTrue(env["valid"])
        _, new_claims = T.verify_compact(env["token"], _PUB, expected_typ="APEX-ENT")
        self.assertEqual(new_claims["sub"], claims["sub"])
        self.assertEqual(new_claims["dev"], device["thumb"])

        tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
        r = self._signed_token_post("/api/v1/public/token/refresh", device, tampered, claims, {}, "refresh")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.get_json()["error"], "invalid_token")

        # A validly signed but long-expired token cannot be refreshed.
        now = int(time.time())
        old_payload = dict(claims)
        old_payload["iat"] = now - 90_000
        old_payload["nbf"] = now - 90_000
        old_payload["exp"] = now - 89_400
        old_token = T.sign_compact("APEX-ENT", old_payload, _KEY, KID)
        r = self._signed_token_post("/api/v1/public/token/refresh", device, old_token, old_payload, {}, "refresh")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.get_json()["error"], "refresh_expired")

    def test_reset_device_revokes_token_and_allows_rebind(self):
        device = make_device()
        token, claims, _ = self._verify_ok(device)
        with server.db() as con:
            row = con.execute("SELECT lid FROM licenses WHERE key=?", (self.key,)).fetchone()
        self.assertTrue(row["lid"])
        r = self.admin.patch(f"/api/keys/{self.key}", json={"resetDevice": True})
        self.assertEqual(r.status_code, 200)
        stale = self._signed_token_post(
            "/api/v1/public/grant", device, token, claims,
            {"feature": "aim_awm_ffmax", "action": "on"}, "grant",
        )
        self.assertEqual(stale.status_code, 401)
        self.assertEqual(stale.get_json()["error"], "device_revoked")
        new_token, new_claims, _ = self._verify_ok(device)
        self.assertEqual(new_claims["tv"], claims["tv"] + 1)
        self._grant_ok(device, new_token, new_claims)

    def test_api_key_reset_device_endpoint_revokes_v2(self):
        device = make_device()
        token, claims, _ = self._verify_ok(device)
        with server.db() as con:
            api_key = "APK-" + secrets.token_hex(8).upper()
            key_hash = hashlib.sha256(api_key.encode()).hexdigest()
            con.execute(
                "INSERT INTO api_keys(id,name,key_prefix,key_hash,scopes,active,created_at,last_used_at) "
                "VALUES(?,?,?,?,?,1,?,0)",
                ("testid" + secrets.token_hex(4), "test", api_key[:8], key_hash,
                 json.dumps(["keys:write"]), int(time.time() * 1000)),
            )
        r = self.client.post(
            f"/api/v1/keys/{self.key}/reset-device",
            headers={"X-API-Key": api_key},
        )
        self.assertEqual(r.status_code, 200, r.data)
        self.assertGreaterEqual(r.get_json()["tokenVersion"], 2)
        stale = self._signed_token_post(
            "/api/v1/public/grant", device, token, claims,
            {"feature": "aim_awm_ffmax", "action": "on"}, "grant",
        )
        self.assertEqual(stale.status_code, 401)


class ConfigAndLegacyTests(Base):
    def test_signed_config_and_tamper_detection(self):
        r = self.client.get("/api/v1/public/config")
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertTrue(body["ok"])
        _, env = T.verify_compact(body["envelope"], _PUB, expected_typ="APEX-CFG")
        self.assertEqual(env["aud"], "com.apex.v2")
        self.assertIn("switches", env["cfg"])
        self.assertEqual(env["cfg"]["remote"], {})
        parts = body["envelope"].split(".")
        bad = parts[0] + "." + parts[1][:-1] + ("A" if parts[1][-1] != "A" else "B") + "." + parts[2]
        with self.assertRaises(T.TokenError):
            T.verify_compact(bad, _PUB, expected_typ="APEX-CFG")

    def test_legacy_and_unsigned_paths_disabled(self):
        self.assertEqual(self.client.post("/api/v1/public/handshake", data=b"{}").status_code, 410)
        self.assertEqual(self.client.post("/api/v1/public/gate", data=b"{}").status_code, 410)
        self.assertEqual(self.client.get("/api/public/remote/main").status_code, 410)
        self.assertEqual(self.client.get("/api/public/remote/floating").status_code, 410)
        # Old unsigned verify-key body must never yield valid:true.
        r = self.client.post("/api/v1/public/verify-key", json={"key": self.key, "device_id": "x"})
        self.assertEqual(r.status_code, 200)
        _, env = T.verify_compact(r.get_json()["envelope"], _PUB, expected_typ="APEX-RES")
        self.assertFalse(env["valid"])
        self.assertNotIn("token", env)

    def test_public_keys_endpoint(self):
        r = self.client.get("/api/v1/public/keys")
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual(body["active"], KID)
        entry = next(k for k in body["keys"] if k["kid"] == KID)
        self.assertEqual(entry["x_hex"], f"{_KEY['x']:064x}")
        self.assertEqual(entry["y_hex"], f"{_KEY['y']:064x}")


class RateLimitTests(unittest.TestCase):
    def test_rate_limit_window(self):
        tmp = tempfile.mkdtemp(prefix="apex_rl_")
        try:
            import apex_db
            con = apex_db.connect(Path(tmp) / "rl.sqlite3")
            S.init_schema(con)
            for i in range(3):
                S.rate_limit(con, "bucket", 3, 60, ts_s=1_700_000_000 + i)
            with self.assertRaises(S.RateLimitError) as ctx:
                S.rate_limit(con, "bucket", 3, 60, ts_s=1_700_000_010)
            self.assertGreaterEqual(ctx.exception.retry_after, 1)
            # Next window is allowed again.
            S.rate_limit(con, "bucket", 3, 60, ts_s=1_700_000_061)
            con.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
