"""Persistence helpers for APEX V2 device binding, challenges, nonces and rate limits."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import time
import uuid


class RateLimitError(RuntimeError):
    def __init__(self, retry_after: int):
        super().__init__("rate_limited")
        self.retry_after = max(1, int(retry_after))


def now_ms() -> int:
    return int(time.time() * 1000)


def _now_s() -> int:
    return int(time.time())


def init_schema(con) -> None:
    # Add a stable, non-secret license identifier used as the token subject.
    if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='licenses'").fetchone():
        cols = {row[1] for row in con.execute("PRAGMA table_info(licenses)").fetchall()}
        if "lid" not in cols:
            con.execute("ALTER TABLE licenses ADD COLUMN lid TEXT")
        con.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_licenses_lid ON licenses(lid) WHERE lid IS NOT NULL")
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS apex_license_state (
          lid TEXT PRIMARY KEY,
          token_version INTEGER NOT NULL DEFAULT 1,
          max_devices INTEGER NOT NULL DEFAULT 1,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS apex_devices (
          lid TEXT NOT NULL,
          key_thumb TEXT NOT NULL,
          pubkey_spki TEXT NOT NULL,
          install_id TEXT NOT NULL DEFAULT '',
          cert TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'active',
          created_at INTEGER NOT NULL,
          last_seen INTEGER NOT NULL DEFAULT 0,
          revoked_at INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY (lid, key_thumb)
        );
        CREATE INDEX IF NOT EXISTS idx_apex_devices_thumb ON apex_devices(key_thumb);
        CREATE TABLE IF NOT EXISTS apex_challenges (
          nonce TEXT PRIMARY KEY,
          purpose TEXT NOT NULL,
          exp INTEGER NOT NULL,
          used INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_apex_challenges_exp ON apex_challenges(exp);
        CREATE TABLE IF NOT EXISTS apex_nonces (
          nonce TEXT PRIMARY KEY,
          key_thumb TEXT NOT NULL,
          purpose TEXT NOT NULL,
          exp INTEGER NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_apex_nonces_exp ON apex_nonces(exp);
        CREATE TABLE IF NOT EXISTS apex_rate_limits (
          bucket TEXT NOT NULL,
          window_start INTEGER NOT NULL,
          count INTEGER NOT NULL,
          PRIMARY KEY (bucket, window_start)
        );
        """
    )


def ensure_license_id(con, key: str, data: dict, encrypt_json, license_context: str,
                      max_devices: int = 1) -> tuple[str, dict]:
    """Return a persistent random license id, storing it in the encrypted row."""
    lid = str(data.get("lid") or "")
    if not lid:
        lid = uuid.uuid4().hex
        data["lid"] = lid
        con.execute(
            "UPDATE licenses SET data=?, lid=? WHERE key=?",
            (encrypt_json(data, license_context), lid, key),
        )
    elif all(ch in "0123456789abcdef" for ch in lid) and len(lid) == 32:
        con.execute("UPDATE licenses SET lid=? WHERE key=? AND (lid IS NULL OR lid='')", (lid, key))
    else:
        # Never issue tokens for a malformed/forged id stored in a legacy row.
        raise ValueError("invalid license id")
    ts = now_ms()
    con.execute(
        "INSERT OR IGNORE INTO apex_license_state(lid,token_version,max_devices,created_at,updated_at) "
        "VALUES(?,1,?,?,?)",
        (lid, max(1, int(max_devices or 1)), ts, ts),
    )
    data["lid"] = lid
    return lid, data


def get_state(con, lid: str):
    return con.execute("SELECT * FROM apex_license_state WHERE lid=?", (lid,)).fetchone()


def get_device(con, lid: str, thumb: str):
    return con.execute("SELECT * FROM apex_devices WHERE lid=? AND key_thumb=?", (lid, thumb)).fetchone()


def active_devices(con, lid: str):
    return con.execute(
        "SELECT * FROM apex_devices WHERE lid=? AND status='active' ORDER BY created_at",
        (lid,),
    ).fetchall()


def bind_device(con, lid: str, thumb: str, spki_b64: str, install: str, cert: str,
                max_devices: int, ts: int | None = None) -> bool:
    """Bind a device key if it is already active or there is an active slot."""
    ts = now_ms() if ts is None else int(ts)
    current = get_device(con, lid, thumb)
    if current and current["status"] == "active":
        con.execute(
            "UPDATE apex_devices SET install_id=?, cert=?, last_seen=? WHERE lid=? AND key_thumb=?",
            (install, cert, ts, lid, thumb),
        )
        return True
    limit = max(1, int(max_devices or 1))
    active = len(active_devices(con, lid))
    if current is None and active >= limit:
        return False
    # A previously revoked key can be re-enrolled only after all active slots
    # are free (i.e. an admin reset) or while capacity exists.
    if current and current["status"] != "active" and active >= limit:
        return False
    con.execute(
        "INSERT INTO apex_devices(lid,key_thumb,pubkey_spki,install_id,cert,status,created_at,last_seen,revoked_at) "
        "VALUES(?,?,?,?,?,'active',?,?,0) ON CONFLICT(lid,key_thumb) DO UPDATE SET "
        "pubkey_spki=excluded.pubkey_spki, install_id=excluded.install_id, cert=excluded.cert, "
        "status='active', last_seen=excluded.last_seen, revoked_at=0",
        (lid, thumb, spki_b64, install, cert, ts, ts),
    )
    return True


def bump_token_version(con, lid: str, ts_ms: int | None = None) -> int:
    """Invalidate every outstanding access token for a license."""
    if not lid:
        return 0
    ts = now_ms() if ts_ms is None else int(ts_ms)
    row = get_state(con, lid)
    if row is None:
        con.execute(
            "INSERT OR IGNORE INTO apex_license_state(lid,token_version,max_devices,created_at,updated_at) "
            "VALUES(?,2,1,?,?)",
            (lid, ts, ts),
        )
        row = get_state(con, lid)
    else:
        con.execute(
            "UPDATE apex_license_state SET token_version=token_version+1, updated_at=? WHERE lid=?",
            (ts, lid),
        )
        row = get_state(con, lid)
    return int(row["token_version"])


def revoke_devices(con, lid: str, reason: str = "") -> int:
    """Increment token_version and revoke every bound device for a license."""
    ts = now_ms()
    new_tv = bump_token_version(con, lid, ts)
    con.execute(
        "UPDATE apex_devices SET status='revoked', revoked_at=? WHERE lid=? AND status='active'",
        (ts, lid),
    )
    return new_tv if new_tv else 2


def delete_license_state(con, lid: str) -> None:
    if not lid:
        return
    con.execute("DELETE FROM apex_devices WHERE lid=?", (lid,))
    con.execute("DELETE FROM apex_license_state WHERE lid=?", (lid,))


def create_challenge(con, purpose: str, ttl_s: int = 60, ts_ms: int | None = None) -> dict:
    ts_ms = now_ms() if ts_ms is None else int(ts_ms)
    now_s = ts_ms // 1000
    con.execute("DELETE FROM apex_challenges WHERE exp < ?", (ts_ms - 60_000,))
    nonce = secrets.token_bytes(16)
    import apex_v2_tokens as T
    nonce_s = T.b64u_encode(nonce)
    exp_s = now_s + int(ttl_s)
    con.execute(
        "INSERT INTO apex_challenges(nonce,purpose,exp,used,created_at) VALUES(?,?,?,0,?)",
        (nonce_s, purpose, exp_s * 1000, ts_ms),
    )
    return {"nonce": nonce_s, "purpose": purpose, "exp": exp_s, "st": ts_ms}


def consume_challenge(con, nonce: str, purpose: str, ts_ms: int | None = None) -> bool:
    ts_ms = now_ms() if ts_ms is None else int(ts_ms)
    cur = con.execute(
        "UPDATE apex_challenges SET used=1 WHERE nonce=? AND purpose=? AND used=0 AND exp>=?",
        (nonce, purpose, ts_ms),
    )
    return cur.rowcount == 1


def consume_nonce(con, nonce: str, thumb: str, purpose: str, ts_ms: int | None = None) -> bool:
    ts_ms = now_ms() if ts_ms is None else int(ts_ms)
    con.execute("DELETE FROM apex_nonces WHERE exp < ?", (ts_ms - 300_000,))
    try:
        con.execute(
            "INSERT INTO apex_nonces(nonce,key_thumb,purpose,exp,created_at) VALUES(?,?,?,?,?)",
            (nonce, thumb, purpose, ts_ms + 300_000, ts_ms),
        )
    except sqlite3.IntegrityError:
        return False
    return True


def rate_limit(con, bucket: str, limit: int, window_s: int, ts_s: int | None = None):
    """Count one attempt in a fixed window. Raises RateLimitError when exceeded."""
    now_s = _now_s() if ts_s is None else int(ts_s)
    window = now_s - (now_s % int(window_s))
    con.execute("DELETE FROM apex_rate_limits WHERE window_start < ?", (window - 3600,))
    row = con.execute(
        "INSERT INTO apex_rate_limits(bucket,window_start,count) VALUES(?,?,1) "
        "ON CONFLICT(bucket,window_start) DO UPDATE SET count=count+1 RETURNING count",
        (bucket, window),
    ).fetchone()
    count = int(row[0])
    if count > int(limit):
        retry = max(1, (window + int(window_s)) - now_s)
        raise RateLimitError(retry)


def ref(secret: bytes, value: str, length: int = 16) -> str:
    return hmac.new(secret, str(value).encode("utf-8"), hashlib.sha256).hexdigest()[:length]
