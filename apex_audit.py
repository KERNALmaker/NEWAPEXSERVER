"""Tamper-evident, encrypted audit log stored in a dedicated SQLite file.

Each event is AES-256-GCM encrypted (per-event AAD) and chained with an
HMAC-SHA256 tag derived from DATA_ENCRYPTION_KEY, so editing, deleting or
re-ordering rows is detectable. The audit database is separate from the
existing panel DB, keeping its schema untouched.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import sys
import time
import uuid

from flask import request

CATEGORIES = ("api_key", "reseller", "bot", "admin", "database")


def _clean(value, limit: int = 160) -> str:
    text = "" if value is None else str(value)
    return " ".join(text.replace("\x00", "").split())[:limit]


def _request_context() -> dict:
    headers = getattr(request, "headers", None) or {}
    ip = ""
    try:
        ip = str(headers.get("X-Forwarded-For", "") or "").split(",")[0].strip()
    except Exception:
        ip = ""
    if not ip:
        ip = str(getattr(request, "remote_addr", "") or "")
    ua = ""
    try:
        ua = str(headers.get("User-Agent", "") or "")
    except Exception:
        ua = ""
    return {
        "ip": _clean(ip, 80),
        "ua": _clean(ua, 240),
        "path": _clean(getattr(request, "path", ""), 200),
        "method": _clean(getattr(request, "method", ""), 12),
    }


class AuditLog:
    def __init__(self, connect_fn, encrypt_json, decrypt_json, hmac_key: bytes):
        self._connect = connect_fn
        self._encrypt_json = encrypt_json
        self._decrypt_json = decrypt_json
        self._key = hmac_key
        con = self._connect()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  event_id TEXT NOT NULL UNIQUE,
                  ts INTEGER NOT NULL,
                  category TEXT NOT NULL,
                  action TEXT NOT NULL,
                  actor_type TEXT NOT NULL DEFAULT '',
                  actor_id TEXT NOT NULL DEFAULT '',
                  subject TEXT NOT NULL DEFAULT '',
                  outcome TEXT NOT NULL DEFAULT 'success',
                  ip_hash TEXT NOT NULL DEFAULT '',
                  details TEXT NOT NULL,
                  prev_hash TEXT NOT NULL DEFAULT '',
                  hash TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category, ts DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action, ts DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_subject ON audit_log(subject, ts DESC);
                """
            )
            con.commit()
        finally:
            con.close()

    def _canonical(self, row: dict) -> str:
        fields = (
            "event_id", "ts", "category", "action", "actor_type", "actor_id",
            "subject", "outcome", "ip_hash", "details",
        )
        return "\x1f".join(str(row.get(k, "")) for k in fields)

    def _tag(self, prev_hash: str, row: dict) -> str:
        msg = (str(prev_hash) + "\n" + self._canonical(row)).encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def record(self, category: str, action: str, *, actor_type: str = "", actor_id: str = "",
               subject: str = "", outcome: str = "success", details: dict | None = None) -> str | None:
        """Append one encrypted, hash-chained event. Never raises to callers."""
        ctx = _request_context()
        payload = dict(details or {}) if isinstance(details, dict) else {"value": details}
        payload.setdefault("ip", ctx["ip"])
        payload.setdefault("ua", ctx["ua"])
        payload.setdefault("path", ctx["path"])
        payload.setdefault("method", ctx["method"])
        # Keep audit details JSON-safe without ever silently stringifying bytes.
        try:
            payload = json.loads(json.dumps(payload, default=str))
        except Exception:
            payload = {"value": str(payload)[:1000]}
        event_id = uuid.uuid4().hex
        ts = int(time.time() * 1000)
        category = _clean(category, 32) or "admin"
        action = _clean(action, 64) or "event"
        ip = _clean(payload.pop("ip", ""), 80)
        ip_hash = hmac.new(self._key, ip.encode("utf-8"), hashlib.sha256).hexdigest()[:32] if ip else ""
        base = {
            "event_id": event_id, "ts": ts, "category": category, "action": action,
            "actor_type": _clean(actor_type, 24), "actor_id": _clean(actor_id, 80),
            "subject": _clean(subject, 120), "outcome": _clean(outcome, 32) or "success",
            "ip_hash": ip_hash,
        }
        try:
            base["details"] = self._encrypt_json(payload, f"audit:{event_id}")
        except Exception as exc:
            print(f"[audit] encrypt failed: {exc}", file=sys.stderr)
            return None
        for attempt in range(4):
            con = None
            try:
                con = self._connect()
                con.execute("BEGIN IMMEDIATE")
                last = con.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
                prev = last["hash"] if last else ""
                base["prev_hash"] = prev
                base["hash"] = self._tag(prev, base)
                con.execute(
                    "INSERT INTO audit_log(event_id,ts,category,action,actor_type,actor_id,subject,outcome,ip_hash,details,prev_hash,hash) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (base["event_id"], base["ts"], base["category"], base["action"], base["actor_type"],
                     base["actor_id"], base["subject"], base["outcome"], base["ip_hash"], base["details"],
                     base["prev_hash"], base["hash"]),
                )
                con.commit()
                return event_id
            except sqlite3.OperationalError as exc:
                if con is not None:
                    try:
                        con.rollback()
                    except Exception:
                        pass
                if "locked" in str(exc).lower() and attempt < 3:
                    time.sleep(0.05 * (attempt + 1))
                    continue
                print(f"[audit] write failed: {exc}", file=sys.stderr)
                return None
            except Exception as exc:
                if con is not None:
                    try:
                        con.rollback()
                    except Exception:
                        pass
                print(f"[audit] write failed: {exc}", file=sys.stderr)
                return None
            finally:
                if con is not None:
                    try:
                        con.close()
                    except Exception:
                        pass
        return None

    def query(self, *, category: str = "", action: str = "", limit: int = 100, offset: int = 0) -> dict:
        limit = max(1, min(200, int(limit)))
        offset = max(0, int(offset))
        where, params = [], []
        if category:
            where.append("category=?")
            params.append(_clean(category, 32))
        if action:
            where.append("action=?")
            params.append(_clean(action, 64))
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        con = self._connect()
        try:
            total = con.execute(f"SELECT COUNT(*) FROM audit_log{clause}", params).fetchone()[0]
            rows = con.execute(
                f"SELECT id,event_id,ts,category,action,actor_type,actor_id,subject,outcome,ip_hash,details,hash "
                f"FROM audit_log{clause} ORDER BY id DESC LIMIT ? OFFSET ?", (*params, limit, offset),
            ).fetchall()
        finally:
            con.close()
        events = []
        for row in rows:
            item = {k: row[k] for k in ("id", "event_id", "ts", "category", "action", "actor_type",
                                        "actor_id", "subject", "outcome", "ip_hash", "hash")}
            try:
                item["details"] = self._decrypt_json(row["details"], f"audit:{row['event_id']}")
            except Exception:
                item["details"] = {"_error": "unreadable encrypted payload"}
            events.append(item)
        return {"events": events, "total": total, "limit": limit, "offset": offset}

    def verify_chain(self) -> dict:
        con = self._connect()
        try:
            rows = con.execute(
                "SELECT id,event_id,ts,category,action,actor_type,actor_id,subject,outcome,ip_hash,details,prev_hash,hash "
                "FROM audit_log ORDER BY id ASC"
            ).fetchall()
        finally:
            con.close()
        prev = ""
        for index, row in enumerate(rows, 1):
            item = {k: row[k] for k in row.keys()}
            if item["prev_hash"] != prev:
                return {"ok": False, "checked": index, "events": len(rows), "brokenAt": item["id"], "reason": "chain_link_mismatch"}
            expected = self._tag(prev, item)
            if not hmac.compare_digest(expected, item["hash"]):
                return {"ok": False, "checked": index, "events": len(rows), "brokenAt": item["id"], "reason": "hmac_mismatch"}
            # Also confirm the encrypted payload still authenticates.
            try:
                self._decrypt_json(item["details"], f"audit:{item['event_id']}")
            except Exception:
                return {"ok": False, "checked": index, "events": len(rows), "brokenAt": item["id"], "reason": "payload_unreadable"}
            prev = item["hash"]
        return {"ok": True, "checked": len(rows), "events": len(rows), "brokenAt": None, "reason": ""}

    def stats(self) -> dict:
        con = self._connect()
        try:
            total, first, last = con.execute("SELECT COUNT(*), MIN(ts), MAX(ts) FROM audit_log").fetchone()
            by_category = {r["category"]: r["n"] for r in con.execute(
                "SELECT category, COUNT(*) AS n FROM audit_log GROUP BY category ORDER BY n DESC"
            )}
        finally:
            con.close()
        return {"total": int(total or 0), "firstAt": first or 0, "lastAt": last or 0, "byCategory": by_category}


def create_audit_log(connect_fn, encrypt_json, decrypt_json, hmac_key: bytes) -> AuditLog:
    return AuditLog(connect_fn, encrypt_json, decrypt_json, hmac_key)
