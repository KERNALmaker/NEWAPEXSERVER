"""SQLite durability, concurrency and backup helpers for the APEX panel.

All databases run in WAL mode with full fsync, foreign keys and a 30s busy
timeout so multiple gunicorn workers can safely share the Railway volume.
"""
from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path

PRAGMAS = (
    "PRAGMA busy_timeout=30000",
    "PRAGMA foreign_keys=ON",
    "PRAGMA synchronous=FULL",
    "PRAGMA secure_delete=ON",
    "PRAGMA temp_store=MEMORY",
)


def _chmod(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _prepare_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _chmod(path.parent, 0o700)


def connect(path, timeout: float = 30.0) -> sqlite3.Connection:
    """Open a hardened connection. Every caller gets the same safety pragmas."""
    path = Path(path)
    _prepare_parent(path)
    con = sqlite3.connect(str(path), timeout=timeout)
    con.row_factory = sqlite3.Row
    for pragma in PRAGMAS:
        con.execute(pragma)
    _chmod(path, 0o600)
    return con


def configure(path) -> None:
    """Persist WAL mode and safe checkpoint settings for a database file."""
    path = Path(path)
    _prepare_parent(path)
    con = sqlite3.connect(str(path), timeout=30)
    try:
        con.execute("PRAGMA busy_timeout=30000")
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=FULL")
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA secure_delete=ON")
        con.execute("PRAGMA wal_autocheckpoint=1000")
    finally:
        con.close()
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(str(path) + suffix)
        if candidate.exists():
            _chmod(candidate, 0o600)


def integrity_ok(path) -> bool:
    path = Path(path)
    if not path.exists():
        return True
    try:
        con = connect(path)
        try:
            rows = con.execute("PRAGMA quick_check").fetchall()
            return bool(rows) and all(str(r[0]).lower() == "ok" for r in rows)
        finally:
            con.close()
    except sqlite3.DatabaseError:
        return False


def verify_integrity(path) -> None:
    if not integrity_ok(path):
        raise RuntimeError(f"Database integrity check failed for {Path(path).name}. Restore from a backup.")


def backup_database(path, backup_dir, keep: int = 8) -> Path | None:
    """Create a consistent single-file snapshot using SQLite's online backup API."""
    path = Path(path)
    if not path.exists():
        return None
    backup_dir = Path(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    _chmod(backup_dir, 0o700)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + f"-{int(time.time() * 1000) % 1000:03d}-{os.getpid()}"
    final = backup_dir / f"{path.stem}-{stamp}.sqlite3"
    tmp = backup_dir / f".{path.stem}-{stamp}.tmp"
    src = dst = None
    try:
        src = connect(path)
        dst = sqlite3.connect(str(tmp), timeout=30)
        src.backup(dst)
        dst.execute("PRAGMA journal_mode=DELETE")
        dst.commit()
        dst.close()
        dst = None
        _chmod(tmp, 0o600)
        os.replace(tmp, final)
    except Exception:
        if dst is not None:
            try:
                dst.close()
            except Exception:
                pass
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    finally:
        if src is not None:
            src.close()
    snapshots = sorted(backup_dir.glob(f"{path.stem}-*.sqlite3"), key=lambda p: (p.stat().st_mtime_ns, p.name))
    for old in snapshots[:-max(1, int(keep))]:
        try:
            old.unlink(missing_ok=True)
        except OSError:
            pass
    return final


def list_backups(backup_dir) -> list[dict]:
    backup_dir = Path(backup_dir)
    if not backup_dir.exists():
        return []
    items = []
    for p in sorted(backup_dir.glob("*.sqlite3"), key=lambda x: (x.stat().st_mtime_ns, x.name), reverse=True):
        try:
            st = p.stat()
            items.append({"name": p.name, "size": st.st_size, "createdAt": int(st.st_mtime * 1000)})
        except OSError:
            continue
    return items


def status(path) -> dict:
    path = Path(path)
    info = {"name": path.name, "exists": path.exists(), "size": 0, "walSize": 0, "journalMode": "", "synchronous": "", "integrity": False}
    if not path.exists():
        return info
    try:
        info["size"] = path.stat().st_size
        wal = Path(str(path) + "-wal")
        if wal.exists():
            info["walSize"] = wal.stat().st_size
        con = connect(path)
        try:
            info["journalMode"] = str(con.execute("PRAGMA journal_mode").fetchone()[0]).lower()
            info["synchronous"] = str(con.execute("PRAGMA synchronous").fetchone()[0])
            info["busyTimeout"] = int(con.execute("PRAGMA busy_timeout").fetchone()[0])
            info["integrity"] = all(str(r[0]).lower() == "ok" for r in con.execute("PRAGMA quick_check").fetchall())
        finally:
            con.close()
    except (sqlite3.DatabaseError, OSError):
        info["integrity"] = False
    return info
