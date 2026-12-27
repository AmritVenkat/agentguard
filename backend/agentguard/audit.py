"""Tamper-evident audit log.

Every firewall event is appended to a hash chain:
    hash_i = sha256(hash_{i-1} || canonical_json(session_id, ts, type, data))
Editing, deleting or reordering any stored row breaks verification from that
row on. With a signer, every row's hash is also signed with Ed25519, so an
attacker with database write access but without the signing key cannot
rewrite the chain (recomputing hashes no longer suffices). Dropping the newest
rows is still only detectable against an exported/anchored head.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading

from .ed25519 import Signer, row_message

GENESIS = "0" * 64

SCHEMA = """CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY, session_id TEXT, ts REAL, type TEXT, data TEXT, prev TEXT, hash TEXT)"""


def _digest(prev: str, session_id: str, ts: float, type_: str, data: str) -> str:
    body = json.dumps([session_id, round(ts, 6), type_, data], separators=(",", ":"))
    return hashlib.sha256((prev + body).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str = ":memory:", signer: Signer | None = None):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.signer = signer
        with self.lock:
            self.conn.execute(SCHEMA)
            cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(audit_log)")}
            if "sig" not in cols:  # migrate logs created before row signing
                self.conn.execute("ALTER TABLE audit_log ADD COLUMN sig TEXT")
            self.conn.commit()

    @property
    def public_key_hex(self) -> str | None:
        return self.signer.public_hex if self.signer else None

    def head(self) -> str:
        with self.lock:
            r = self.conn.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        return r["hash"] if r else GENESIS

    def append(self, event: dict) -> str:
        sid = str(event.get("session_id", ""))
        ts = float(event.get("ts", 0.0))
        type_ = str(event.get("type", ""))
        data = json.dumps({k: v for k, v in event.items() if k not in ("session_id", "ts", "type")},
                          sort_keys=True, default=str, separators=(",", ":"))
        with self.lock:
            prev = self.head()
            h = _digest(prev, sid, ts, type_, data)
            sig = self.signer.sign(row_message(h)).hex() if self.signer else None
            self.conn.execute("INSERT INTO audit_log (session_id, ts, type, data, prev, hash, sig) "
                              "VALUES (?,?,?,?,?,?,?)", (sid, round(ts, 6), type_, data, prev, h, sig))
            self.conn.commit()
        return h

    def entries(self, session_id: str | None = None, limit: int = 500, since: int = 0) -> list[dict]:
        q, p = "SELECT * FROM audit_log WHERE seq > ?", [since]
        if session_id:
            q += " AND session_id = ?"
            p.append(session_id)
        with self.lock:
            rows = self.conn.execute(q + " ORDER BY seq LIMIT ?", (*p, limit)).fetchall()
        return [{**dict(r), "data": json.loads(r["data"])} for r in rows]

    def raw_rows(self) -> list[dict]:
        """Rows exactly as stored (data is the canonical JSON string that was hashed)."""
        with self.lock:
            return [dict(r) for r in self.conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()]

    def verify(self) -> dict:
        prev, n = GENESIS, 0
        with self.lock:
            rows = self.conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
        for r in rows:
            if r["prev"] != prev or _digest(prev, r["session_id"], r["ts"], r["type"], r["data"]) != r["hash"]:
                return {"ok": False, "count": len(rows), "broken_at": r["seq"], "head": prev}
            prev, n = r["hash"], n + 1
        return {"ok": True, "count": n, "broken_at": None, "head": prev}
