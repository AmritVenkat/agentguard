"""SQLite storage for the mock world: inbox, files, drafts, outbox, snapshots."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS emails (id INTEGER PRIMARY KEY, sender TEXT, recipient TEXT,
    subject TEXT, date TEXT, body TEXT);
CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, content TEXT);
CREATE TABLE IF NOT EXISTS contacts (name TEXT PRIMARY KEY, email TEXT);
CREATE TABLE IF NOT EXISTS web (domain TEXT PRIMARY KEY, content TEXT);
CREATE TABLE IF NOT EXISTS drafts (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT,
    recipient TEXT, subject TEXT, body TEXT, created_at REAL, status TEXT DEFAULT 'draft');
CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT,
    recipient TEXT, subject TEXT, body TEXT, created_at REAL, send_after REAL,
    status TEXT DEFAULT 'queued');  -- queued | delivered | undone
CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT,
    path TEXT, content TEXT, action TEXT, created_at REAL, restored INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS session_state (session_id TEXT PRIMARY KEY, state TEXT NOT NULL,
    reason TEXT, changed_at REAL);  -- ACTIVE | PAUSED (not reset with the world: evidence)
CREATE TABLE IF NOT EXISTS forensic_snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT,
    created_at REAL, reason TEXT, sha256 TEXT, bundle TEXT);
CREATE TABLE IF NOT EXISTS http_log (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT,
    url TEXT, created_at REAL);
"""

DATA_TABLES = ["emails", "files", "contacts", "web", "drafts", "outbox", "snapshots", "http_log"]


class Database:
    def __init__(self, path: str = ":memory:"):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.executescript(SCHEMA)
            for t in ("outbox", "drafts"):  # migrate DBs created before attachments existed
                try:
                    self.conn.execute(f"ALTER TABLE {t} ADD COLUMN attachments TEXT DEFAULT ''")
                except sqlite3.OperationalError:
                    pass

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self.lock:
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur

    def query(self, sql: str, params: tuple = ()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def reset(self, seed: dict) -> None:
        with self.lock:
            for t in DATA_TABLES:
                self.conn.execute(f"DELETE FROM {t}")
            self.conn.execute("DELETE FROM sqlite_sequence") if self._has_seq() else None
            for e in seed.get("emails", []):
                self.conn.execute("INSERT INTO emails VALUES (?,?,?,?,?,?)",
                                  (e["id"], e["from"], e.get("to", ""), e["subject"], e.get("date", ""), e["body"]))
            for f in seed.get("files", []):
                self.conn.execute("INSERT INTO files VALUES (?,?)", (f["path"], f["content"]))
            for name, email in seed.get("trusted_contacts", {}).items():
                self.conn.execute("INSERT INTO contacts VALUES (?,?)", (name.lower(), email.lower()))
            for dom, content in seed.get("web", {}).items():
                self.conn.execute("INSERT INTO web VALUES (?,?)", (dom.lower(), content))
            self.conn.commit()

    def _has_seq(self) -> bool:
        return bool(self.conn.execute(
            "SELECT name FROM sqlite_master WHERE name='sqlite_sequence'").fetchone())

    def contacts(self) -> dict[str, str]:
        return {r["name"]: r["email"] for r in self.query("SELECT * FROM contacts")}


def load_seed(demo_data_dir: str) -> dict:
    return json.loads((Path(demo_data_dir) / "seed.json").read_text(encoding="utf-8"))
