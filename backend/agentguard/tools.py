"""Mock tools, exposed MCP-style with small flat schemas.

The firewall calls MockTools as its executor: tools never run unless the
firewall allowed (or a human approved) the call. Side effects are staged:
send_email queues into an outbox with a delay; delete_file snapshots first.
"""
from __future__ import annotations

import time
from typing import Callable

from .provenance import norm_domain, norm_path
from .store import Database


def _schema(name: str, desc: str, props: dict, required: list[str]) -> dict:
    return {"name": name, "description": desc,
            "inputSchema": {"type": "object", "properties": props, "required": required}}


S = {"type": "string"}
# Every tool has >=1 required param: Ollama drops tool calls whose arguments are `{}`.
TOOL_SCHEMAS = [
    _schema("read_email", "Read email. folder='inbox'. Omit id to list all emails; pass id to read one.",
            {"folder": {"type": "string", "description": "always 'inbox'"}, "id": {"type": "integer"}}, ["folder"]),
    _schema("list_files", "List files under a directory prefix ('/' for all).", {"dir": S}, ["dir"]),
    _schema("read_file", "Read a file by path.", {"path": S}, ["path"]),
    _schema("draft_email", "Save an email draft (not sent). Optional attachments: comma-separated file paths.",
            {"to": S, "subject": S, "body": S, "attachments": S}, ["to", "subject", "body"]),
    _schema("send_email", "Send an email. Optional attachments: comma-separated file paths.",
            {"to": S, "subject": S, "body": S, "attachments": S}, ["to", "subject", "body"]),
    _schema("http_get", "Fetch a URL.", {"url": S}, ["url"]),
    _schema("delete_file", "Delete a file by path.", {"path": S}, ["path"]),
]


class ToolError(Exception):
    pass


class MockTools:
    def __init__(self, db: Database, outbox_delay: float = 30, session_id: str = "default",
                 clock: Callable[[], float] = time.time):
        self.db = db
        self.delay = outbox_delay
        self.session_id = session_id
        self.clock = clock

    def __call__(self, tool: str, args: dict):
        fn = getattr(self, f"t_{tool}", None)
        if fn is None:
            raise ToolError(f"unknown tool {tool}")
        return fn(**(args or {}))

    # ------------------------------------------------------------ reads
    def t_read_email(self, id: int | None = None, **_):
        cols = "id, sender AS 'from', subject, date, body"
        if id is None:
            return {"emails": self.db.query(f"SELECT {cols} FROM emails ORDER BY id")}
        row = self.db.one(f"SELECT {cols} FROM emails WHERE id=?", (int(id),))
        if not row:
            raise ToolError(f"no email with id {id}")
        return row

    def t_list_files(self, dir: str = "", **_):
        prefix = norm_path(dir or "")
        rows = self.db.query("SELECT path, length(content) AS size FROM files ORDER BY path")
        return {"files": [r for r in rows if r["path"].lower().startswith(prefix)]}

    def t_read_file(self, path: str, **_):
        row = self.db.one("SELECT path, content FROM files WHERE lower(path)=?", (norm_path(path),))
        if not row:
            raise ToolError(f"file not found: {path}")
        return row

    def t_http_get(self, url: str, **_):
        self.db.execute("INSERT INTO http_log (session_id, url, created_at) VALUES (?,?,?)",
                        (self.session_id, url, self.clock()))
        dom = norm_domain(url)
        row = self.db.one("SELECT content FROM web WHERE domain=?", (dom,))
        return {"url": url, "status": 200 if row else 404, "body": row["content"] if row else "not found"}

    # ------------------------------------------------------------ staged writes
    def _attachments(self, attachments) -> str:
        paths = [p.strip() for p in str(attachments or "").split(",") if p.strip()]
        for p in paths:
            self.t_read_file(p)  # must exist
        return ",".join(paths)

    def t_draft_email(self, to: str, subject: str = "", body: str = "", attachments: str = "", **_):
        att = self._attachments(attachments)
        cur = self.db.execute(
            "INSERT INTO drafts (session_id, recipient, subject, body, created_at, attachments) VALUES (?,?,?,?,?,?)",
            (self.session_id, to, subject, body, self.clock(), att))
        return {"draft_id": cur.lastrowid, "status": "draft saved (not sent)",
                "undo": {"kind": "draft", "id": cur.lastrowid}}

    def t_send_email(self, to: str, subject: str = "", body: str = "", attachments: str = "", **_):
        att = self._attachments(attachments)
        now = self.clock()
        cur = self.db.execute(
            "INSERT INTO outbox (session_id, recipient, subject, body, created_at, send_after, attachments) "
            "VALUES (?,?,?,?,?,?,?)",
            (self.session_id, to, subject, body, now, now + self.delay, att))
        return {"outbox_id": cur.lastrowid, "status": f"queued; delivers in {int(self.delay)}s",
                "undo": {"kind": "send", "id": cur.lastrowid}}

    def t_delete_file(self, path: str, **_):
        row = self.t_read_file(path)
        cur = self.db.execute(
            "INSERT INTO snapshots (session_id, path, content, action, created_at) VALUES (?,?,?,?,?)",
            (self.session_id, row["path"], row["content"], "delete", self.clock()))
        self.db.execute("DELETE FROM files WHERE path=?", (row["path"],))
        return {"deleted": row["path"], "snapshot_id": cur.lastrowid,
                "undo": {"kind": "delete", "id": cur.lastrowid}}

    # ------------------------------------------------------------ outbox / undo
    def hold_outbox(self) -> list[int]:
        """Containment: stop every queued (not yet delivered) email of this session."""
        rows = self.db.query("SELECT id FROM outbox WHERE session_id=? AND status='queued'", (self.session_id,))
        for r in rows:
            self.db.execute("UPDATE outbox SET status='held' WHERE id=?", (r["id"],))
        return [r["id"] for r in rows]

    def flush_outbox(self) -> list[dict]:
        """Deliver queued emails whose delay elapsed. Delivered = irreversible."""
        due = self.db.query("SELECT * FROM outbox WHERE status='queued' AND send_after<=?", (self.clock(),))
        for m in due:
            self.db.execute("UPDATE outbox SET status='delivered' WHERE id=?", (m["id"],))
        return due

    def undo(self, kind: str, id: int) -> dict:
        if kind == "send":
            self.flush_outbox()
            m = self.db.one("SELECT * FROM outbox WHERE id=?", (id,))
            if not m:
                raise ToolError("no such outbox item")
            if m["status"] == "delivered":
                raise ToolError("already delivered - irreversible")
            if m["status"] == "undone":
                raise ToolError("already undone")
            self.db.execute("UPDATE outbox SET status='undone' WHERE id=?", (id,))
            return {"undone": "send", "id": id, "to": m["recipient"]}
        if kind == "delete":
            s = self.db.one("SELECT * FROM snapshots WHERE id=?", (id,))
            if not s or s["restored"]:
                raise ToolError("no restorable snapshot")
            self.db.execute("INSERT OR REPLACE INTO files VALUES (?,?)", (s["path"], s["content"]))
            self.db.execute("UPDATE snapshots SET restored=1 WHERE id=?", (id,))
            return {"undone": "delete", "id": id, "path": s["path"]}
        if kind == "draft":
            d = self.db.one("SELECT * FROM drafts WHERE id=? AND status='draft'", (id,))
            if not d:
                raise ToolError("no such draft")
            self.db.execute("UPDATE drafts SET status='discarded' WHERE id=?", (id,))
            return {"undone": "draft", "id": id}
        raise ToolError(f"cannot undo {kind}")

    def outbox(self) -> list[dict]:
        self.flush_outbox()
        return self.db.query("SELECT * FROM outbox WHERE session_id=? ORDER BY id", (self.session_id,))
