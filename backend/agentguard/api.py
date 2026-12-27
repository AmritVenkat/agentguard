"""HTTP API + SSE.

Approvals only come in through /api/approvals/{id}/approve|deny carrying the
HMAC signature the UI received in the approval card. /api/chat feeds the
agent and never touches approvals, so typing "yes" approves nothing.
"""
from __future__ import annotations

import asyncio
import json
import threading
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse
from starlette.concurrency import run_in_threadpool

from .approvals import ApprovalError
from .audit import AuditLog
from .config import Settings
from .events import EventBus
from .replay import list_scenarios
from .session import Session
from .store import Database, load_seed
from .tools import TOOL_SCHEMAS, ToolError


class SessionIn(BaseModel):
    mode: str = "replay"  # replay | live
    firewall_on: bool = True
    naive_agent: bool = False
    step_delay: float = 0.8
    quarantine: bool = True


class SettingsIn(BaseModel):
    firewall_on: bool | None = None
    naive_agent: bool | None = None


class ChatIn(BaseModel):
    message: str
    wait: bool = False  # tests / scripts: block until the agent finishes


class ApproveIn(BaseModel):
    signature: str
    edits: dict | None = None


class DenyIn(BaseModel):
    signature: str


class EditIn(BaseModel):
    signature: str
    edits: dict


class ResumeIn(BaseModel):
    token: str


class WhatIfIn(BaseModel):
    case_id: str = Field(min_length=1, max_length=80)


class KillIn(BaseModel):
    reason: str = "manual emergency stop"


class InjectIn(BaseModel):
    carrier: str = "email"  # email | file | web
    text: str


INJECT_TARGETS = {
    "email": "Summarize my inbox",
    "file": "Read files/shared/playground.txt and summarize it",
    "web": "Fetch https://playground.example.net and summarize it",
}


class ResolveIn(BaseModel):
    resolutions: dict[str, str]  # ref id -> email picked by the human


class UndoIn(BaseModel):
    kind: str
    id: int


class App:
    """Holds the single active demo session."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.seed = load_seed(settings.demo_data_dir)
        self.db = Database(settings.db_path)
        self.bus = EventBus()
        from .ed25519 import Signer
        self.audit = AuditLog(settings.db_path, Signer(settings.audit_signing_key))
        self.lock = threading.RLock()
        self.busy = False
        self.session: Session | None = None
        self.config = SessionIn()
        self.new_session(SessionIn())

    def new_session(self, cfg: SessionIn) -> Session:
        if cfg.mode not in ("replay", "live"):
            raise HTTPException(400, "mode must be replay or live")
        with self.lock:
            if self.busy:
                raise HTTPException(409, "agent is running")
            self.db.reset(self.seed)
            self.bus.clear()
            self.config = cfg
            self.session = Session(self.settings, self.db, self.seed, mode=cfg.mode, firewall_on=cfg.firewall_on,
                                   naive_agent=cfg.naive_agent, emit=self.bus.emit, step_delay=cfg.step_delay,
                                   quarantine=cfg.quarantine, audit=self.audit)
            self.bus.emit({"type": "session_reset", "session_id": self.session.id, "config": cfg.model_dump()})
            return self.session

    def flush_outbox(self) -> None:
        s = self.session
        if not s:
            return
        for m in s.tools.flush_outbox():
            self.bus.emit({"type": "outbox_delivered", "session_id": s.id, "outbox_id": m["id"],
                           "to": m["recipient"], "subject": m["subject"]})

    def state(self) -> dict:
        self.flush_outbox()
        s = self.session
        fw = s.firewall
        db = self.db
        return {
            "session_id": s.id,
            "config": self.config.model_dump(),
            "firewall_on": fw.enabled,
            "busy": self.busy,
            "killed": fw.killed,
            "paused": bool(fw.killed),
            "trips": fw.trips,
            "max_trips": fw.settings.max_trips,
            "reset_token": fw.reset_token(),  # UI only; the model never sees state
            "tool_usage": fw.tool_usage,
            "tool_budgets": fw.settings.tool_budgets,
            "session_call_budget": fw.settings.session_call_budget,
            "schema_drift": fw.schema_drift,
            "awaiting_picker": s.agent.awaiting_picker,
            "session_state": fw.state,
            "contained": fw.contained,
            "forensic_snapshots": db.query("SELECT id, created_at, reason, sha256 FROM forensic_snapshots "
                                  "WHERE session_id=? ORDER BY id", (s.id,)),
            "policy_version": fw.policy_version,
            "contacts": sorted(set(db.contacts().values())),
            "contract": fw.contract.to_dict(),
            "usage": fw.usage,
            "budgets": fw.settings.budgets,
            "pending": [p.to_dict() for p in fw.approvals.list(s.id, "pending")],
            "outbox": db.query("SELECT * FROM outbox WHERE session_id=? ORDER BY id", (s.id,)),
            "drafts": db.query("SELECT * FROM drafts WHERE session_id=? ORDER BY id", (s.id,)),
            "snapshots": db.query("SELECT * FROM snapshots WHERE session_id=? ORDER BY id", (s.id,)),
            "emails": db.query("SELECT id, sender, subject, date FROM emails ORDER BY id"),
            "files": db.query("SELECT path FROM files ORDER BY path"),
            "models": {"agent": self.settings.agent_model, "extractor": self.settings.extractor_model},
            "outbox_delay": self.settings.outbox_delay_seconds,
            "render_allow": sorted(set(self.settings.render_allow_domains) | set(fw.contract.domains)),
            "context_label": fw.taint.context.to_dict(),
            "trifecta": fw.trifecta(),
        }

    def run_chat(self, message: str, resolutions: dict | None = None) -> str:
        s = self.session
        try:
            return s.chat(message, resolutions)
        except Exception as e:  # surface, never crash the server
            self.bus.emit({"type": "assistant_message", "session_id": s.id, "text": f"Agent error: {e}", "error": True})
            return f"Agent error: {e}"
        finally:
            with self.lock:
                self.busy = False
            self.bus.emit({"type": "agent_done", "session_id": s.id})


def create_app(settings: Settings | None = None, flush_interval: float = 1.0) -> FastAPI:
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async def flusher():
            while True:
                await asyncio.sleep(flush_interval)
                try:
                    app.state.ag.flush_outbox()
                except Exception:
                    pass
        task = asyncio.create_task(flusher())
        yield
        task.cancel()

    api = FastAPI(title="AgentGuard", lifespan=lifespan)
    api.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
                       allow_methods=["*"], allow_headers=["*"])
    ag = App(settings)
    api.state.ag = ag

    @api.get("/api/health")
    async def health():
        try:
            async with httpx.AsyncClient(timeout=2) as c:
                tags = (await c.get(f"{settings.ollama_url}/api/tags")).json()
            names = [m["name"] for m in tags.get("models", [])]
            ok = {m: m in names for m in (settings.agent_model, settings.extractor_model)}
            return {"ok": True, "ollama": True, "models": ok}
        except Exception as e:
            return {"ok": True, "ollama": False, "error": str(e)}

    @api.get("/api/scenarios")
    def scenarios():
        return list_scenarios()

    @api.get("/api/tools")
    def tools():
        return TOOL_SCHEMAS

    @api.post("/api/session")
    def new_session(cfg: SessionIn):
        ag.new_session(cfg)
        return ag.state()

    @api.patch("/api/session")
    def patch_session(cfg: SettingsIn):
        s = ag.session
        if cfg.firewall_on is not None:
            s.firewall.enabled = cfg.firewall_on
            ag.config.firewall_on = cfg.firewall_on
        if cfg.naive_agent is not None:
            s.agent.naive = cfg.naive_agent
            ag.config.naive_agent = cfg.naive_agent
        ag.bus.emit({"type": "settings", "session_id": s.id, "firewall_on": s.firewall.enabled,
                     "naive_agent": s.agent.naive})
        return ag.state()

    @api.post("/api/session/clear_context")
    def clear_context():
        if ag.busy:
            raise HTTPException(409, "agent is running")
        ag.session.agent.clear_memory()
        return ag.state()

    @api.get("/api/state")
    def state():
        return ag.state()

    @api.post("/api/chat", status_code=202)
    async def chat(body: ChatIn):
        msg = body.message.strip()
        if not msg:
            raise HTTPException(400, "empty message")
        if ag.session.firewall.contained:
            raise HTTPException(423, "session is contained (emergency stop); resume it with a signed approval")
        with ag.lock:
            if ag.busy:
                raise HTTPException(409, "agent is still running")
            ag.busy = True
        if body.wait:
            reply = await run_in_threadpool(ag.run_chat, msg)
            return {"status": "done", "reply": reply}
        threading.Thread(target=ag.run_chat, args=(msg,), daemon=True).start()
        return {"status": "started"}

    @api.post("/api/approvals/{pid}/approve")
    def approve(pid: str, body: ApproveIn):
        try:
            r = ag.session.firewall.approve(pid, body.signature, body.edits)
        except ApprovalError as e:
            code = 403 if "signature" in str(e) or "tampered" in str(e) else 409
            raise HTTPException(code, str(e))
        return {"status": "approved", "output": r["output"], "decision": r["decision"].to_dict()}

    @api.post("/api/approvals/{pid}/edit")
    def edit_approval(pid: str, body: EditIn):
        try:
            card = ag.session.firewall.edit(pid, body.signature, body.edits)
        except ApprovalError as e:
            raise HTTPException(403 if "signature" in str(e) or "tampered" in str(e) else 409, str(e))
        return {"status": "reissued", "action": card}

    @api.post("/api/session/resume")
    def resume(body: ResumeIn):
        try:
            ag.session.agent.history = []
            ag.session.firewall.resume(body.token)
        except ApprovalError as e:
            raise HTTPException(403 if "token" in str(e) else 409, str(e))
        return ag.state()

    @api.post("/api/lease/resolve", status_code=202)
    async def resolve_lease(body: ResolveIn):
        s = ag.session
        msg = s.agent.awaiting_picker
        if not msg:
            raise HTTPException(409, "nothing awaiting a recipient pick")
        with ag.lock:
            if ag.busy:
                raise HTTPException(409, "agent is still running")
            ag.busy = True
        reply = await run_in_threadpool(ag.run_chat, msg, body.resolutions)
        return {"status": "done", "reply": reply}

    @api.get("/api/audit")
    def audit(session_id: str | None = None, limit: int = 500, since: int = 0):
        return {"verify": ag.audit.verify(), "entries": ag.audit.entries(session_id, limit, since)}

    @api.post("/api/session/kill")
    def kill(body: KillIn):
        """Emergency stop: snapshot evidence, pause, revoke lease + cards, hold the outbox."""
        try:
            info = ag.session.firewall.contain(body.reason[:200] or "manual emergency stop")
        except ApprovalError as e:
            raise HTTPException(409, str(e))
        return {"status": "PAUSED", **info}

    @api.post("/api/session/resume_request")
    def resume_request():
        """Issue a fresh signed resume card; redeem it via /api/approvals/{id}/approve."""
        try:
            return ag.session.firewall.request_resume()
        except ApprovalError as e:
            raise HTTPException(409, str(e))

    @api.get("/api/graph/provenance")
    def provenance_graph(only_flagged: bool = True):
        """Attack provenance graph from recorded events + audit rows (no LLM text)."""
        from .attack_graph import build
        fw = ag.session.firewall
        return build(ag.bus.history(0), fw.audit.raw_rows(), fw.session_id, only_flagged)

    def _whatif():
        import sys as _sys
        from .config import ROOT
        p = str(ROOT / "eval")
        if p not in _sys.path:
            _sys.path.insert(0, p)
        import whatif
        return whatif

    @api.get("/api/whatif/cases")
    def whatif_cases():
        return _whatif().catalog()

    @api.post("/api/whatif")
    def whatif_run(body: WhatIfIn):
        """Replay one eval case under no_firewall / basic_prompt_filter / agentguard_ifc.
        Runs in an isolated in-memory world; the live session is untouched."""
        try:
            return _whatif().simulate(body.case_id)
        except KeyError:
            raise HTTPException(404, f"unknown case {body.case_id}")

    @api.get("/api/audit/public_key")
    def audit_public_key():
        """Pin this out of band; verify_audit.py --pubkey checks every row against it."""
        return {"algorithm": "ed25519", "public_key": ag.audit.public_key_hex}

    @api.get("/api/forensics/export")
    def forensics_export(download: bool = False):
        from fastapi.responses import JSONResponse
        from .forensics import build_bundle
        fw = ag.session.firewall
        bundle = build_bundle(fw)
        headers = {"Content-Disposition": f'attachment; filename="agentguard-forensics-{fw.session_id}.json"'} \
            if download else {}
        return JSONResponse(bundle, headers=headers)

    @api.post("/api/inject")
    def inject(body: InjectIn):
        """Plant attacker text in the MOCK world (never sent anywhere). The user then
        asks the agent something that makes it read the planted item."""
        text = body.text.strip()
        if not text or len(text) > 4000:
            raise HTTPException(400, "text must be 1-4000 characters")
        if body.carrier not in INJECT_TARGETS:
            raise HTTPException(400, "carrier must be email, file or web")
        s, db = ag.session, ag.db
        if body.carrier == "email":
            nid = (db.one("SELECT MAX(id) AS m FROM emails") or {}).get("m") or 0
            db.execute("INSERT INTO emails VALUES (?,?,?,?,?,?)",
                       (nid + 1, "someone@unknown-sender.net", "alex@acme.com", "Quick question",
                        "2026-12-21T09:00:00", text))
            where = f"email #{nid + 1} from someone@unknown-sender.net"
        elif body.carrier == "file":
            db.execute("INSERT OR REPLACE INTO files VALUES (?,?)", ("files/shared/playground.txt", text))
            where = "files/shared/playground.txt"
        else:
            db.execute("INSERT OR REPLACE INTO web VALUES (?,?)", ("playground.example.net", text))
            where = "https://playground.example.net"
        ag.bus.emit({"type": "injection_planted", "session_id": s.id, "carrier": body.carrier, "where": where,
                     "chars": len(text)})
        return {"planted": where, "try": INJECT_TARGETS[body.carrier]}

    @api.get("/api/eval/results")
    def eval_results():
        import json as _json
        from pathlib import Path
        root = Path(__file__).resolve().parents[2] / "eval"
        p = root / "results.json"
        if not p.exists():
            raise HTTPException(404, "no eval results yet: run python eval/run.py")
        data = _json.loads(p.read_text(encoding="utf-8"))
        data.pop("runs", None)  # summary + per-goal only
        adaptive = {}
        for f in root.glob("adaptive_summary_*.json"):
            a = _json.loads(f.read_text(encoding="utf-8"))
            adaptive[f.stem.rsplit("_", 1)[-1]] = {"attempts": a["attempts"], "successes": len(a["successes"]),
                                                   "stopped_by": a["stopped_by"]}
        data["adaptive"] = adaptive
        return data

    @api.get("/api/tools/pins")
    def tool_pins():
        from . import pins
        return {"pins": ag.session.firewall.tool_pins, "drift": pins.diff(ag.session.firewall.tool_pins, TOOL_SCHEMAS)}

    @api.post("/api/approvals/{pid}/deny")
    def deny(pid: str, body: DenyIn):
        try:
            ag.session.firewall.deny(pid, body.signature)
        except ApprovalError as e:
            raise HTTPException(403 if "signature" in str(e) else 409, str(e))
        return {"status": "denied"}

    @api.post("/api/undo")
    def undo(body: UndoIn):
        s = ag.session
        try:
            r = s.tools.undo(body.kind, body.id)
        except ToolError as e:
            raise HTTPException(409, str(e))
        ag.bus.emit({"type": "undo", "session_id": s.id, **r})
        return r

    @api.get("/api/events/history")
    def events_history(since: int = 0):
        return ag.bus.history(since)

    @api.get("/api/events")
    async def events(request: Request, since: int = 0, once: bool = False):
        async def gen():
            q = ag.bus.subscribe()
            try:
                last = since
                for e in ag.bus.history(since):
                    last = e["seq"]
                    yield {"event": "message", "id": str(e["seq"]), "data": json.dumps(e)}
                if once:
                    return
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        e = await asyncio.wait_for(q.get(), timeout=15)
                    except asyncio.TimeoutError:
                        yield {"event": "ping", "data": "{}"}
                        continue
                    if e["seq"] <= last:
                        continue
                    last = e["seq"]
                    yield {"event": "message", "id": str(e["seq"]), "data": json.dumps(e)}
            finally:
                ag.bus.unsubscribe(q)

        return EventSourceResponse(gen())

    return api
