"""Out-of-band approvals.

Risky calls are paused and stored under a pending_action_id with the exact
payload. The UI receives an HMAC signature over
(session_id, pending_id, action_hash, nonce, expiry). Only a UI request
carrying that signature, before expiry, for the same session, can approve or
deny, and only once. The stored arguments can never change after signing: an
edit in the UI supersedes the card and creates a new one (new nonce, new
signature) showing the exact edited arguments. The LLM never sees signatures,
and chat text never reaches this module.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import uuid
from dataclasses import dataclass, field


class ApprovalError(Exception):
    pass


def payload_hash(tool: str, args: dict) -> str:
    return hashlib.sha256(json.dumps({"tool": tool, "args": args}, sort_keys=True).encode()).hexdigest()


@dataclass
class PendingAction:
    id: str
    session_id: str
    tool: str
    args: dict
    payload_hash: str
    signature: str
    verdict: str  # pending_approval | block (override possible)
    reasons: list[str]
    provenance: list[dict]
    reversible: str
    status: str = "pending"  # pending | approved | denied | superseded | expired
    created_at: float = field(default_factory=time.time)
    nonce: str = ""
    expires_at: float = 0.0
    supersedes: str | None = None
    extra: dict = field(default_factory=dict)  # labels, leaks, trifecta: rendered by code on the card

    def to_dict(self, include_signature: bool = True) -> dict:
        d = {
            "id": self.id, "session_id": self.session_id, "tool": self.tool, "args": self.args,
            "verdict": self.verdict, "reasons": self.reasons, "provenance": self.provenance,
            "reversible": self.reversible, "status": self.status, "created_at": self.created_at,
            "action_hash": self.payload_hash, "nonce": self.nonce, "expires_at": self.expires_at,
            "supersedes": self.supersedes,
            **self.extra,
        }
        if include_signature:
            d["signature"] = self.signature
        return d


class ApprovalStore:
    def __init__(self, secret: bytes, ttl_seconds: float = 600.0, clock=time.time):
        self._secret = secret
        self._items: dict[str, PendingAction] = {}
        self.ttl = ttl_seconds
        self.clock = clock

    def _sign(self, session_id: str, pid: str, phash: str, nonce: str, expires_at: float) -> str:
        msg = json.dumps([session_id, pid, phash, nonce, round(expires_at, 3)]).encode()
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def create(self, session_id: str, tool: str, args: dict, verdict: str, reasons: list[str],
               provenance: list[dict], reversible: str, extra: dict | None = None,
               supersedes: str | None = None) -> PendingAction:
        pid = uuid.uuid4().hex[:12]
        frozen = json.loads(json.dumps(args))  # deep copy: exact payload at pause time
        phash = payload_hash(tool, frozen)
        nonce = secrets.token_hex(8)
        expires = round(self.clock() + self.ttl, 3)
        pa = PendingAction(pid, session_id, tool, frozen, phash, self._sign(session_id, pid, phash, nonce, expires),
                           verdict, reasons, provenance, reversible, extra=extra or {}, nonce=nonce,
                           expires_at=expires, supersedes=supersedes)
        self._items[pid] = pa
        return pa

    def get(self, pid: str) -> PendingAction | None:
        return self._items.get(pid)

    def list(self, session_id: str | None = None, status: str | None = None) -> list[PendingAction]:
        return [p for p in self._items.values()
                if (session_id is None or p.session_id == session_id) and (status is None or p.status == status)]

    def verify(self, pid: str, signature: str, session_id: str | None = None) -> PendingAction:
        pa = self._items.get(pid)
        if pa is None:
            raise ApprovalError("unknown pending action")
        if session_id is not None and pa.session_id != session_id:
            raise ApprovalError("action belongs to another session")
        if pa.status != "pending":  # single use
            raise ApprovalError(f"action already {pa.status}")
        # Arguments must be byte-identical to what was signed.
        if payload_hash(pa.tool, pa.args) != pa.payload_hash:
            raise ApprovalError("payload tampered: arguments changed after signing")
        expected = self._sign(pa.session_id, pid, pa.payload_hash, pa.nonce, pa.expires_at)
        if not hmac.compare_digest(expected, signature or ""):
            raise ApprovalError("bad signature")
        if self.clock() > pa.expires_at:
            pa.status = "expired"
            raise ApprovalError("approval expired")
        return pa

    def resolve(self, pid: str, status: str) -> None:
        self._items[pid].status = status
