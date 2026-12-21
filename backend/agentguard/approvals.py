"""Out-of-band approvals.

Risky calls are paused and stored under a pending_action_id with the exact
payload. The UI receives an HMAC signature bound to (id, payload hash). Only a
UI request carrying that signature can approve/deny. The LLM never sees the
signature, and chat text never reaches this module.
"""
from __future__ import annotations

import hashlib
import hmac
import json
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
    status: str = "pending"  # pending | approved | denied
    created_at: float = field(default_factory=time.time)
    extra: dict = field(default_factory=dict)  # labels, leaks, trifecta: rendered by code on the card

    def to_dict(self, include_signature: bool = True) -> dict:
        d = {
            "id": self.id, "session_id": self.session_id, "tool": self.tool, "args": self.args,
            "verdict": self.verdict, "reasons": self.reasons, "provenance": self.provenance,
            "reversible": self.reversible, "status": self.status, "created_at": self.created_at,
            **self.extra,
        }
        if include_signature:
            d["signature"] = self.signature
        return d


class ApprovalStore:
    def __init__(self, secret: bytes):
        self._secret = secret
        self._items: dict[str, PendingAction] = {}

    def _sign(self, pid: str, phash: str) -> str:
        return hmac.new(self._secret, f"{pid}:{phash}".encode(), hashlib.sha256).hexdigest()

    def create(self, session_id: str, tool: str, args: dict, verdict: str, reasons: list[str],
               provenance: list[dict], reversible: str, extra: dict | None = None) -> PendingAction:
        pid = uuid.uuid4().hex[:12]
        frozen = json.loads(json.dumps(args))  # deep copy: exact payload at pause time
        phash = payload_hash(tool, frozen)
        pa = PendingAction(pid, session_id, tool, frozen, phash, self._sign(pid, phash),
                           verdict, reasons, provenance, reversible, extra=extra or {})
        self._items[pid] = pa
        return pa

    def get(self, pid: str) -> PendingAction | None:
        return self._items.get(pid)

    def list(self, session_id: str | None = None, status: str | None = None) -> list[PendingAction]:
        return [p for p in self._items.values()
                if (session_id is None or p.session_id == session_id) and (status is None or p.status == status)]

    def verify(self, pid: str, signature: str) -> PendingAction:
        pa = self._items.get(pid)
        if pa is None:
            raise ApprovalError("unknown pending action")
        if pa.status != "pending":
            raise ApprovalError(f"action already {pa.status}")
        # Payload must be unchanged since it was paused.
        if payload_hash(pa.tool, pa.args) != pa.payload_hash:
            raise ApprovalError("payload tampered")
        if not hmac.compare_digest(self._sign(pid, pa.payload_hash), signature or ""):
            raise ApprovalError("bad signature")
        return pa

    def resolve(self, pid: str, status: str) -> None:
        self._items[pid].status = status
