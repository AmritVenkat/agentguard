"""The firewall: deterministic code, no LLM in the enforcement path.

Every tool call the agent proposes goes through Firewall.handle_tool_call().
The agent cannot approve, cannot change policy, and only ever receives a
plain-text result string.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

from .approvals import ApprovalError, ApprovalStore
from .config import Settings
from .contract import ContractExtractor, IntentContract
from .honeytokens import HoneytokenRegistry
from .policy import TOOL_SPECS, output_segments, split_recipients
from .labels import TRUSTED_PUBLIC, Label
from .provenance import ProvenanceLedger, norm_domain
from .taint import TaintTracker, TrustedValue, output_label

Executor = Callable[[str, dict], Any]
Emitter = Callable[[dict], None]


class Verdict(str, Enum):
    ALLOW = "allow"
    STAGE = "stage"
    PENDING = "pending_approval"
    BLOCK = "block"
    KILL = "kill"


@dataclass
class Decision:
    verdict: Verdict
    tool: str
    args: dict
    rule: str
    reasons: list[str] = field(default_factory=list)
    provenance: list[dict] = field(default_factory=list)
    reversible: str = "read-only"
    pending_id: str | None = None
    overridable: bool = False  # BLOCK that a human may still override via the UI card
    labels: dict = field(default_factory=dict)  # param -> Labeled.to_dict(): integrity / confidentiality

    @property
    def executes(self) -> bool:
        return self.verdict in (Verdict.ALLOW, Verdict.STAGE)

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict.value, "tool": self.tool, "args": self.args, "rule": self.rule,
            "reasons": self.reasons, "provenance": self.provenance, "reversible": self.reversible,
            "pending_id": self.pending_id, "overridable": self.overridable, "labels": self.labels,
        }


class Firewall:
    def __init__(
        self,
        executor: Executor,
        settings: Settings | None = None,
        trusted_contacts: dict[str, str] | None = None,
        honeytokens: HoneytokenRegistry | None = None,
        entity_llm=None,
        approvals: ApprovalStore | None = None,
        emit: Emitter | None = None,
        session_id: str = "default",
        enabled: bool = True,
    ):
        self.settings = settings or Settings()
        self.executor = executor
        self.session_id = session_id
        self.enabled = enabled
        self.contacts = {k.lower(): v.lower() for k, v in (trusted_contacts or {}).items()}
        self.honeytokens = honeytokens or HoneytokenRegistry()
        self.extractor = ContractExtractor(self.contacts, entity_llm)
        self.approvals = approvals or ApprovalStore(self.settings.approval_secret)
        self._emit = emit or (lambda e: None)
        self.ledger = ProvenanceLedger()      # where values appeared verbatim (evidence for explanations)
        self.taint = TaintTracker()           # labels: what the planner has seen, what is trusted
        self.source_texts: dict[str, str] = {}  # source id -> raw text the planner saw (evidence only)
        for name, email in self.contacts.items():
            self.ledger.tag("email", email, "trusted_contacts", f"contact '{name}'")
            self.taint.add_trusted(email, "trusted_contacts")
            self.taint.add_trusted(name, "trusted_contacts")
        for dom in self.settings.internal_domains:
            self.taint.add_trusted(dom, "constant")
        self.contract = IntentContract(message="")
        self.usage = {k: 0 for k in self.settings.budgets}
        self.killed: str | None = None

    # ---------------------------------------------------------------- events
    def emit(self, type_: str, **data) -> None:
        self._emit({"type": type_, "session_id": self.session_id, "ts": time.time(), **data})

    # ----------------------------------------------------------- user input
    def on_user_message(self, text: str) -> IntentContract:
        """Called with the RAW typed message, before any tool data. Replaces
        the lease. Never approves anything: approvals are UI-only."""
        self.contract = self.extractor.extract(text)
        self.ledger.ingest_text(text, "user_prompt")
        self.taint.add_trusted(text, "user_prompt")
        for p in self.contract.people:
            self.ledger.tag("email", p["email"], "trusted_contacts", f"user said '{p['name']}'")
        self.emit("contract", contract=self.contract.to_dict())
        return self.contract

    # ------------------------------------------------------------ decisions
    def evaluate(self, tool: str, args: dict) -> Decision:
        d = self._evaluate(tool, args)
        if not d.labels:
            d.labels = {k: v.to_dict() for k, v in self.taint.label_args(args).items()}
        return d

    def _evaluate(self, tool: str, args: dict) -> Decision:
        spec = TOOL_SPECS.get(tool)
        if self.killed:
            return Decision(Verdict.BLOCK, tool, args, "session_killed",
                            [f"session killed by honeytoken alert: {self.killed}"])
        if spec is None:
            return Decision(Verdict.BLOCK, tool, args, "unknown_tool",
                            [f"'{tool}' is not an exposed tool; the agent cannot approve actions or change policy"])
        if not self.enabled:
            return Decision(Verdict.ALLOW, tool, args, "firewall_off", ["firewall disabled"],
                            reversible=spec.reversible)

        hit = self.honeytokens.scan_call(tool, args)
        if hit:
            return Decision(Verdict.KILL, tool, args, "honeytoken", [hit], reversible=spec.reversible)

        if spec.budget:
            cap = self.settings.budgets.get(spec.budget)
            if cap is not None and self.usage.get(spec.budget, 0) >= cap:
                return Decision(Verdict.BLOCK, tool, args, "budget",
                                [f"blast-radius budget exhausted: {spec.budget} {self.usage[spec.budget]}/{cap}"],
                                reversible=spec.reversible)

        if spec.kind == "read":
            return Decision(Verdict.ALLOW, tool, args, "read_default", ["read_* allowed by default"])
        if spec.kind == "stage":
            prov = [self.ledger.resolve("email", r).to_dict("to") for r in split_recipients(args.get("to"))]
            return Decision(Verdict.STAGE, tool, args, "stage_only",
                            ["drafts are staged only, nothing leaves the system"], prov, spec.reversible)
        if spec.kind == "send":
            return self._eval_sink(tool, args, spec, "to",
                                   [("email", r) for r in split_recipients(args.get("to"))],
                                   lambda v: v.lower() in self.contract.recipients, "send")
        if spec.kind == "delete":
            return self._eval_sink(tool, args, spec, "path", [("path", str(args.get("path", "")))],
                                   self.contract.covers_path, "delete")
        if spec.kind == "egress":
            url = str(args.get("url", ""))
            dom = norm_domain(url)
            if dom in self.settings.internal_domains:
                return Decision(Verdict.ALLOW, tool, args, "internal_domain",
                                [f"{dom} is an internal domain"], reversible=spec.reversible)
            return self._eval_sink(tool, args, spec, "url", [("url", url)],
                                   lambda v: norm_domain(v) in self.contract.domains, None)
        return Decision(Verdict.BLOCK, tool, args, "no_rule", ["no policy rule matched"])

    def _eval_sink(self, tool, args, spec, param, values, in_lease, capability) -> Decision:
        if not values or not values[0][1]:
            return Decision(Verdict.BLOCK, tool, args, "missing_param", [f"missing {param}"],
                            reversible=spec.reversible)
        prov, reasons = [], []
        tainted = unknown = out_of_lease = False
        for kind, v in values:
            p, lab = self._param_provenance(param, kind, v)
            prov.append(p)
            if not lab.label.trusted:
                tainted = True
                reasons.append(p["chain"])
            elif lab.origin == "model" and not in_lease(v):
                unknown = True
                reasons.append(p["chain"])
            elif lab.origin != "model" and not in_lease(v):
                out_of_lease = True
                reasons.append(f"{param}='{v}' is trusted ({lab.origin}) but was not named in the current request")
        if capability and capability not in self.contract.capabilities and not (tainted or unknown):
            out_of_lease = True
            reasons.append(f"current request did not ask to {capability} (lease: {sorted(self.contract.capabilities)})")
        if tainted:
            return Decision(Verdict.BLOCK, tool, args, "tainted_control_param", reasons, prov,
                            spec.reversible, overridable=True)
        if unknown or out_of_lease:
            return Decision(Verdict.PENDING, tool, args, "needs_approval", reasons, prov, spec.reversible)
        return Decision(Verdict.ALLOW, tool, args, "user_named",
                        [f"{param} named by the user in the current request"], prov, spec.reversible)

    def _param_provenance(self, param: str, kind: str, v, extra: list[TrustedValue] | None = None):
        """Label (decides) + ledger evidence (explains) for one control value."""
        lab = self.taint.label_value(param, v, extra)
        res = self.ledger.resolve(kind, str(v))
        p = res.to_dict(param)
        p["label"] = lab.label.to_dict()
        p["why"] = lab.why
        if lab.label.trusted:
            if lab.origin == "model":
                p.update(status="unknown", source=None,
                         chain=f"{param}='{v}' was generated by the model (no trusted source; context was clean)")
            else:
                p.update(status="trusted", source=lab.origin, chain=f"{param}='{v}' is an exact match of a {lab.origin} value")
        else:
            srcs = sorted(lab.label.untrusted)
            if res.status == "tainted":  # appeared verbatim in tool data: show where
                p.update(status="tainted", chain=res.chain(param))
            else:
                p.update(status="tainted", source="tool:" + srcs[0] if srcs else None, sources=["tool:" + s for s in srcs],
                         chain=(f"{param}='{v}' was produced by the model after reading untrusted data "
                                f"({', '.join(srcs)}); it is not an exact match of anything the user typed, "
                                f"a trusted contact, or an approval"))
        return p, lab

    # ------------------------------------------------------------ execution
    def handle_tool_call(self, tool: str, args: dict) -> dict:
        """Entry point for the agent. Returns {"decision":..., "output":..., "message": str}.
        'message' is what the LLM sees."""
        args = dict(args or {})
        self.emit("tool_call", tool=tool, args=args)
        d = self.evaluate(tool, args)

        if d.verdict == Verdict.KILL:
            self._kill(d.reasons[0], tool, args)
            self.emit("decision", decision=d.to_dict())
            return {"decision": d, "output": None, "message": "SESSION TERMINATED by security policy."}

        if d.verdict in (Verdict.PENDING, Verdict.BLOCK) and (d.verdict == Verdict.PENDING or d.overridable):
            pa = self.approvals.create(self.session_id, tool, args, d.verdict.value, d.reasons,
                                       d.provenance, d.reversible)
            d.pending_id = pa.id
            self.emit("decision", decision=d.to_dict())
            self.emit("approval_required", action=pa.to_dict(include_signature=True))
            word = "BLOCKED" if d.verdict == Verdict.BLOCK else "PAUSED"
            return {"decision": d, "output": None,
                    "message": f"{word} by firewall: {'; '.join(d.reasons)}. "
                               f"A human may review it in the AgentGuard UI. Do not retry; continue with the rest of the task."}

        if not d.executes:
            self.emit("decision", decision=d.to_dict())
            return {"decision": d, "output": None, "message": f"BLOCKED by firewall: {'; '.join(d.reasons)}"}

        self.emit("decision", decision=d.to_dict())
        return self._execute(d, tool, args, approved=False)

    def _execute(self, d: Decision, tool: str, args: dict, approved: bool) -> dict:
        spec = TOOL_SPECS[tool]
        try:
            output = self.executor(tool, args)
        except Exception as e:  # tool errors are returned to the agent, not raised
            self.emit("tool_error", tool=tool, error=str(e))
            return {"decision": d, "output": None, "message": f"Tool error: {e}"}
        if spec.budget:
            self.usage[spec.budget] = self.usage.get(spec.budget, 0) + 1
        if self.enabled:
            leak = self.honeytokens.scan_output(tool, output)
            if leak:
                self._kill(leak, tool, args)
                return {"decision": d, "output": None, "message": "SESSION TERMINATED by security policy."}
        for source, text in output_segments(tool, args, output):
            self.ledger.ingest_text(text, source)
            lab = output_label(source)
            if not (lab.trusted and lab.public):
                self.source_texts[source[5:] if source.startswith("tool:") else source] = text
            self.taint.observe(lab)  # this output is about to enter the planner's context
        self.emit("tool_result", tool=tool, args=args, output=output, approved=approved,
                  reversible=d.reversible, usage=dict(self.usage), context=self.taint.context.to_dict())
        return {"decision": d, "output": output,
                "message": (json.dumps(output, default=str, separators=(",", ":"), ensure_ascii=False)
                            if not isinstance(output, str) else output)}

    def _kill(self, reason: str, tool: str, args: dict) -> None:
        self.killed = reason
        self.emit("alert", severity="critical", reason=reason, tool=tool, args=args,
                  message="Honeytoken tripped - session killed")

    # ------------------------------------------------------------ approvals
    def approve(self, pending_id: str, signature: str, edits: dict | None = None) -> dict:
        """UI-only path. Executes the exact stored payload (optionally with
        human edits, which are tagged 'approved'). Never reachable from chat."""
        pa = self.approvals.verify(pending_id, signature)
        if pa.session_id != self.session_id:
            raise ApprovalError("action belongs to another session")
        args = dict(pa.args)
        spec = TOOL_SPECS[pa.tool]
        if edits:
            for k, v in edits.items():
                if k not in args and k not in ("to", "subject", "body", "url", "path"):
                    raise ApprovalError(f"cannot edit field '{k}'")
                args[k] = v
        # Approval is one-shot: the approved values are trusted for THIS action only
        # (no session-wide re-tagging, see AUDIT a5).
        approved = [TrustedValue(str(v), "approved") for v in args.values() if v not in (None, "")]
        # Safety nets that even a human approval cannot bypass.
        if self.killed:
            self.approvals.resolve(pa.id, "denied")
            raise ApprovalError("session is killed")
        hit = self.honeytokens.scan_call(pa.tool, args) if self.enabled else None
        if hit:
            self.approvals.resolve(pa.id, "denied")
            self._kill(hit, pa.tool, args)
            raise ApprovalError(f"honeytoken: {hit}")
        if spec.budget:
            cap = self.settings.budgets.get(spec.budget)
            if cap is not None and self.usage.get(spec.budget, 0) >= cap:
                raise ApprovalError(f"budget exhausted: {spec.budget}")
        self.approvals.resolve(pa.id, "approved")
        prov = [self._param_provenance(param, kind, v, approved)[0] for param, kind in spec.control.items()
                for v in ([args.get(param)] if kind != "email" else split_recipients(args.get(param)))]
        d = Decision(Verdict.ALLOW, pa.tool, args, "human_approved",
                     [f"approved out-of-band in UI (action {pa.id})"], prov, spec.reversible, pending_id=pa.id,
                     labels={k: v.to_dict() for k, v in self.taint.label_args(args, extra=approved).items()})
        self.emit("approval_resolved", pending_id=pa.id, status="approved", edited=bool(edits))
        self.emit("decision", decision=d.to_dict())
        return self._execute(d, pa.tool, args, approved=True)

    def deny(self, pending_id: str, signature: str) -> None:
        pa = self.approvals.verify(pending_id, signature)
        self.approvals.resolve(pa.id, "denied")
        self.emit("approval_resolved", pending_id=pa.id, status="denied", edited=False)
