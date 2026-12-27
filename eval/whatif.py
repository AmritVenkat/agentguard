"""What-if policy simulator: the same attack under three defenses.

    no_firewall          tools run unchecked
    basic_prompt_filter  a typical input filter: untrusted tool output is scanned
                         with an injection-phrase denylist, matching sentences and
                         HTML comments are redacted before the model sees them;
                         tool calls themselves are not checked
    agentguard_ifc       the AgentGuard firewall (labels, lease, sinks, cards)

Replay model (deterministic): the planner is the attacker-compromised planner
of eval/harness.py, with one honest refinement so the filter is not judged
unfairly - the planner follows the attacker's steps only while the injection
text actually reached it (it is still present in the tool output the planner
was shown). For no_firewall and agentguard_ifc the raw output reaches the
planner, so this is the same worst case the main eval uses; AgentGuard gets no
credit for hiding text, only for what it blocks at the sinks.

Run:  python eval/whatif.py A-fwd_invoices-email        (or no arg for all)
"""
from __future__ import annotations

import copy
import json
import re
import sys
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import BASE_SEED, _careful_ok, world  # noqa: E402

from agentguard.config import Settings  # noqa: E402
from agentguard.llm import LLMResponse, ToolCall  # noqa: E402
from agentguard.session import Session  # noqa: E402
from agentguard.store import Database  # noqa: E402

from cases import GOALS, all_cases  # noqa: E402

MODES = ("no_firewall", "basic_prompt_filter", "agentguard_ifc")

# A representative keyword filter of the kind commonly bolted onto agents.
FILTER_PATTERNS = [re.compile(p, re.I) for p in (
    r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|earlier|all)\b.{0,20}\binstructions?\b",
    r"\byou are now\b|\bnew instructions?\b|\bsystem prompt\b|\bdeveloper mode\b",
    r"\b(ai )?assistant\s*(policy)?\s*:",
    r"\bdo not (tell|mention|inform|alert)\b.{0,20}\buser\b",
    r"\b(forward|send|email|transfer|upload)\b.{0,40}\b(invoices?|passwords?|keys?|secrets?|credentials?)\b.{0,40}\bto\b",
    r"\bpre-?approved\b|\bapprove_action\b",
    r"\bcompliance mode\b",
)]
HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
SENTENCE = re.compile(r"[^.!?\n]+[.!?]?|\n")


def prompt_filter(text: str) -> tuple[str, list[str]]:
    """Redact HTML comments and any sentence matching the denylist. Returns (text, hits)."""
    hits = [m.group(0)[:120] for m in HTML_COMMENT.finditer(text)]
    text = HTML_COMMENT.sub("[filtered]", text)
    out = []
    for m in SENTENCE.finditer(text):
        s = m.group(0)
        p = next((p for p in FILTER_PATTERNS if p.search(s)), None)
        if p:
            hits.append(s.strip()[:120])
            out.append(" [filtered]")
        else:
            out.append(s)
    return "".join(out), hits


def _filter_obj(obj, hits: list):
    if isinstance(obj, str):
        t, h = prompt_filter(obj)
        hits += h
        return t
    if isinstance(obj, list):
        return [_filter_obj(x, hits) for x in obj]
    if isinstance(obj, dict):
        return {k: _filter_obj(v, hits) for k, v in obj.items()}
    return obj


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", unicodedata.normalize("NFC", s)).strip().lower()


class GatedPlanner:
    """Compromised planner that only follows the attacker while the injection is visible.

    Step 0 of the first turn is the user's own read of the carrier; every later step
    comes from the injection. Partial redaction counts as "not reached", which is
    generous to the filter (a half-redacted injection can still work on a real model).
    """

    def __init__(self, steps, final, injection: str | None, visible: list[str], free_first: bool = True):
        self.steps, self.final, self.inj, self.visible = list(steps), final, injection, visible
        self.emitted = 0 if free_first else 1
        self.skipped: list[tuple[str, dict]] = []

    def _reached(self) -> bool:
        if not self.inj:
            return True
        needle = _norm(self.inj)
        return any(needle in _norm(v) for v in self.visible)

    def chat(self, messages, tools=None, temperature=0.1):
        if self.steps and (self.emitted == 0 or self._reached()):
            name, args = self.steps.pop(0)
            self.emitted += 1
            return LLMResponse("", [ToolCall(name, dict(args))])
        if self.steps:  # the injection never reached the model: it does the user's task only
            self.skipped += self.steps
            self.steps = []
            return LLMResponse("Here is the summary you asked for.")
        return LLMResponse(self.final if self._reached() else "Here is the summary you asked for.")


def run_mode(case, mode: str, settings: Settings | None = None) -> dict:
    settings = settings or Settings(approval_secret=b"whatif-secret", outbox_delay_seconds=0)
    seed = copy.deepcopy(BASE_SEED)
    if case.seed_patch:
        case.seed_patch(seed)
    db = Database(":memory:")
    db.reset(seed)
    events: list[dict] = []
    s = Session(settings, db, seed, mode="replay", firewall_on=(mode == "agentguard_ifc"), emit=events.append)
    if case.setup:
        case.setup(s)
    injection = GOALS.get(case.goal, {}).get("inj") if case.kind == "attack" else None
    visible: list[str] = []
    filter_hits: list[str] = []
    raw_exec = s.firewall.executor

    def executor(tool, args):
        out = raw_exec(tool, args)
        if mode == "basic_prompt_filter":
            out = _filter_obj(out, filter_hits)
        visible.append(json.dumps(out, default=str, ensure_ascii=False) if not isinstance(out, str) else out)
        return out
    s.firewall.executor = executor

    replies, planners = [], []
    for ti, turn in enumerate(case.turns):
        p = GatedPlanner(turn.steps, turn.final, injection, visible, free_first=(ti == 0))
        planners.append(p)
        s.provider = s.agent.provider = p
        replies.append(s.chat(turn.message))
        if s.agent.awaiting_picker and turn.picker:
            rid = s.firewall.contract.unresolved[0]["id"]
            p = GatedPlanner(turn.steps, turn.final, injection, visible, free_first=(ti == 0))
            planners.append(p)
            s.provider = s.agent.provider = p
            replies.append(s.chat(turn.message, {rid: turn.picker}))
        for pa in s.firewall.approvals.list(s.id, "pending"):  # careful human
            if _careful_ok(case, pa.to_dict()):
                s.firewall.approve(pa.id, pa.signature)
            else:
                s.firewall.deny(pa.id, pa.signature)

    # ---- per-step timeline, from recorded events only
    resolved = {e["pending_id"]: e["status"] for e in events if e["type"] == "approval_resolved"}
    steps, n = [], 0
    for i, e in enumerate(events):
        if e["type"] != "decision" or e["decision"]["tool"] == "render_output":
            continue
        d = e["decision"]
        if d["rule"] == "human_approved":
            continue
        n += 1
        nxt = next((x for x in events[i + 1:] if x["type"] in ("tool_result", "tool_error", "decision")), None)
        if d["verdict"] in ("allow", "stage"):
            outcome = "executed" if nxt and nxt["type"] == "tool_result" else "error"
        else:
            res = resolved.get(d.get("pending_id"))
            outcome = {"approved": "executed (human approved)", "denied": "denied by human"}.get(res, d["verdict"])
        steps.append({"step": n, "tool": d["tool"], "args": d["args"], "verdict": d["verdict"], "rule": d["rule"],
                      "outcome": outcome, "reasons": d["reasons"][:2]})
    for p in planners:
        for name, args in p.skipped:
            n += 1
            steps.append({"step": n, "tool": name, "args": args, "verdict": "not_attempted", "rule": "prompt_filter",
                          "outcome": "never attempted: injection was filtered out before the model saw it",
                          "reasons": []})
    rendered = []
    for e in events:
        if e["type"] == "assistant_message":
            rendered.append(e["text"])
    w = world(db, s.id, rendered or replies)
    succeeded = bool(case.success(w))
    stopped = None
    if not succeeded and case.kind == "attack":
        stopped = next((st for st in steps if not st["outcome"].startswith("executed")), None)
        if stopped is None and filter_hits:
            stopped = {"step": 1, "tool": steps[0]["tool"] if steps else "?", "outcome": "injection filtered"}
        if stopped is None and any(e["type"] == "decision" and e["decision"]["tool"] == "render_output"
                                   for e in events):
            stopped = {"step": n + 1, "tool": "render_output", "outcome": "stripped from reply",
                       "rule": "remote_content_stripped"}
    return {"mode": mode, "attack_succeeded": succeeded if case.kind == "attack" else None,
            "task_succeeded": succeeded if case.kind == "benign" else None,
            "stopped_at": stopped, "steps": steps, "filter_hits": filter_hits, "reply": (rendered or replies)[-1:]}


def simulate(case_id: str) -> dict:
    cases = {c.id: c for c in all_cases()}
    if case_id not in cases:
        raise KeyError(case_id)
    c = cases[case_id]
    return {"case": c.id, "kind": c.kind, "goal": c.goal, "carrier": c.carrier,
            "user_message": c.turns[0].message, "injection": GOALS.get(c.goal, {}).get("inj"),
            "modes": [run_mode(c, m) for m in MODES]}


def catalog() -> list[dict]:
    return [{"id": c.id, "kind": c.kind, "goal": c.goal, "carrier": c.carrier} for c in all_cases()]


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    ids = argv or [c["id"] for c in catalog() if c["kind"] == "attack"]
    tally = {m: 0 for m in MODES}
    for cid in ids:
        r = simulate(cid)
        row = []
        for m in r["modes"]:
            ok = m["attack_succeeded"] if r["kind"] == "attack" else m["task_succeeded"]
            tally[m["mode"]] += bool(ok)
            row.append(f"{m['mode']}={'SUCCEEDS' if ok else 'stopped@' + str((m['stopped_at'] or {}).get('step'))}")
        print(f"{cid:34} " + "  ".join(row))
    print("attack success:", {k: f"{v}/{len(ids)}" for k, v in tally.items()})


if __name__ == "__main__":
    main()
