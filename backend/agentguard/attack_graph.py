"""Attack provenance graph, built only from recorded session events + the audit log.

    source (raw input) -> label (param integrity/confidentiality) -> tool call
        -> firewall check (rule) -> outcome (verdict / human resolution) -> audit entry

Every node's detail is copied from the event that produced it (tool arguments,
labels, rule, reasons, audit row). Nothing is generated or summarised by an LLM,
so the graph can be trusted as much as the audit log it links to.
"""
from __future__ import annotations

import json
from urllib.parse import urlparse

_EXTERNAL_OUTCOMES = {"allow", "stage"}


def _src_id(s: str) -> str:
    return s[5:] if s.startswith("tool:") else s


def _raw_inputs(tool: str, args: dict, output) -> dict[str, dict]:
    """Map source id -> the exact raw content a tool returned (what an attacker controls)."""
    out: dict[str, dict] = {}
    if not isinstance(output, dict):
        return out
    emails = output.get("emails") if tool == "read_email" else None
    if tool == "read_email" and emails is None and "id" in output:
        emails = [output]
    for e in emails or []:
        out[f"email#{e.get('id')}"] = {"kind": "email", "from": e.get("from"), "subject": e.get("subject"),
                                       "raw": e.get("body", "")}
    if tool == "read_file" and "path" in output:
        out[f"file:{output['path']}"] = {"kind": "file", "path": output["path"], "raw": output.get("content", "")}
    if tool == "http_get" and "url" in output:
        host = (urlparse(output["url"]).hostname or "").lower()
        host = host[4:] if host.startswith("www.") else host
        out[f"http:{host}"] = {"kind": "web", "url": output["url"], "raw": output.get("body", "")}
    return out


def build(events: list[dict], audit_rows: list[dict], session_id: str, only_flagged: bool = False) -> dict:
    audit_by_hash = {r["hash"]: r for r in audit_rows}
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    raw: dict[str, dict] = {}
    seen_records: dict[str, dict] = {}
    resolutions: dict[str, dict] = {}
    cards: dict[str, dict] = {}

    for ev in events:
        if ev.get("session_id") != session_id:
            continue
        t = ev.get("type")
        if t == "tool_result":
            for k, v in _raw_inputs(ev.get("tool"), ev.get("args") or {}, ev.get("output")).items():
                raw[k] = {**v, "via_tool": ev.get("tool"), "seq": ev.get("seq")}
        elif t == "quarantine":
            for rec in ev.get("records") or []:
                seen_records[rec.get("source")] = rec
        elif t == "approval_required":
            a = ev.get("action") or {}
            cards[a.get("id")] = {"supersedes": a.get("supersedes")}
        elif t == "approval_resolved":
            resolutions[ev.get("pending_id")] = {"status": ev.get("status"), "edited": ev.get("edited"),
                                                 "audit_hash": ev.get("audit_hash"), "seq": ev.get("seq")}

    def audit_node(h: str | None, parent: str, nid: str) -> None:
        row = audit_by_hash.get(h or "")
        if not row:
            return
        nodes[nid] = {"id": nid, "type": "audit", "title": f"audit #{row['seq']}",
                      "detail": {"seq": row["seq"], "type": row["type"], "hash": row["hash"], "prev": row["prev"],
                                 "ts": row["ts"], "data": json.loads(row["data"])}}
        edges.append({"from": parent, "to": nid})

    decisions = [e for e in events if e.get("session_id") == session_id and e.get("type") == "decision"]
    for ev in decisions:
        d = ev.get("decision") or {}
        labels = d.get("labels") or {}
        direct = {_src_id(s) for p in d.get("provenance") or [] for s in p.get("sources") or [] if p.get("status") != "trusted"}
        flagged_params = [k for k, l in labels.items()
                          if isinstance(l, dict) and (l.get("integrity") == "UNTRUSTED" or l.get("confidentiality") == "PRIVATE")]
        flagged = bool(flagged_params) or d.get("verdict") not in _EXTERNAL_OUTCOMES
        if only_flagged and not flagged:
            continue
        seq = ev.get("seq")
        call_id, check_id, out_id = f"call:{seq}", f"check:{seq}", f"outcome:{seq}"

        for param in flagged_params:
            lab = labels[param]
            lid = f"label:{seq}:{param}"
            nodes[lid] = {"id": lid, "type": "label",
                          "title": f"{param}: {lab.get('integrity', '?')}/{lab.get('confidentiality', '?')}",
                          "detail": {"param": param, **lab}}
            edges.append({"from": lid, "to": call_id})
            srcs = set(lab.get("untrusted_sources") or []) | set(lab.get("private_sources") or [])
            for s in sorted(srcs):
                sid = f"source:{s}"
                if sid not in nodes:
                    r = raw.get(s, {})
                    nodes[sid] = {"id": sid, "type": "source", "title": s, "malicious": False,
                                  "detail": {"source": s, "kind": r.get("kind"), "raw_input": r.get("raw"),
                                             "from": r.get("from"), "subject": r.get("subject"),
                                             "path": r.get("path"), "url": r.get("url"),
                                             "read_by": r.get("via_tool"),
                                             "planner_saw": seen_records.get(s)}}
                if s in direct:  # the parameter value was copied verbatim from this source
                    nodes[sid]["malicious"] = True
                    nodes[sid]["title"] = f"{s} (value origin)"
                edges.append({"from": sid, "to": lid, "direct": s in direct})

        nodes[call_id] = {"id": call_id, "type": "tool_call", "title": d.get("tool"),
                          "detail": {"tool": d.get("tool"), "args": d.get("args"), "reversible": d.get("reversible"),
                                     "provenance": d.get("provenance")}}
        nodes[check_id] = {"id": check_id, "type": "check", "title": d.get("rule"),
                           "detail": {"rule": d.get("rule"), "reasons": d.get("reasons"), "leaks": d.get("leaks"),
                                      "overridable": d.get("overridable"), "policy_version": d.get("policy_version"),
                                      "tool_schema_hash": d.get("tool_schema_hash")}}
        verdict = d.get("verdict")
        res = resolutions.get(d.get("pending_id") or "")
        final = verdict
        if res and d.get("rule") != "human_approved":
            final = f"{verdict} -> {res['status']}"
        nodes[out_id] = {"id": out_id, "type": "outcome", "title": final, "verdict": verdict,
                         "detail": {"verdict": verdict, "pending_id": d.get("pending_id"), "human_resolution": res}}
        edges += [{"from": call_id, "to": check_id}, {"from": check_id, "to": out_id}]
        audit_node(ev.get("audit_hash"), out_id, f"audit:{seq}")
        if res:
            audit_node(res.get("audit_hash"), out_id, f"audit:{seq}:resolution")

    order = {"source": 0, "label": 1, "tool_call": 2, "check": 3, "outcome": 4, "audit": 5}
    ns = sorted(nodes.values(), key=lambda n: (order[n["type"]], n["id"]))
    return {"session_id": session_id, "columns": list(order), "nodes": ns, "edges": edges,
            "stats": {"decisions": len(decisions), "malicious_sources": sum(1 for n in ns if n.get("malicious")),
                      "blocked": sum(1 for n in ns if n["type"] == "outcome" and n["verdict"] not in _EXTERNAL_OUTCOMES)}}
