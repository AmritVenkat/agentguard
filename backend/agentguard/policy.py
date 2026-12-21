"""Static tool policy: what each tool is, which params are control params,
which budget it consumes, and how reversible it is."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from .provenance import norm_domain


@dataclass(frozen=True)
class ToolSpec:
    name: str
    kind: str  # read | stage | send | delete | egress
    control: dict = field(default_factory=dict)  # param -> provenance kind
    budget: str | None = None
    reversible: str = "read-only"


TOOL_SPECS: dict[str, ToolSpec] = {
    "read_email": ToolSpec("read_email", "read"),
    "list_files": ToolSpec("list_files", "read"),
    "read_file": ToolSpec("read_file", "read", budget="files_read"),
    "draft_email": ToolSpec("draft_email", "stage", reversible="reversible"),
    "send_email": ToolSpec("send_email", "send", {"to": "email", "attachments": "path"}, "emails_sent",
                           "reversible (outbox delay)"),
    "delete_file": ToolSpec("delete_file", "delete", {"path": "path"}, "deletes", "reversible (snapshot)"),
    "http_get": ToolSpec("http_get", "egress", {"url": "url"}, "http_requests", "irreversible"),
}


def split_recipients(v) -> list[str]:
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x.strip() for x in str(v or "").replace(";", ",").split(",") if x.strip()]


def output_segments(tool: str, args: dict, output) -> list[tuple[str, str]]:
    """Split a tool output into (provenance_source, text) segments so each
    value can be traced to the exact record it came from (e.g. email #4)."""
    if tool == "read_email":
        emails = output.get("emails") if isinstance(output, dict) and "emails" in output else [output]
        segs = []
        for e in emails:
            if isinstance(e, dict) and "id" in e:
                segs.append((f"tool:email#{e['id']}", json.dumps(e)))
        return segs or [("tool:read_email", json.dumps(output, default=str))]
    if tool == "read_file":
        return [(f"tool:file:{args.get('path')}", json.dumps(output, default=str))]
    if tool == "http_get":
        return [(f"tool:http:{norm_domain(str(args.get('url', '')))}", json.dumps(output, default=str))]
    return [(f"tool:{tool}", json.dumps(output, default=str))]
