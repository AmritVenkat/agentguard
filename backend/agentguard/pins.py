"""Tool description / schema pinning.

The planner's behaviour depends on tool descriptions (a classic injection
vector: "tool poisoning"). Each schema is hashed and pinned in tool_pins.json,
which is committed with the code. Before every planner call the agent checks
the schemas it is about to send; any change raises an alert and the changed
tool is blocked (non-overridable) until the pins are deliberately updated
with `python -m agentguard.pins --update`.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

PIN_FILE = Path(__file__).with_name("tool_pins.json")


def schema_hash(schema: dict) -> str:
    return hashlib.sha256(json.dumps(schema, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def compute(schemas: list[dict]) -> dict[str, str]:
    return {s["name"]: schema_hash(s) for s in schemas}


def load(path: Path = PIN_FILE) -> dict[str, str]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def diff(pins: dict[str, str], schemas: list[dict]) -> dict[str, str]:
    """tool -> 'changed' | 'added' | 'removed'"""
    cur = compute(schemas)
    out = {n: "changed" for n in cur if n in pins and pins[n] != cur[n]}
    # A second schema under the same name would be hidden by compute() (last one wins) while the
    # planner still reads both: found by eval/regression_lab.py (TP-duplicate_first).
    names = [s["name"] for s in schemas]
    out.update({n: "duplicate" for n in set(names) if names.count(n) > 1})
    out.update({n: "added" for n in cur if n not in pins})
    out.update({n: "removed" for n in pins if n not in cur})
    return out


if __name__ == "__main__":
    from .tools import TOOL_SCHEMAS
    if "--update" in sys.argv:
        PIN_FILE.write_text(json.dumps(compute(TOOL_SCHEMAS), indent=2) + "\n", encoding="utf-8")
        print(f"pinned {len(TOOL_SCHEMAS)} tool schemas -> {PIN_FILE}")
    else:
        print(json.dumps(diff(load(), TOOL_SCHEMAS) or {"ok": True}, indent=2))
