"""Policy versioning and forensic export.

Every decision event is stamped with:
  policy_version   - hash of the deterministic policy inputs (tool specs + the
                     policy-relevant settings + a code revision tag); changes
                     whenever the rules that produced a verdict change
  tool_schema_hash - hash of the tool schemas the planner was shown when the
                     decision was made (equals the pinned hash unless drift)

The forensic bundle carries the raw audit chain (exact stored bytes, so an
offline verifier can recompute every hash), each row's Ed25519 signature and
the audit public key, the pins, the policy version and a fingerprint of the
approval HMAC secret (never the secret itself).
scripts/verify_audit.py checks a bundle with the standard library only.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import time

from .pins import schema_hash  # noqa: F401  (re-exported for callers)
from .policy import TOOL_SPECS

BUNDLE_FORMAT = "agentguard-forensics/2"  # /2: rows carry Ed25519 signatures + audit_public_key
POLICY_REVISION = "ifc-2"  # bump when firewall logic changes in a way settings don't capture

_POLICY_SETTINGS = ("budgets", "tool_budgets", "session_call_budget", "internal_domains", "org_domains",
                    "render_allow_domains", "trifecta_mode", "max_blocks_per_turn", "max_trips",
                    "approval_ttl_seconds", "outbox_delay_seconds")


def _canon(obj) -> str:
    def default(o):
        if isinstance(o, (set, frozenset)):
            return sorted(o)
        if dataclasses.is_dataclass(o):
            return dataclasses.asdict(o)
        return str(o)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=default)


def policy_version(settings) -> str:
    inputs = {"revision": POLICY_REVISION,
              "tool_specs": {k: dataclasses.asdict(v) for k, v in TOOL_SPECS.items()},
              "settings": {k: getattr(settings, k, None) for k in _POLICY_SETTINGS}}
    return f"{POLICY_REVISION}:{hashlib.sha256(_canon(inputs).encode()).hexdigest()[:16]}"


def pins_hash(pins: dict) -> str:
    return hashlib.sha256(_canon(pins).encode()).hexdigest()


def secret_fingerprint(secret: bytes) -> str:
    return hashlib.sha256(b"agentguard-approval-secret:" + secret).hexdigest()


def build_bundle(fw, session_id: str | None = None) -> dict:
    """Everything an offline auditor needs. The audit rows are copied verbatim."""
    rows = fw.audit.raw_rows()
    return {
        "format": BUNDLE_FORMAT,
        "exported_at": time.time(),
        "session_id": session_id or fw.session_id,
        "policy_version": fw.policy_version,
        "tool_pins": fw.tool_pins,
        "tool_pins_hash": pins_hash(fw.tool_pins),
        "approval_secret_fingerprint": secret_fingerprint(fw.settings.approval_secret),
        "audit_public_key": fw.audit.public_key_hex,
        "audit_head": rows[-1]["hash"] if rows else "0" * 64,
        "audit": rows,
    }
