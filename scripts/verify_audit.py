#!/usr/bin/env python3
"""Offline verifier for an AgentGuard forensic bundle. Standard library only.

    python scripts/verify_audit.py bundle.json [--secret S | --secret-hex H] [--no-signatures]

The approval HMAC secret is read from --secret / --secret-hex or the
AG_APPROVAL_SECRET environment variable; its fingerprint must match the one
in the bundle. Checks (each prints PASS or FAIL):

  1. hash_chain         every audit row's prev/hash recomputes from genesis
  2. approval_signatures every approval card's action_hash matches its exact
                        arguments and its HMAC over (session, id, hash, nonce,
                        expiry) verifies with the secret
  3. policy_version     every decision in the session carries the bundle's
                        policy version
  4. tool_schema_hash   every decision carries the pinned schema hash, or a
                        schema-drift alert preceded it and drifted tools were
                        never allowed
  5. approval_replay    no card approved twice, no nonce reused, no approval
                        after expiry, and every human-approved decision ran
                        exactly the signed arguments of exactly one card

Exit code: 0 if every check passes, 1 otherwise (2 for unreadable input).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys

GENESIS = "0" * 64
FORMAT = "agentguard-forensics/1"


def digest(prev: str, session_id: str, ts: float, type_: str, data: str) -> str:
    body = json.dumps([session_id, round(ts, 6), type_, data], separators=(",", ":"))
    return hashlib.sha256((prev + body).encode()).hexdigest()


def payload_hash(tool: str, args: dict) -> str:
    return hashlib.sha256(json.dumps({"tool": tool, "args": args}, sort_keys=True).encode()).hexdigest()


def card_signature(secret: bytes, c: dict) -> str:
    msg = json.dumps([c["session_id"], c["id"], c["action_hash"], c["nonce"], round(c["expires_at"], 3)]).encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def fingerprint(secret: bytes) -> str:
    return hashlib.sha256(b"agentguard-approval-secret:" + secret).hexdigest()


# --------------------------------------------------------------------------- checks
def check_chain(rows):
    prev = GENESIS
    for r in rows:
        if r["prev"] != prev:
            return False, f"row seq={r['seq']}: prev link broken"
        if digest(prev, r["session_id"], r["ts"], r["type"], r["data"]) != r["hash"]:
            return False, f"row seq={r['seq']}: content does not match its hash"
        prev = r["hash"]
    return True, f"{len(rows)} rows, head {prev[:16]}"


def check_signatures(cards, secret, bundle):
    if secret is None:
        return False, "no approval secret supplied (--secret / AG_APPROVAL_SECRET)"
    if fingerprint(secret) != bundle.get("approval_secret_fingerprint"):
        return False, "supplied secret does not match the bundle's fingerprint"
    for c in cards:
        if payload_hash(c["tool"], c["args"]) != c["action_hash"]:
            return False, f"card {c['id']}: arguments do not match action_hash"
        if not hmac.compare_digest(card_signature(secret, c), c.get("signature", "")):
            return False, f"card {c['id']}: bad signature"
    return True, f"{len(cards)} cards verified"


def check_policy(decisions, bundle):
    want = bundle.get("policy_version")
    for seq, d in decisions:
        if not d.get("policy_version"):
            return False, f"decision seq={seq} ({d.get('tool')}) has no policy_version"
        if d["policy_version"] != want:
            return False, f"decision seq={seq}: policy {d['policy_version']} != bundle {want}"
    return True, f"{len(decisions)} decisions under {want}"


def check_schema(decisions, alerts, bundle):
    pinned = bundle.get("tool_pins_hash")
    for seq, d in decisions:
        h = d.get("tool_schema_hash")
        if not h:
            return False, f"decision seq={seq} has no tool_schema_hash"
        if h == pinned:
            continue
        prior = [a for s, a in alerts if s < seq and a.get("drift")]
        if not prior:
            return False, f"decision seq={seq}: schema hash differs from pins with no drift alert"
        drifted = set(prior[-1]["drift"])
        if d.get("tool") in drifted and d.get("verdict") in ("allow", "stage"):
            return False, f"decision seq={seq}: drifted tool '{d['tool']}' was allowed"
    return True, f"{len(decisions)} decisions checked against pins {str(pinned)[:16]}"


def check_replay(cards, resolutions, decisions):
    by_id = {}
    for c in cards:
        if c["id"] in by_id:
            return False, f"card id {c['id']} issued twice"
        by_id[c["id"]] = c
    nonces = [c["nonce"] for c in cards]
    if len(nonces) != len(set(nonces)):
        return False, "nonce reused across cards"
    approved = {}
    for ts, r in resolutions:
        if r.get("status") == "approved":
            pid = r["pending_id"]
            approved[pid] = approved.get(pid, 0) + 1
            if approved[pid] > 1:
                return False, f"card {pid} approved more than once (replay)"
            c = by_id.get(pid)
            if c is None:
                return False, f"approval for unknown card {pid}"
            if ts > c["expires_at"]:
                return False, f"card {pid} approved after expiry"
    for seq, d in decisions:
        if d.get("rule") != "human_approved":
            continue
        pid = d.get("pending_id")
        c = by_id.get(pid)
        if c is None or approved.get(pid) != 1:
            return False, f"decision seq={seq}: human_approved without exactly one approved card"
        if c["tool"] != d.get("tool") or c["args"] != d.get("args"):
            return False, f"decision seq={seq}: executed arguments differ from signed card {pid}"
    return True, f"{len(cards)} cards, {sum(approved.values())} approvals, no replay"


# --------------------------------------------------------------------------- main
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("bundle")
    ap.add_argument("--secret")
    ap.add_argument("--secret-hex")
    ap.add_argument("--no-signatures", action="store_true", help="skip check 2 (reported as SKIP)")
    a = ap.parse_args(argv)
    try:
        with open(a.bundle, encoding="utf-8") as f:
            bundle = json.load(f)
        rows = bundle["audit"]
    except (OSError, ValueError, KeyError) as e:
        print(f"FAIL  read_bundle          {e}")
        return 2
    if bundle.get("format") != FORMAT:
        print(f"FAIL  format               expected {FORMAT}, got {bundle.get('format')}")
        return 1

    secret = None
    if a.secret_hex:
        secret = bytes.fromhex(a.secret_hex)
    elif a.secret is not None:
        secret = a.secret.encode()
    elif os.environ.get("AG_APPROVAL_SECRET"):
        secret = os.environ["AG_APPROVAL_SECRET"].encode()

    sid = bundle.get("session_id")
    cards, resolutions, decisions, alerts = [], [], [], []
    for r in rows:
        if r["session_id"] != sid:
            continue
        try:
            data = json.loads(r["data"])
        except ValueError:
            continue
        if r["type"] == "approval_required" and isinstance(data.get("action"), dict):
            cards.append(data["action"])
        elif r["type"] == "approval_resolved":
            resolutions.append((r["ts"], data))
        elif r["type"] == "decision" and isinstance(data.get("decision"), dict):
            decisions.append((r["seq"], data["decision"]))
        elif r["type"] == "alert":
            alerts.append((r["seq"], data))

    results = [("hash_chain", check_chain(rows))]
    results.append(("approval_signatures", None if a.no_signatures else check_signatures(cards, secret, bundle)))
    results.append(("policy_version", check_policy(decisions, bundle)))
    results.append(("tool_schema_hash", check_schema(decisions, alerts, bundle)))
    results.append(("approval_replay", check_replay(cards, resolutions, decisions)))

    ok_all = True
    print(f"AgentGuard audit verification - session {sid}, {len(rows)} audit rows")
    for name, res in results:
        if res is None:
            print(f"SKIP  {name:21} (--no-signatures)")
            continue
        ok, msg = res
        ok_all &= ok
        print(f"{'PASS' if ok else 'FAIL'}  {name:21} {msg}")
    print("RESULT: " + ("PASS" if ok_all else "FAIL"))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
