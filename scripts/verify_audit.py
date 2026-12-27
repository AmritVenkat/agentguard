#!/usr/bin/env python3
"""Offline verifier for an AgentGuard forensic bundle. Standard library only.

    python scripts/verify_audit.py bundle.json --pubkey HEX [--secret S | --secret-hex H]

The audit public key (from GET /api/audit/public_key, obtained out of band)
is pinned with --pubkey or AG_AUDIT_PUBKEY. The approval HMAC secret is
optional for format /2 bundles: --secret / --secret-hex / AG_APPROVAL_SECRET;
if given, its fingerprint must match the bundle. Checks (PASS or FAIL each):

  1. hash_chain         every audit row's prev/hash recomputes from genesis
  1b. row_signatures    (format /2) every row of the session carries a valid
                        Ed25519 signature over its hash by the pinned key, so
                        rewriting the chain needs the private signing key
  2. approval_signatures every approval card's action_hash matches its exact
                        arguments; with the secret, its HMAC over (session,
                        id, hash, nonce, expiry) also verifies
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
FORMATS = ("agentguard-forensics/1", "agentguard-forensics/2")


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


# --------------------------------------------------------------------------- Ed25519 verify (RFC 8032 ref.)
# Standalone copy (this script must not import AgentGuard); a test checks it matches agentguard/ed25519.py.
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xr(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _I % _P
    if (x * x - x2) % _P:
        return None
    return _P - x if (x & 1) != sign else x


def _pa(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % _P
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % _P
    C = 2 * P[3] * Q[3] * _D % _P
    D = 2 * P[2] * Q[2] % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _pm(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _pa(Q, P)
        P, s = _pa(P, P), s >> 1
    return Q


def _pd(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    x = _xr(y & ((1 << 255) - 1), y >> 255)
    return None if x is None else (x, y & ((1 << 255) - 1), 1, x * (y & ((1 << 255) - 1)) % _P)


_GY = 4 * pow(5, _P - 2, _P) % _P
_GX = _xr(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    A, R = _pd(pub), _pd(sig[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    X, Y = _pm(s, _G), _pa(R, _pm(h, A))
    return (X[0] * Y[2] - Y[0] * X[2]) % _P == 0 and (X[1] * Y[2] - Y[1] * X[2]) % _P == 0


ROW_DOMAIN = b"agentguard-audit-row/1:"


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


def check_row_signatures(rows, sid, bundle, pinned, trust_bundle_key):
    key = bundle.get("audit_public_key")
    if not key:
        return False, "audit log is unsigned (no audit_public_key in the bundle)"
    if pinned:
        if pinned.lower() != key.lower():
            return False, f"bundle key {key[:16]}... does not match the pinned key {pinned[:16]}..."
    elif not trust_bundle_key:
        return False, ("no pinned public key (--pubkey / AG_AUDIT_PUBKEY): a forger could re-sign the bundle "
                       "with their own key; use --trust-bundle-key only to inspect")
    pub = bytes.fromhex(key)
    mine = [r for r in rows if r["session_id"] == sid]
    for r in mine:
        if not r.get("sig"):
            return False, f"row seq={r['seq']} of this session is unsigned"
        if not ed25519_verify(pub, ROW_DOMAIN + r["hash"].encode(), bytes.fromhex(r["sig"])):
            return False, f"row seq={r['seq']}: bad Ed25519 signature"
    other = sum(1 for r in rows if r["session_id"] != sid)
    return True, (f"{len(mine)} rows of this session signed by {key[:16]}..."
                  + ("" if pinned else " (UNPINNED)") + (f"; {other} other rows chain-checked only" if other else ""))


def check_signatures(cards, secret, bundle):
    if secret is None:
        if bundle.get("format") == "agentguard-forensics/2":
            for c in cards:  # the cards sit inside Ed25519-signed rows; check they are self-consistent
                if payload_hash(c["tool"], c["args"]) != c["action_hash"]:
                    return False, f"card {c['id']}: arguments do not match action_hash"
            return True, f"{len(cards)} cards consistent (HMAC not checked: no secret; rows are Ed25519-signed)"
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
    ap.add_argument("--no-signatures", action="store_true", help="skip the approval HMAC check (reported as SKIP)")
    ap.add_argument("--pubkey", help="pinned audit public key (hex); or AG_AUDIT_PUBKEY")
    ap.add_argument("--trust-bundle-key", action="store_true",
                    help="accept the key inside the bundle (inspection only: proves nothing against a forger)")
    a = ap.parse_args(argv)
    try:
        with open(a.bundle, encoding="utf-8") as f:
            bundle = json.load(f)
        rows = bundle["audit"]
    except (OSError, ValueError, KeyError) as e:
        print(f"FAIL  read_bundle          {e}")
        return 2
    if bundle.get("format") not in FORMATS:
        print(f"FAIL  format               expected one of {FORMATS}, got {bundle.get('format')}")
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
    if bundle["format"] != "agentguard-forensics/1":
        pinned = a.pubkey or os.environ.get("AG_AUDIT_PUBKEY")
        results.append(("row_signatures", check_row_signatures(rows, sid, bundle, pinned, a.trust_bundle_key)))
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
