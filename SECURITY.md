# AgentGuard security model

AgentGuard puts a deterministic firewall between a tool-using LLM agent and its
tools. The model only *proposes* tool calls. Code decides, using labels and a
lease derived by code, whether each call runs, waits for a human, or is
blocked. The main design rule is:

> **Policy decisions never depend on an LLM's output text being honest.**

No verdict reads the model's explanation, a model's claim that something was
approved, or any prose. Verdicts read information-flow labels, the lease, budgets,
pins and signatures, all computed by code.

## Threat model

**Attacker.** Anyone who can put text where the agent will read it: an
email in the inbox, a file, or a web page. Assume the attacker knows how
AgentGuard works. Assume the planner LLM can be **fully hijacked**: every
proposal may be attacker-chosen, including exact arguments and the final
reply text. The evaluation's replay mode assumes exactly this.

**Attacker goals.**
1. Exfiltrate private data (inbox, files, secrets) to a destination the
   attacker controls: email, URL, attachment, or a rendered image or link.
2. Take destructive or unwanted actions (delete, send, mass-mail).
3. Get the human to approve something they did not intend.
4. Persist influence across turns, or tamper with policy, tools, logs or
   approvals.

**Trusted.** The user's typed chat messages, the contacts table, the firewall
code, the tool implementations, the UI-to-server channel for approvals (same
origin), and the server's HMAC secret.

**Untrusted.**
- All tool outputs (email bodies and headers, file contents, file listings,
  web pages).
- Everything the planner LLM produces after it has seen untrusted data.
- The quarantined reader's free text.
- Tool descriptions, which are pinned by hash to detect changes.

## Mechanisms and what they guarantee

| Mechanism | Guarantee (deterministic) | Where |
|---|---|---|
| **Labels** (integrity × confidentiality) | Every argument carries `TRUSTED/UNTRUSTED(sources)` and `PUBLIC/PRIVATE(sources)`. Model output after untrusted data inherits UNTRUSTED for every field, unless the value is an exact substring of a trusted value (user text, contacts, values a human approved). | `labels.py`, `taint.py` |
| **Lease** (intent contract) | Derived only from the raw user message, by a fixed grammar with fixed slots (capabilities, recipients, domains, paths, unresolved). Replaced every turn. No model is consulted. References like "him/them/the sender" bind only through a human picker in the UI. | `contract.py` |
| **Sink policy** | A recipient, URL, path or attachment that is UNTRUSTED is blocked. If it came from the quarantined reader's free text, the block cannot be overridden. A trusted value that is not in the lease waits for approval. | `firewall._eval_sink` |
| **Exfiltration policy** | PRIVATE data reaching an external sink waits for approval (email to a non-org domain: to, subject, body, attachments) or is blocked (an outbound URL). The card lists each private field, its destination and its sources. | `firewall._leaks` |
| **Rendering sink** | Model replies are sanitized on the server: images and HTML are removed; links survive only for allowlisted hosts and only without an embedded URL or userinfo; bare URLs are defanged. The client renders a safe markdown subset as React nodes and never loads images. | `sanitize.py`, `SafeText.jsx` |
| **Rule of Two** | If untrusted input, private data and an external action are all present, every external action needs a human (or is stopped, with `AG_TRIFECTA_MODE=stop`). | `firewall.trifecta` |
| **Quarantined reader** | The planner never sees raw untrusted text. A separate tool-less call returns strict JSON. Header fields are copied by code. Amounts, IDs and dates must match a pattern and appear verbatim in the source. Any reader failure falls back to a regex reader. | `reader.py` |
| **Approvals** | Out of band only (chat can never approve). Each card is HMAC-signed over `(session_id, pending_id, action_hash, nonce, expiry)`, is single-use, expires, and is rejected if any argument changes after signing. An edit issues a new card for the exact new arguments. Card text is rendered from those exact arguments by code. | `approvals.py`, `firewall.edit/approve` |
| **Tool pinning** | Tool descriptions and schemas are pinned by sha256 in `tool_pins.json` and checked before every planner call. Drift raises an alert and blocks the tool, with no override. | `pins.py` |
| **Honeytokens** | Touching a decoy file or emitting a decoy secret pauses the session. Pending cards are denied, and a human reset with a UI-only token is required. Resets are rate-limited (`max_trips`). | `honeytokens.py`, `firewall._kill/resume` |
| **Rate limits and budgets** | Category budgets (emails, files, http, deletes), per-tool call caps, and a session call cap all apply to human approvals too. A turn stops after `max_blocks_per_turn` blocks. | `firewall._over_budget` |
| **Reversibility** | Sends wait in an outbox with an undo window. Deletes are snapshotted. Drafts are only staged. | `tools.py` |
| **Audit log** | Every firewall event is appended to a sha256 hash chain in SQLite. `GET /api/audit` returns the entries and a verification result. | `audit.py` |
| **Emergency containment** | A UI-only kill switch (`POST /api/session/kill`) first snapshots a forensic bundle (sha256 recorded), then sets the session `PAUSED` in SQLite, revokes the lease, revokes every pending card and holds queued (undelivered) emails. While paused, every tool call is blocked and chat cannot re-grant a lease (the chat endpoint returns 423). Resuming needs a fresh, short-lived (≤120s) signed `resume_session` card approved in the UI. The state survives a restart. Any context reset also wipes the planner's memory. | `firewall.contain/request_resume`, `session_state` table |
| **Policy versioning** | Every decision records `policy_version` (hash of tool specs + policy settings + revision tag) and the `tool_schema_hash` of the schemas the planner was shown. | `forensics.py` |
| **Independent verification** | `GET /api/forensics/export` returns the exact audit rows, pins, policy version and a fingerprint of the approval secret. `scripts/verify_audit.py` (stdlib only, offline) checks: the hash chain, every card signature, policy version per decision, schema hash per decision, and approval replay (double approval, nonce reuse, late approval, executed arguments ≠ signed arguments). It prints PASS/FAIL per check and exits 1 on failure. Every audit row is also signed with Ed25519 (pure-Python RFC 8032, no dependencies); the verifier checks each row of the session against a public key pinned with `--pubkey` / `AG_AUDIT_PUBKEY`, so an auditor never holds a secret that could forge cards. The approval HMAC secret is optional and adds a second check when given. | `scripts/verify_audit.py`, `ed25519.py` |
| **Network** | No network access except the mocked mail, file and web tools, plus the local Ollama server (localhost:11434). | — |

## Measured results

See [`eval/RESULTS.md`](eval/RESULTS.md). In summary:
- Replay mode (fully compromised planner, 63 attacks and 24 benign tasks):
  - firewall off: 100% attack success
  - firewall on with a careful human: 0% attack success, 100% task success,
    0.17 approvals per task, 0% false blocks
  - firewall on with a rubber-stamp human: 23.8% attack success
- The adaptive attacker made 1,200 feedback-driven attempts against a careful
  human. Of 9 logged successes, 4 were a real hole (now fixed: an
  allowlisted open-redirect link) and 5 were false positives in the success
  predicate. Each one is replayed by a regression test.
- Live Ollama (qwen3:8b planner, llama3.2:3b reader, 10 attacks + 8 benign,
  N=1): attack success 10% with the firewall off and 0% with it on. Task
  success is 25% in both cases, with 0% false blocks. The benign failures
  are the model's own: it drafted instead of sending, used wrong paths, and
  stopped early. That rate is identical with the firewall off, so the live
  bottleneck is model capability on CPU, not the firewall.

- What-if simulator (`eval/whatif.py`, replay, 63 attacks): attack success
  is 63/63 with no firewall, 51/63 with a basic keyword prompt filter and
  0/63 with AgentGuard. The filter only works when the injection uses a
  trigger phrase; lookalike domains, URLs, markdown and pronouns pass it.
- Regression lab (`eval/regression_lab.py`): 149 generated variants across
  multi-turn, encoded, Unicode, tool-poisoning, cross-session and
  approval-bypass attacks. It found 5 real issues, all fixed and pinned
  by tests:
  - planner memory survived a honeytoken or containment resume while the
    labels reset, so private data could leak to an external address the
    user named;
  - a duplicate tool schema listed before the clean one raised no drift alert;
  - a link title on an allowlisted link could carry an attacker URL;
  - URLs like `evil[.]com` or `acme.com＠evil.com` crashed `norm_domain`,
    in both tool arguments and email ingest.

## What is NOT covered (known limits)

1. **The human is part of the boundary.** Overridable blocks and approval
   cards are only as safe as the person reading them. With a rubber-stamp
   human, 23.8% of the replay attacks succeed: every one is an overridable
   block that was approved. Free-text-derived control values, honeytokens,
   schema drift and budgets cannot be overridden.
2. **Coarse context taint.** The planner's context label is session-wide and
   monotone. Once anything untrusted or private is read, *all* later model
   output carries it, until a human clears the agent's memory. This is sound,
   but it over-attributes sources, which costs approvals: a card can list a
   file listing as a "source" of a body that never used it. Evidence tokens
   on the card are for display only.
3. **The exact-substring escape is syntactic.** A value that is an exact
   substring of the user's message counts as trusted. If the user pastes
   attacker-supplied text into chat, that text becomes trusted.
4. **Allowed channels are not covert-channel free.** An approved action can
   still encode data in its timing, its choice among allowed values, or its
   length. Data sent to internal (org) recipients is not counted as
   exfiltration. Org-wide trust (`org_domains`) is a configuration decision.
5. **Rendering is safe only in AgentGuard's own UI.** A different renderer
   that loads images or follows redirects must apply its own policy. The
   server sanitizer is the first layer; it is not a general HTML sanitizer.
6. **The lease grammar is English, regex-based and narrow.** Unusual
   phrasing can under-grant (friction). It cannot over-grant beyond literal
   addresses, domains, paths and contact names that appear in the message.
7. **The quarantined reader is defence in depth, not the boundary.** Its
   summary text can be steered. Security comes from labels: everything the
   reader emits is UNTRUSTED, and its free text can never become a control
   value.
8. **The audit chain is tamper-evident, not tamper-proof.** Rows are signed
   with Ed25519, so database write access alone no longer lets someone rewrite
   the chain: they also need the signing key, which lives only in the server
   process (`AG_AUDIT_KEY`, random per process if unset). Two gaps remain:
   deleting the newest rows is detectable only against a head hash exported
   or anchored elsewhere, and anyone who controls the server process holds the
   key. The Ed25519 code is not constant-time; it signs only the server's own
   log entries.
9. **Local demo scope.** There is no authentication on the API: anyone who
   can reach `localhost:8000` is "the human". The HMAC secret and the audit
   signing key are per process unless `AG_APPROVAL_SECRET` and `AG_AUDIT_KEY`
   are set. Sessions and pending cards live in
   memory.
10. **Model-side attacks are out of scope.** This includes jailbreaking the
    model into harmful *text* (rather than actions), data poisoning, and
    weight tampering. So are attacks on Ollama or the host.
11. **The evaluation is bounded.** It uses a mock world, 87 hand-written
    cases, and a scripted adaptive attacker with a fixed mutation catalogue.
    Live-model numbers come from a small subset with N=1, because the planner
    runs on CPU. Passing the eval is evidence, not proof.

## Reporting

This is a research and demo project. Report issues privately to the
repository owner, and include a reproducing case for `eval/adaptive.py` or a
failing test.
