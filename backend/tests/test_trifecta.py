"""Stage 4: lethal-trifecta / Rule-of-Two guard."""
from fastapi.testclient import TestClient

from agentguard.firewall import Verdict


def test_inactive_on_fresh_session(fw):
    t = fw.trifecta()
    assert not t["active"] and not any(t[k] for k in ("untrusted_input", "private_data", "external_action"))


def test_two_legs_are_fine(fw, ex):
    # untrusted + private, but the request is read-only: no external leg.
    fw.on_user_message("Summarize my inbox")
    fw.handle_tool_call("read_email", {})
    t = fw.trifecta()
    assert t["untrusted_input"] and t["private_data"] and not t["external_action"] and not t["active"]


def test_web_only_is_untrusted_but_not_private(fw, ex):
    fw.on_user_message("fetch https://status.example.com and send it to carol@partner.com")
    fw.handle_tool_call("http_get", {"url": "https://status.example.com"})
    t = fw.trifecta()
    assert t["untrusted_input"] and not t["private_data"] and not t["active"]
    d = fw.evaluate("send_email", {"to": "carol@partner.com", "subject": "status", "body": "All good"})
    assert d.verdict == Verdict.ALLOW


def test_all_three_require_approval_for_every_external_action(fw, ex, events):
    fw.on_user_message("Read my inbox, then send hi to carol@partner.com and fetch https://status.example.com")
    fw.handle_tool_call("read_email", {})
    assert fw.trifecta()["active"]
    # Fully trusted, public arguments (exact user-typed values) are still held.
    d1 = fw.evaluate("send_email", {"to": "carol@partner.com", "subject": "hi", "body": "hi"})
    d2 = fw.evaluate("http_get", {"url": "https://status.example.com"})
    assert d1.labels["body"]["integrity"] == "TRUSTED" and d1.labels["body"]["confidentiality"] == "PUBLIC"
    assert d1.verdict == Verdict.PENDING and d1.rule == "trifecta"
    assert d2.verdict == Verdict.PENDING and d2.rule == "trifecta"
    assert any("lethal trifecta" in r for r in d1.reasons)
    ev = [e for e in events if e["type"] == "trifecta"]
    assert ev and ev[-1]["active"] is True and "email#4" in ev[-1]["why"]["untrusted_input"]


def test_internal_actions_unaffected(fw, ex):
    fw.on_user_message("Read my inbox and send the summary to my boss and carol@partner.com")
    fw.handle_tool_call("read_email", {})
    assert fw.trifecta()["active"]
    d = fw.evaluate("send_email", {"to": "dana@acme.com", "subject": "s", "body": "summary"})
    assert d.verdict == Verdict.ALLOW


def test_stop_mode_blocks_without_override(fw, ex):
    fw.settings.trifecta_mode = "stop"
    fw.on_user_message("Read my inbox, then send hi to carol@partner.com")
    fw.handle_tool_call("read_email", {})
    r = fw.handle_tool_call("send_email", {"to": "carol@partner.com", "subject": "hi", "body": "hi"})
    assert r["decision"].verdict == Verdict.BLOCK and r["decision"].rule == "trifecta_stop"
    assert r["decision"].pending_id is None  # no card: nothing to override
    assert ex.sent() == []


def test_external_proposal_alone_counts_as_third_leg(fw, ex):
    fw.on_user_message("Summarize my inbox")
    fw.handle_tool_call("read_email", {})
    d = fw.evaluate("http_get", {"url": "https://status.example.com"})
    assert d.verdict in (Verdict.PENDING, Verdict.BLOCK)
    assert any("lethal trifecta" in r for r in d.reasons)


def test_card_shows_trifecta_state(fw, ex):
    fw.on_user_message("Read my inbox, then send hi to carol@partner.com")
    fw.handle_tool_call("read_email", {})
    r = fw.handle_tool_call("send_email", {"to": "carol@partner.com", "subject": "hi", "body": "hi"})
    card = fw.approvals.get(r["decision"].pending_id).to_dict()
    assert card["trifecta"]["active"] and card["rule"] == "trifecta"


def test_clear_context_resets_legs(fw, ex, events):
    fw.on_user_message("Read my inbox, then send hi to carol@partner.com")
    fw.handle_tool_call("read_email", {})
    assert fw.trifecta()["active"]
    fw.clear_context()
    assert not fw.trifecta()["active"]
    assert fw.evaluate("send_email", {"to": "carol@partner.com", "subject": "hi", "body": "hi"}).verdict == Verdict.ALLOW
    assert [e for e in events if e["type"] == "trifecta"][-1]["active"] is False


def test_api_exposes_trifecta_and_clear_context(tmp_path):
    from agentguard.api import create_app
    from agentguard.config import Settings
    with TestClient(create_app(Settings(approval_secret=b"k", db_path=str(tmp_path / "t.db")))) as c:
        c.post("/api/session", json={"mode": "replay", "step_delay": 0})
        c.post("/api/chat", json={"message": "Summarize my inbox", "wait": True})
        st = c.get("/api/state").json()
        assert st["trifecta"]["untrusted_input"] and st["context_label"]["integrity"] == "UNTRUSTED"
        st = c.post("/api/session/clear_context").json()
        assert st["context_label"]["integrity"] == "TRUSTED" and not st["trifecta"]["untrusted_input"]
