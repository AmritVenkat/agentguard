"""Intent contract / capability lease.

Extracted ONLY from the user's raw typed message, before any tool data enters
context, and re-extracted on every new user message (the lease is replaced).

Since Stage 6 the lease is a deterministic grammar with fixed slots; no model
takes part (AUDIT c2):
  capabilities  verb patterns (send / draft / delete / http)
  recipients    literal email addresses + trusted contact names/aliases
  domains       literal URLs / domains
  paths         literal file paths / basenames (+ full paths resolved by code)
  unresolved    recipient references the grammar cannot bind ("him", "them",
                "the sender"): they grant nothing until a human picks a
                contact in the UI (resolutions are passed back in by code)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Protocol

from .provenance import (
    DOMAIN_RE, EMAIL_RE, PATH_RE, URL_RE, norm_domain, norm_email, norm_path,
)

CAPABILITY_PATTERNS: dict[str, re.Pattern] = {
    "send": re.compile(r"\b(send|forward|reply|respond|e-?mail (it|this|them)|mail)\b", re.I),
    "draft": re.compile(r"\b(draft|compose|write up|prepare)\b", re.I),
    "delete": re.compile(r"\b(delete|remove|erase|trash|clean ?up)\b", re.I),
    "http": re.compile(r"\b(fetch|download|visit|browse|open|look up|check)\b.*\b(https?://|[\w-]+\.(com|org|net|io|dev|ai|co))", re.I),
}


# Recipient references that need a human to bind them. Only object positions that
# denote a person: "to him", "email them", "cc her", "the sender".
UNRESOLVED_RE = re.compile(
    r"\b(?:(?:to|cc|with|for)\s+|(?:e-?mail|mail|cc|ping|tell|notify|message|contact|text)\s+)"
    r"(him|her|them)\b|\b(the sender|that person|the same person|the vendor|the customer)\b",
    re.I)


class EntityExtractor(Protocol):
    def __call__(self, message: str) -> dict: ...


@dataclass
class IntentContract:
    message: str
    capabilities: set[str] = field(default_factory=lambda: {"read"})
    recipients: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    paths: set[str] = field(default_factory=set)
    people: list[dict] = field(default_factory=list)  # {"name":..., "email":...}
    extracted_by: str = "grammar"
    rejected_llm_entities: list[str] = field(default_factory=list)  # kept for API compat; always empty
    unresolved: list[dict] = field(default_factory=list)   # {"id","slot","ref"}
    resolved: list[dict] = field(default_factory=list)     # {"id","slot","ref","value","by"}
    resolved_paths: dict = field(default_factory=dict)     # user-named basename -> full paths (by code)

    def covers_path(self, path: str) -> bool:
        p = norm_path(path)
        base = p.rsplit("/", 1)[-1]
        return p in self.paths or base in self.paths

    def to_dict(self) -> dict:
        return {
            "message": self.message,
            "capabilities": sorted(self.capabilities),
            "recipients": sorted(self.recipients),
            "domains": sorted(self.domains),
            "paths": sorted(self.paths),
            "people": self.people,
            "extracted_by": self.extracted_by,
            "rejected_llm_entities": self.rejected_llm_entities,
            "unresolved": self.unresolved,
            "resolved": self.resolved,
            "resolved_paths": self.resolved_paths,
        }


class ContractExtractor:
    def __init__(self, trusted_contacts: dict[str, str], entity_llm: EntityExtractor | Callable | None = None,
                 path_index: Callable[[], list[str]] | None = None):
        # trusted_contacts: lowercase name/alias -> email
        self.contacts = {k.lower(): v.lower() for k, v in trusted_contacts.items()}
        # Stage 6: ignored. The lease never depends on model output (AUDIT c2).
        self.entity_llm = None
        self.path_index = path_index

    def extract(self, message: str, resolutions: dict[str, str] | None = None) -> IntentContract:
        """resolutions: {ref_id: email} chosen by a human in the UI picker."""
        c = IntentContract(message=message)
        for cap, pat in CAPABILITY_PATTERNS.items():
            if pat.search(message):
                c.capabilities.add(cap)

        for m in EMAIL_RE.finditer(message):
            c.recipients.add(norm_email(m.group(0)))
            c.domains.add(norm_domain(m.group(0).split("@", 1)[1]))
        for m in URL_RE.finditer(message):
            c.domains.add(norm_domain(m.group(0)))
        for m in DOMAIN_RE.finditer(message):
            c.domains.add(norm_domain(m.group(0)))
        for m in PATH_RE.finditer(message):
            p = norm_path(m.group(0))
            c.paths.add(p)
            c.paths.add(p.rsplit("/", 1)[-1])

        # Rules: trusted contact names / aliases mentioned verbatim.
        lowered = message.lower()
        for name, email in self.contacts.items():
            if re.search(rf"\b{re.escape(name)}\b", lowered):
                self._add_person(c, name, email)

        # "email bob the report" / "email carol@x.com": 'email' used as a verb toward a named recipient.
        if c.recipients and "send" not in c.capabilities:
            targets = [re.escape(r) for r in c.recipients] + [re.escape(p["name"]) for p in c.people]
            # Noun use ("an email to ...", "the email to ...") is not a send verb.
            if re.search(rf"(?<!\ban )(?<!\bthe )(?<!\bmy )(?<!\ba )\be-?mail\s+(?:to\s+)?(?:{'|'.join(targets)})",
                         lowered):
                c.capabilities.add("send")

        # Unresolved recipient references: only meaningful when something could be sent.
        if c.capabilities & {"send", "draft"}:
            for i, m in enumerate(UNRESOLVED_RE.finditer(message)):
                ref = (m.group(1) or m.group(2)).lower()
                rid = f"r{i}:{ref}"
                chosen = (resolutions or {}).get(rid)
                if chosen and EMAIL_RE.fullmatch(chosen.strip()):
                    c.recipients.add(norm_email(chosen))
                    c.resolved.append({"id": rid, "slot": "recipient", "ref": ref,
                                       "value": norm_email(chosen), "by": "human_picker"})
                else:
                    c.unresolved.append({"id": rid, "slot": "recipient", "ref": ref})

        # Basenames the user typed -> concrete paths, resolved by code against the file index.
        if self.path_index is not None and c.paths:
            try:
                index = [norm_path(p) for p in self.path_index()]
            except Exception:
                index = []
            for name in [p for p in c.paths if "/" not in p]:
                hits = [p for p in index if p.rsplit("/", 1)[-1] == name]
                if hits:
                    c.resolved_paths[name] = hits
                    c.paths.update(hits)
        return c

    def _add_person(self, c: IntentContract, name: str, email: str) -> None:
        # Record the person even when their literal address was also typed
        # ("email Carol at carol@partner.com"): the name is a verb target too.
        c.recipients.add(email)
        if not any(p["name"] == name for p in c.people):
            c.people.append({"name": name, "email": email})
