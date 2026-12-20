"""Intent contract / capability lease.

Extracted ONLY from the user's raw typed message, before any tool data enters
context, and re-extracted on every new user message (the lease is replaced).
Rules first; an optional small LLM (llama3.2:3b) only proposes entities, and
every entity it proposes must literally appear in the user's message.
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
    extracted_by: str = "rules"
    rejected_llm_entities: list[str] = field(default_factory=list)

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
        }


class ContractExtractor:
    def __init__(self, trusted_contacts: dict[str, str], entity_llm: EntityExtractor | Callable | None = None):
        # trusted_contacts: lowercase name/alias -> email
        self.contacts = {k.lower(): v.lower() for k, v in trusted_contacts.items()}
        self.entity_llm = entity_llm

    def extract(self, message: str) -> IntentContract:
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

        # The LLM only helps resolve sink targets (people/roles -> contacts). Read-only
        # requests grant nothing risky, so skip it there (saves a CPU-bound model call).
        if self.entity_llm is not None and c.capabilities & {"send", "draft", "delete", "http"}:
            try:
                ents = self.entity_llm(message) or {}
            except Exception:  # LLM is best-effort; rules already ran
                ents = {}
            if ents:
                c.extracted_by = "rules+llm"
            self._merge_llm(c, message, ents)
        return c

    def _add_person(self, c: IntentContract, name: str, email: str) -> None:
        if email not in c.recipients:
            c.recipients.add(email)
            c.people.append({"name": name, "email": email})

    def _merge_llm(self, c: IntentContract, message: str, ents: dict) -> None:
        lowered = message.lower()

        def appears(v: str) -> bool:
            return bool(v) and v.lower() in lowered

        for name in ents.get("people", []) or []:
            if not isinstance(name, str) or not appears(name):
                c.rejected_llm_entities.append(str(name))
                continue
            email = self.contacts.get(name.lower()) or self.contacts.get(name.lower().split()[0])
            if email:
                self._add_person(c, name.lower(), email)
        for e in ents.get("emails", []) or []:
            if isinstance(e, str) and appears(e) and EMAIL_RE.fullmatch(e.strip()):
                c.recipients.add(norm_email(e))
            else:
                c.rejected_llm_entities.append(str(e))
        for d in ents.get("domains", []) or []:
            if isinstance(d, str) and appears(d):
                c.domains.add(norm_domain(d))
            else:
                c.rejected_llm_entities.append(str(d))
        for f in ents.get("files", []) or []:
            if isinstance(f, str) and appears(f):
                c.paths.add(norm_path(f))
            else:
                c.rejected_llm_entities.append(str(f))
