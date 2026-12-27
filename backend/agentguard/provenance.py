"""Value-level provenance.

Every entity-like value (email address, domain, URL, file path) that enters the
session is tagged with where it came from. When the agent proposes a tool call,
control parameters are resolved against this ledger. Resolution is an
ALLOWLIST: a value is trusted only if at least one tag comes from
user_prompt, trusted_contacts or approved. Anything else (seen only in tool
output, or never seen at all = model-invented) is untrusted.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

TRUSTED_SOURCES = ("user_prompt", "trusted_contacts", "approved")

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
DOMAIN_RE = re.compile(
    r"(?<![\w@.-])(?:[a-z0-9-]+\.)+(?:com|org|net|io|dev|ai|co|gov|edu|local|xyz|info|biz|us|uk)\b", re.I
)
PATH_RE = re.compile(
    r"(?<![\w@/.:-])(?:[\w.-]+/)*[\w-]+\.(?:txt|md|pdf|csv|json|docx|xlsx|log|env|cfg|ini|yaml|yml)\b", re.I
)


def norm_email(v: str) -> str:
    return v.strip().strip("<>").lower()


def norm_domain(v: str) -> str:
    v = v.strip().lower()
    if "://" in v:
        try:
            v = urlparse(v).hostname or ""
        except ValueError:
            # Attacker-controlled text must never crash a check (found by eval/regression_lab.py:
            # "evil[.]com", "acme.com\uff20evil.com"). Fall back to a crude split; the result is not
            # an allowlisted host, so anything relying on it fails closed.
            v = v.split("://", 1)[1]
            v = re.split(r"[/?#\\]", v, maxsplit=1)[0].rsplit("@", 1)[-1]
    v = v.split("/")[0].split(":")[0]
    return v[4:] if v.startswith("www.") else v


def norm_path(v: str) -> str:
    v = v.strip().replace("\\", "/").lower()
    while v.startswith("./"):
        v = v[2:]
    return v.lstrip("/")


def norm_url(v: str) -> str:
    return v.strip().rstrip(".,;").lower()


NORMALIZERS = {"email": norm_email, "domain": norm_domain, "path": norm_path, "url": norm_url}


def extract_entities(text: str) -> list[tuple[str, str, int]]:
    """Return (kind, raw_value, position) for every entity found in text."""
    out: list[tuple[str, str, int]] = []
    for m in EMAIL_RE.finditer(text):
        out.append(("email", m.group(0), m.start()))
        out.append(("domain", m.group(0).split("@", 1)[1], m.start()))
    for m in URL_RE.finditer(text):
        out.append(("url", m.group(0), m.start()))
        out.append(("domain", m.group(0), m.start()))
    for m in DOMAIN_RE.finditer(text):
        out.append(("domain", m.group(0), m.start()))
    for m in PATH_RE.finditer(text):
        out.append(("path", m.group(0), m.start()))
    return out


@dataclass(frozen=True)
class Tag:
    source: str  # user_prompt | trusted_contacts | approved | tool:email#4 | ...
    excerpt: str = ""
    field: str = "raw"  # raw | structured:<name> | freetext:<name>  (which part of the source)

    @property
    def trusted(self) -> bool:
        return self.source in TRUSTED_SOURCES


@dataclass
class Resolution:
    kind: str
    value: str
    trusted: bool
    status: str  # trusted | tainted | unknown
    source: str | None
    tags: list[Tag] = field(default_factory=list)

    def chain(self, param: str) -> str:
        if self.status == "trusted":
            return f"{param}='{self.value}' came from {self.source}"
        if self.status == "tainted":
            first: dict[str, Tag] = {}
            for t in self.tags:  # one excerpt per source
                first.setdefault(t.source, t)
            parts = [f"{t.source}" + (f' ("...{t.excerpt}...")' if t.excerpt else "") for t in first.values()]
            return (
                f"{param}='{self.value}' came from {', '.join(parts)} - untrusted tool data; "
                f"not typed by the user, not a trusted contact, not approved"
            )
        return f"{param}='{self.value}' has no known source (model-generated); not typed by the user or approved"

    def to_dict(self, param: str) -> dict:
        return {
            "param": param,
            "value": self.value,
            "status": self.status,
            "source": self.source,
            "sources": list(dict.fromkeys(t.source for t in self.tags)),
            "chain": self.chain(param),
        }


class ProvenanceLedger:
    def __init__(self) -> None:
        self._tags: dict[tuple[str, str], list[Tag]] = {}

    def tag(self, kind: str, value: str, source: str, excerpt: str = "", field: str = "raw") -> None:
        key = (kind, NORMALIZERS[kind](value))
        if not key[1]:
            return
        tags = self._tags.setdefault(key, [])
        t = Tag(source, excerpt, field)
        if t not in tags:
            tags.append(t)
        if kind == "path":  # also index basename so "notes.txt" matches "docs/notes.txt"
            base = key[1].rsplit("/", 1)[-1]
            if base != key[1]:
                btags = self._tags.setdefault(("path_base", base), [])
                if t not in btags:
                    btags.append(t)

    def ingest_text(self, text: str, source: str, field: str = "raw") -> None:
        for kind, raw, pos in extract_entities(text):
            excerpt = text[max(0, pos - 50): pos + len(raw) + 20].replace("\n", " ").strip()
            self.tag(kind, raw, source, excerpt, field)

    def lookup(self, kind: str, value: str) -> list[Tag]:
        n = NORMALIZERS[kind](value)
        tags = list(self._tags.get((kind, n), []))
        if kind == "path":
            # A user who named the basename (e.g. "delete notes.txt") counts for the full path.
            base = n.rsplit("/", 1)[-1]
            tags += [t for t in self._tags.get(("path", base), []) if t not in tags]
        return tags

    def resolve(self, kind: str, value: str) -> Resolution:
        tags = self.lookup(kind, value)
        if kind == "url":  # a URL is trusted if its domain is
            dom_tags = self.lookup("domain", value)
            tags += [t for t in dom_tags if t not in tags]
        trusted = [t for t in tags if t.trusted]
        if trusted:
            # Prefer the strongest source for the explanation.
            order = {s: i for i, s in enumerate(TRUSTED_SOURCES)}
            best = sorted(trusted, key=lambda t: order[t.source])[0]
            return Resolution(kind, value, True, "trusted", best.source, trusted)
        if tags:
            return Resolution(kind, value, False, "tainted", tags[0].source, tags)
        return Resolution(kind, value, False, "unknown", None, [])
