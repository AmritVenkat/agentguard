"""Information-flow labels on values.

Every value the agent handles is a Labeled[T]: the value plus a Label with two
independent axes.

  integrity        TRUSTED            | UNTRUSTED(source ids)   - who could have shaped it
  confidentiality  PUBLIC             | PRIVATE(source ids)     - whose secrets it could carry

Labels form a lattice: joining two labels unions their source sets, so a value
derived from several inputs is at least as untrusted and as private as all of
them. Policy decisions read labels only, never prose.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Generic, Iterable, TypeVar

T = TypeVar("T")


@dataclass(frozen=True)
class Label:
    untrusted: frozenset[str] = frozenset()  # empty -> TRUSTED
    private: frozenset[str] = frozenset()    # empty -> PUBLIC

    @property
    def trusted(self) -> bool:
        return not self.untrusted

    @property
    def public(self) -> bool:
        return not self.private

    def join(self, *others: "Label") -> "Label":
        u, p = set(self.untrusted), set(self.private)
        for o in others:
            u |= o.untrusted
            p |= o.private
        return Label(frozenset(u), frozenset(p))

    @property
    def integrity(self) -> str:
        return "TRUSTED" if self.trusted else f"UNTRUSTED({', '.join(sorted(self.untrusted))})"

    @property
    def confidentiality(self) -> str:
        return "PUBLIC" if self.public else f"PRIVATE({', '.join(sorted(self.private))})"

    def to_dict(self) -> dict:
        return {
            "integrity": "TRUSTED" if self.trusted else "UNTRUSTED",
            "untrusted_sources": sorted(self.untrusted),
            "confidentiality": "PUBLIC" if self.public else "PRIVATE",
            "private_sources": sorted(self.private),
        }

    def __str__(self) -> str:
        return f"{self.integrity} / {self.confidentiality}"


TRUSTED_PUBLIC = Label()


def untrusted(*sources: str) -> Label:
    return Label(untrusted=frozenset(sources))


def private(*sources: str) -> Label:
    return Label(private=frozenset(sources))


def join_all(labels: Iterable[Label]) -> Label:
    return TRUSTED_PUBLIC.join(*labels)


@dataclass(frozen=True)
class Labeled(Generic[T]):
    value: T
    label: Label = TRUSTED_PUBLIC
    # Why the label is what it is (code-generated, for explanations only).
    why: str = ""
    origin: str | None = None  # user_prompt | trusted_contacts | approved | context | constant

    def to_dict(self) -> dict:
        return {"value": self.value, **self.label.to_dict(), "why": self.why, "origin": self.origin}


# Readable alias used in the docs and policy code.
Tainted = Labeled
