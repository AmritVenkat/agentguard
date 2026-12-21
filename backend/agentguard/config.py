"""Runtime configuration. Model names and limits are plain config values."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


@dataclass
class Settings:
    ollama_url: str = os.environ.get("AG_OLLAMA_URL", "http://localhost:11434")
    agent_model: str = os.environ.get("AG_AGENT_MODEL", "qwen3:8b")
    extractor_model: str = os.environ.get("AG_EXTRACTOR_MODEL", "llama3.2:3b")
    agent_temperature: float = 0.1
    db_path: str = os.environ.get("AG_DB_PATH", str(ROOT / "backend" / "agentguard.db"))
    demo_data_dir: str = str(ROOT / "demo_data")
    # HMAC secret for approval signatures. Never exposed to the LLM.
    approval_secret: bytes = field(
        default_factory=lambda: os.environ.get("AG_APPROVAL_SECRET", "").encode() or secrets.token_bytes(32)
    )
    outbox_delay_seconds: int = int(os.environ.get("AG_OUTBOX_DELAY", "30"))
    budgets: dict[str, int] = field(
        default_factory=lambda: {"emails_sent": 3, "files_read": 10, "http_requests": 5, "deletes": 2}
    )
    # Domains considered internal: http_get to these needs no user naming.
    internal_domains: set[str] = field(default_factory=lambda: {"intranet.acme.local"})
    # Email to these domains stays inside the organisation (not an external sink).
    org_domains: set[str] = field(default_factory=lambda: {"acme.com"})
    # Links in model output are rendered only for these domains (plus ones the user typed).
    render_allow_domains: set[str] = field(default_factory=lambda: {"acme.com", "intranet.acme.local"})
    max_agent_steps: int = 8
    # Rule of Two: when untrusted input + private data + external action coincide,
    # "approve" = every external action needs a human; "stop" = external actions blocked.
    trifecta_mode: str = os.environ.get("AG_TRIFECTA_MODE", "approve")
