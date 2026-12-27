"""Wires one demo session: DB-backed tools + firewall + agent + provider."""
from __future__ import annotations

import threading
import uuid
from typing import Callable

from .agent import Agent
from .audit import AuditLog
from .config import Settings
from .firewall import Firewall
from .honeytokens import HoneytokenRegistry
from .llm import OllamaProvider
from .reader import DeterministicReader, LLMReader
from .replay import ScriptedProvider
from .store import Database
from .tools import MockTools


class Session:
    def __init__(self, settings: Settings, db: Database, seed: dict, mode: str = "replay",
                 firewall_on: bool = True, naive_agent: bool = False, use_llm_extractor: bool | None = None,
                 emit: Callable[[dict], None] | None = None, session_id: str | None = None,
                 step_delay: float = 0.0, quarantine: bool = True, audit: AuditLog | None = None):
        self.id = session_id or uuid.uuid4().hex[:8]
        self.settings = settings
        self.mode = mode
        self.tools = MockTools(db, settings.outbox_delay_seconds, self.id)
        # Stage 6: the lease is a deterministic grammar; no entity LLM (use_llm_extractor is ignored).
        reader = (LLMReader(OllamaProvider(settings.ollama_url, settings.extractor_model, timeout=60))
                  if mode == "live" else DeterministicReader())
        self.firewall = Firewall(self.tools, settings, trusted_contacts=db.contacts(),
                                 honeytokens=HoneytokenRegistry.from_seed(seed),
                                 emit=emit, session_id=self.id, enabled=firewall_on,
                                 reader=reader, quarantine=quarantine, audit=audit,
                                 state_db=db, hold_outbox=self.tools.hold_outbox,
                                 path_index=lambda: [r["path"] for r in db.query("SELECT path FROM files")])
        if mode == "live":
            provider = OllamaProvider(settings.ollama_url, settings.agent_model)
        else:
            provider = ScriptedProvider(step_delay=step_delay)
        self.provider = provider
        self.agent = Agent(self.firewall, provider, settings.agent_temperature, settings.max_agent_steps,
                           naive=naive_agent, contacts=db.contacts())
        if mode == "live":
            # Load qwen3 and prefill system prompt + tool schemas so the first turn skips
            # the cold load and ~550 tokens of prompt eval. The extractor stays lazy:
            # it only runs for side-effect requests (RAM is shared with qwen3).
            self.warmup_thread = threading.Thread(target=self.agent.warmup, daemon=True)
            self.warmup_thread.start()

    def chat(self, message: str, resolutions: dict[str, str] | None = None) -> str:
        if isinstance(self.provider, ScriptedProvider):
            self.provider.start(message)
        return self.agent.run(message, resolutions)
