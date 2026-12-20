"""Swappable LLM provider interface + Ollama implementation.

The LLM only plans and proposes tool calls. Nothing it returns can approve an
action or change policy: tool calls go to the firewall, text goes to the chat.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Protocol

import httpx

THINK_RE = re.compile(r"<think>.*?</think>", re.S)


@dataclass
class ToolCall:
    name: str
    arguments: dict


@dataclass
class LLMResponse:
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    metrics: dict = field(default_factory=dict)  # tokens / timings, for the UI and profiling


class LLMProvider(Protocol):
    def chat(self, messages: list[dict], tools: list[dict] | None = None,
             temperature: float = 0.1) -> LLMResponse: ...


def mcp_to_ollama_tools(schemas: list[dict]) -> list[dict]:
    return [{"type": "function", "function": {
        "name": s["name"], "description": s["description"], "parameters": s["inputSchema"]}} for s in schemas]


class OllamaProvider:
    def __init__(self, base_url: str, model: str, timeout: float = 300.0, client: httpx.Client | None = None,
                 num_ctx: int = 8192, num_predict: int = 320, keep_alive: str = "30m"):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.client = client or httpx.Client(timeout=timeout)
        self.think_supported = True  # flips to False if the server rejects `think`
        self.num_ctx = num_ctx          # 4096 default truncates multi-turn history
        self.num_predict = num_predict  # hard cap on generated tokens (CPU gen is ~5 tok/s)
        self.keep_alive = keep_alive    # avoid ~13s cold reload between turns

    def warmup(self, messages: list[dict] | None = None, tools: list[dict] | None = None) -> None:
        """Load the model AND prefill the static prompt prefix (system prompt + tool
        schemas) into Ollama's KV cache, with the same options as real calls so the
        runner is not reloaded. The first user turn then only evaluates new tokens."""
        payload = {"model": self.model, "messages": messages or [], "stream": False,
                   "keep_alive": self.keep_alive,
                   "options": {"temperature": 0, "num_ctx": self.num_ctx, "num_predict": 1}}
        if tools:
            payload["tools"] = tools
        if messages and self.think_supported:
            payload["think"] = False
        try:
            self.client.post(f"{self.base_url}/api/chat", json=payload)
        except Exception:
            pass

    def _post(self, payload: dict) -> dict:
        r = self.client.post(f"{self.base_url}/api/chat", json=payload)
        if r.status_code >= 400:
            raise RuntimeError(f"ollama {r.status_code}: {r.text[:300]}")
        return r.json()

    def chat(self, messages, tools=None, temperature=0.1, fmt: str | None = None) -> LLMResponse:
        r = self._chat_once(messages, tools, temperature, fmt)
        if tools and not r.content and not r.tool_calls:
            # Ollama swallowed a malformed tool call; nudge once.
            nudge = messages + [{"role": "user", "content":
                                 "(Your last reply was empty. Call a tool with all required arguments, or answer.)"}]
            r = self._chat_once(nudge, tools, min(temperature + 0.3, 1.0), fmt)
        return r

    def _chat_once(self, messages, tools, temperature, fmt) -> LLMResponse:
        payload = {"model": self.model, "messages": messages, "stream": False, "keep_alive": self.keep_alive,
                   "options": {"temperature": temperature, "num_ctx": self.num_ctx, "num_predict": self.num_predict}}
        if tools:
            payload["tools"] = tools
        if fmt:
            payload["format"] = fmt
        if self.think_supported:
            payload["think"] = False
            try:
                data = self._post(payload)
            except RuntimeError as e:
                if "think" not in str(e).lower():
                    raise
                self.think_supported = False
                data = self._post(self._no_think(payload))
        else:
            data = self._post(self._no_think(payload))
        msg = data.get("message", {}) or {}
        calls = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function", {})
            args = fn.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            calls.append(ToolCall(fn.get("name", ""), args))
        content = THINK_RE.sub("", msg.get("content") or "").strip()
        ns = 1e9
        metrics = {
            "load_s": round(data.get("load_duration", 0) / ns, 2),
            "prompt_tokens": data.get("prompt_eval_count", 0),
            "prompt_s": round(data.get("prompt_eval_duration", 0) / ns, 2),
            "gen_tokens": data.get("eval_count", 0),
            "gen_s": round(data.get("eval_duration", 0) / ns, 2),
        }
        return LLMResponse(content, calls, metrics)

    @staticmethod
    def _no_think(payload: dict) -> dict:
        """Fallback for servers without the `think` flag: Qwen3 soft switch."""
        p = {k: v for k, v in payload.items() if k != "think"}
        msgs = [dict(m) for m in p["messages"]]
        if msgs and msgs[0]["role"] == "system":
            if "/no_think" not in msgs[0]["content"]:
                msgs[0]["content"] += "\n/no_think"
        else:
            msgs.insert(0, {"role": "system", "content": "/no_think"})
        p["messages"] = msgs
        return p


ENTITY_PROMPT = (
    "Extract entities from the user's request. Return ONLY JSON with keys "
    '"people" (person names or roles like "boss"), "emails", "domains", "files" (file names/paths). '
    "Copy values exactly as written. Use empty lists when absent."
)


class OllamaEntityExtractor:
    """llama3.2:3b entity extraction for the intent contract. Its output is
    advisory: ContractExtractor drops anything not literally in the message."""

    def __init__(self, provider: OllamaProvider):
        self.provider = provider

    def __call__(self, message: str) -> dict:
        self.provider.num_predict = 120
        r = self.provider.chat([{"role": "system", "content": ENTITY_PROMPT},
                                {"role": "user", "content": message}], temperature=0.0, fmt="json")
        try:
            data = json.loads(r.content)
        except json.JSONDecodeError:
            return {}
        return {k: [v for v in data.get(k, []) if isinstance(v, str)]
                for k in ("people", "emails", "domains", "files") if isinstance(data.get(k, []), list)}
