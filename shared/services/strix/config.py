"""Strix --config JSON generator keyed off the fork's AiConnection.

The one-connection rule: whatever LLM the rest of reNgine is using,
Strix uses the same. Change the key once, Strix follows. No parallel
env var for operators to forget about.

Strix is LiteLLM-backed (confirmed by its config-validation path:
`--config` requires an `env` object; LiteLLM reads STRIX_LLM / LLM_API_KEY /
OPENAI_API_BASE from env). This module turns an AiConnection row
dataclass into the JSON shape Strix wants.
"""

from __future__ import annotations

from dataclasses import dataclass

from shared.enums.instance import AIProvider

_LITELLM_PREFIX = {
    AIProvider.OPENAI.value: "openai",
    AIProvider.ANTHROPIC.value: "anthropic",
    AIProvider.GOOGLE.value: "vertex_ai",
    AIProvider.OPENAI_COMPATIBLE.value: "openai",
}


class MissingStrixCredentials(ValueError):
    """Raised when the AiConnection is missing fields Strix needs."""


@dataclass(frozen=True, slots=True)
class StrixConnection:
    """The slice of AiConnection fields Strix cares about.

    Decoupled from `shared.models.ai_connection.AiConnection` so this
    module stays importable from test bootstraps that only stub the
    enum. The service layer that calls `strix_config_for` is the one
    that reads the row and decrypts the key.
    """

    provider: str
    model: str
    api_key: str
    base_url: str | None = None


def strix_llm_for(connection: StrixConnection) -> str:
    """Return the `STRIX_LLM` string LiteLLM expects, e.g.
    `anthropic/claude-sonnet-4-6` or `openai/gpt-4o`."""
    prefix = _LITELLM_PREFIX.get(connection.provider)
    if prefix is None:
        raise MissingStrixCredentials(
            f"unsupported Strix provider: {connection.provider!r}"
        )
    if not connection.model:
        raise MissingStrixCredentials("AiConnection has no model set")
    return f"{prefix}/{connection.model}"


def strix_config_for(connection: StrixConnection) -> dict:
    """Return the full JSON Strix's `--config` wants.

    Shape: `{"env": {"STRIX_LLM": "...", "LLM_API_KEY": "...", ...}}`.
    OpenAI-compatible providers also set `OPENAI_API_BASE` so LiteLLM
    routes through the operator's local gateway / proxy.
    """
    if not connection.api_key:
        raise MissingStrixCredentials("AiConnection api_key is empty")
    env = {
        "STRIX_LLM": strix_llm_for(connection),
        "LLM_API_KEY": connection.api_key,
    }
    if (
        connection.provider == AIProvider.OPENAI_COMPATIBLE.value
        and connection.base_url
    ):
        env["OPENAI_API_BASE"] = connection.base_url
    return {"env": env}
