"""[sidecar-ok: Phase 3b-α pure LLM env builder for the Strix run provider. Operator Phase 3a.1 scope ask — the runner's half of the LLM injection. Pairs with cli_map's `container_reachable_llm_url` validation (loopback refuse) by producing the env dict Strix actually reads. No stock env builder covers Strix's STRIX_LLM/LLM_API_BASE/LLM_API_KEY contract; this is the one place that contract is written.]

Strix container env dict builder.

Strix v1.7.1 reads its LLM config from three env vars:

  STRIX_LLM      — model identifier (e.g. "claude-fable-5-2",
                   "openai/gpt-4o", "openrouter/qwen/qwen3-coder-flash")
  LLM_API_BASE   — OpenAI-compatible endpoint base (optional for
                   providers Strix recognizes directly;
                   required for OpenAI_COMPATIBLE providers like
                   LM Studio / Ollama / AtomicChat)
  LLM_API_KEY    — API key for the endpoint; may be empty string
                   for local servers that don't require auth

Plus one optional:

  POSTMAN_API_KEY — set only when `strix_postman_api_key_ref` is
                    resolved on the config, for Postman collection
                    pulls.

This function is PURE. It takes a (resolved) AiConnection-shaped
dict + an optional Postman key and returns the env dict. It does
NOT read `os.environ` and does NOT resolve the AiConnection row —
the caller does that (Phase 3b-β's runner), because this module
must stay testable without a DB session.

Worker-portable contract (cross-check of cli_map's validation):
If the `base_url` is loopback-bound, `prepare_env` raises the same
`StrixConfigError` that cli_map would raise. Both ends enforce the
contract so the runner's call order (env → cli_map or cli_map → env)
doesn't matter.
"""

from __future__ import annotations

from dataclasses import dataclass

from shared.services.strix.cli_map import _assert_worker_portable_llm
from shared.services.strix.run_config import StrixConfigError


@dataclass(frozen=True, slots=True)
class ResolvedLlmConnection:
    """What the runner hands `prepare_env` after resolving the
    AiConnection row (with decrypted api_key).

    The dataclass exists so prepare_env has one input shape no
    matter whether the caller started from an AiConnection SQLModel,
    an operator-supplied dict, or a fixture. Keeps env.py testable
    without importing sqlmodel.
    """

    model: str
    base_url: str | None
    api_key: str


def prepare_env(
    connection: ResolvedLlmConnection,
    *,
    postman_api_key: str | None = None,
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build the env dict Strix's subprocess receives.

    Returns the dict — does NOT merge into `os.environ`. The runner
    passes this as `env=` to subprocess.Popen (combined with the
    minimal container-side env if running under docker).

    Raises `StrixConfigError(exit_code=2)` on:
      - Empty model.
      - Loopback base_url (worker-portable contract).

    `extra_env` lets the runner inject additional vars (e.g.
    `STRIX_CONFIG_DIR=/sandbox/.strix`) without re-building the
    dict; keys collide-on-purpose with explicit `STRIX_LLM` etc.
    being authoritative (extra_env is overlaid FIRST, then the
    authoritative keys overwrite).
    """
    if not connection.model or not connection.model.strip():
        raise StrixConfigError(
            "ResolvedLlmConnection.model is required and must be "
            "non-empty"
        )

    # Loopback refuse — cross-check with cli_map's worker-portable
    # validation. Either end refusing the call is fine; both ends
    # refusing means the contract is always enforced.
    if connection.base_url is not None:
        _assert_worker_portable_llm(connection.base_url)

    env: dict[str, str] = {}
    if extra_env:
        env.update(extra_env)

    env["STRIX_LLM"] = connection.model.strip()
    if connection.base_url:
        env["LLM_API_BASE"] = connection.base_url.strip()
    # api_key may legitimately be empty for a local server; we
    # still emit the key so Strix's env read is unambiguous.
    env["LLM_API_KEY"] = connection.api_key or ""

    if postman_api_key:
        env["POSTMAN_API_KEY"] = postman_api_key

    return env


__all__ = ["ResolvedLlmConnection", "prepare_env"]
