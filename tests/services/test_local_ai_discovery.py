"""Ticket 46 — local AI discovery.

Covers:
- candidates_from_env parsing (empty → defaults, custom list, trim,
  dedup, 16-cap)
- server_hint by port
- probe success (OpenAI-shape response, Ollama-shape response)
- probe failures (timeout, non-JSON, HTTP error)
"""

from __future__ import annotations

import asyncio
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import httpx

from tests.services._fixtures import _HERE, _load

_load(
    "shared.services.ai.local_discovery",
    _HERE / "shared/services/ai/local_discovery.py",
)

import sys  # noqa: E402

ld = sys.modules["shared.services.ai.local_discovery"]


class Candidates(unittest.TestCase):

    def test_empty_env_returns_defaults(self):
        got = ld.candidates_from_env({})
        self.assertEqual(got, list(ld.DEFAULT_CANDIDATES))

    def test_env_overrides_defaults(self):
        got = ld.candidates_from_env(
            {"LOCAL_AI_ENDPOINTS": "http://a:1/v1,http://b:2/v1"}
        )
        self.assertEqual(got, ["http://a:1/v1", "http://b:2/v1"])

    def test_env_trims_and_dedups(self):
        got = ld.candidates_from_env(
            {"LOCAL_AI_ENDPOINTS": "  http://x:1/v1 , http://x:1/v1 "}
        )
        self.assertEqual(got, ["http://x:1/v1"])

    def test_env_strips_trailing_slash(self):
        got = ld.candidates_from_env(
            {"LOCAL_AI_ENDPOINTS": "http://x:1/v1/"}
        )
        self.assertEqual(got, ["http://x:1/v1"])

    def test_cap_at_16(self):
        urls = ",".join(f"http://host:{i}/v1" for i in range(30))
        got = ld.candidates_from_env({"LOCAL_AI_ENDPOINTS": urls})
        self.assertEqual(len(got), 16)


class ServerHint(unittest.TestCase):

    def test_hint_from_lmstudio_port(self):
        self.assertEqual(
            ld._server_hint("http://x:1234/v1", httpx.Headers()),
            "LM Studio",
        )

    def test_hint_from_ollama_port(self):
        self.assertEqual(
            ld._server_hint("http://x:11434/v1", httpx.Headers()),
            "Ollama",
        )

    def test_hint_from_llamacpp_port(self):
        self.assertEqual(
            ld._server_hint("http://x:8080/v1", httpx.Headers()),
            "llama.cpp",
        )

    def test_hint_from_server_header(self):
        self.assertEqual(
            ld._server_hint(
                "http://x:9999/v1", httpx.Headers({"server": "ollama/0.1"})
            ),
            "Ollama",
        )

    def test_hint_unknown(self):
        self.assertEqual(
            ld._server_hint("http://x:9999/v1", httpx.Headers()),
            "Unknown",
        )


class Probe(unittest.TestCase):

    def _run(self, coro):
        return asyncio.new_event_loop().run_until_complete(coro)

    def test_probe_openai_shape(self):
        async def t():
            client = MagicMock()
            resp = MagicMock()
            resp.status_code = 200
            resp.headers = httpx.Headers()
            resp.json = lambda: {
                "data": [{"id": "qwen3-coder"}, {"id": "llama-3.1"}]
            }
            client.get = AsyncMock(return_value=resp)
            result = await ld._probe_one(client, "http://host:1234/v1")
            self.assertIsNotNone(result)
            self.assertEqual(result.base_url, "http://host:1234/v1")
            self.assertEqual(result.server_hint, "LM Studio")
            self.assertEqual(result.models, ["qwen3-coder", "llama-3.1"])

        self._run(t())

    def test_probe_ollama_shape(self):
        async def t():
            client = MagicMock()
            resp = MagicMock()
            resp.status_code = 200
            resp.headers = httpx.Headers()
            resp.json = lambda: {"models": [{"name": "codellama"}]}
            client.get = AsyncMock(return_value=resp)
            result = await ld._probe_one(client, "http://host:11434/v1")
            self.assertIsNotNone(result)
            self.assertEqual(result.models, ["codellama"])

        self._run(t())

    def test_probe_cap_at_50_models(self):
        async def t():
            client = MagicMock()
            resp = MagicMock()
            resp.status_code = 200
            resp.headers = httpx.Headers()
            resp.json = lambda: {
                "data": [{"id": f"m{i}"} for i in range(100)]
            }
            client.get = AsyncMock(return_value=resp)
            result = await ld._probe_one(client, "http://x:1234/v1")
            self.assertEqual(len(result.models), 50)

        self._run(t())

    def test_probe_connect_error_returns_none(self):
        async def t():
            client = MagicMock()
            client.get = AsyncMock(
                side_effect=httpx.ConnectError("no route")
            )
            result = await ld._probe_one(client, "http://nope:9/v1")
            self.assertIsNone(result)

        self._run(t())

    def test_probe_http_error_returns_none(self):
        async def t():
            client = MagicMock()
            resp = MagicMock()
            resp.status_code = 500
            client.get = AsyncMock(return_value=resp)
            result = await ld._probe_one(client, "http://host:1234/v1")
            self.assertIsNone(result)

        self._run(t())

    def test_probe_non_json_returns_none(self):
        async def t():
            client = MagicMock()
            resp = MagicMock()
            resp.status_code = 200
            resp.json = MagicMock(side_effect=ValueError("not json"))
            client.get = AsyncMock(return_value=resp)
            result = await ld._probe_one(client, "http://host:1234/v1")
            self.assertIsNone(result)

        self._run(t())


class ProbeCustom(unittest.TestCase):
    """probe_custom returns a LocalEndpoint for every call — success
    OR failure — so the UI can surface the reason to the operator."""

    def _run(self, coro):
        return asyncio.new_event_loop().run_until_complete(coro)

    def test_probe_custom_connect_error_populates_error(self):
        async def t():
            with patch(
                "shared.services.ai.local_discovery.httpx.AsyncClient"
            ) as mock_client_cls:
                mock_client = MagicMock()
                mock_client.get = AsyncMock(
                    side_effect=httpx.ConnectError("boom")
                )
                mock_client_cls.return_value.__aenter__.return_value = (
                    mock_client
                )
                result = await ld.probe_custom("http://nope:9/v1")
                self.assertEqual(result.base_url, "http://nope:9/v1")
                self.assertIsNotNone(result.error)
                self.assertIn("no connection", result.error)

        self._run(t())


if __name__ == "__main__":
    unittest.main()
