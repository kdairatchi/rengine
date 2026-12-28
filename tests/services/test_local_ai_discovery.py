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
            self.assertEqual(
                [m.id for m in result.models], ["qwen3-coder", "llama-3.1"]
            )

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
            self.assertEqual([m.id for m in result.models], ["codellama"])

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


class ParseModels(unittest.TestCase):
    """Ticket 46 — model metadata parsing (the little stuff).

    Local servers vary a lot in shape — these cover the three big
    ones we care about plus the lowest-common-denominator string list.
    """

    def test_openai_shape_minimal(self):
        out = ld._parse_models({"data": [{"id": "qwen3-coder"}]})
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].id, "qwen3-coder")
        self.assertIsNone(out[0].parameter_size)

    def test_lmstudio_shape_with_loaded(self):
        out = ld._parse_models({
            "data": [
                {"id": "qwen", "state": "loaded"},
                {"id": "codellama", "state": "not-loaded"},
            ]
        })
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0].loaded, True)
        self.assertEqual(out[1].loaded, False)

    def test_ollama_shape_with_sizing(self):
        out = ld._parse_models({
            "models": [{
                "name": "codellama:7b",
                "size": 3800000000,
                "details": {"parameter_size": "7B"},
                "model_info": {"context_length": 16384},
            }]
        })
        self.assertEqual(len(out), 1)
        m = out[0]
        self.assertEqual(m.id, "codellama:7b")
        self.assertEqual(m.parameter_size, "7B")
        self.assertEqual(m.size_bytes, 3800000000)
        self.assertEqual(m.context_length, 16384)

    def test_string_list_fallback(self):
        out = ld._parse_models({"data": ["model-a", "model-b"]})
        self.assertEqual([m.id for m in out], ["model-a", "model-b"])

    def test_cap_at_50(self):
        out = ld._parse_models({"data": [{"id": f"m{i}"} for i in range(100)]})
        self.assertEqual(len(out), 50)

    def test_bad_entries_skipped(self):
        out = ld._parse_models({"data": [
            {"id": "ok"}, 123, None, {"name": "x"}, {},
        ]})
        self.assertEqual([m.id for m in out], ["ok", "x"])


class Latency(unittest.TestCase):

    def _run(self, coro):
        return asyncio.new_event_loop().run_until_complete(coro)

    def test_latency_ms_populated_on_success(self):
        async def t():
            client = MagicMock()
            resp = MagicMock()
            resp.status_code = 200
            resp.headers = httpx.Headers()
            resp.json = lambda: {"data": [{"id": "x"}]}
            client.get = AsyncMock(return_value=resp)
            result = await ld._probe_one(client, "http://host:1234/v1")
            self.assertIsNotNone(result.latency_ms)
            self.assertGreaterEqual(result.latency_ms, 0)

        self._run(t())


class TestModel(unittest.TestCase):
    """Live chat/completions ping — catches the LM Studio
    'listed but not loaded' trap."""

    def _run(self, coro):
        return asyncio.new_event_loop().run_until_complete(coro)

    def test_success_populates_reply(self):
        async def t():
            with patch(
                "shared.services.ai.local_discovery.httpx.AsyncClient"
            ) as mock_client_cls:
                mock_client = MagicMock()
                resp = MagicMock()
                resp.status_code = 200
                resp.json = lambda: {
                    "choices": [{"message": {"content": "pong"}}]
                }
                mock_client.post = AsyncMock(return_value=resp)
                mock_client_cls.return_value.__aenter__.return_value = mock_client
                r = await ld.test_model("http://x:1234/v1", "qwen")
                self.assertTrue(r.ok)
                self.assertEqual(r.reply, "pong")

        self._run(t())

    def test_404_populates_error_message_from_body(self):
        async def t():
            with patch(
                "shared.services.ai.local_discovery.httpx.AsyncClient"
            ) as mock_client_cls:
                mock_client = MagicMock()
                resp = MagicMock()
                resp.status_code = 404
                resp.json = lambda: {
                    "error": {"message": "model not loaded"}
                }
                resp.text = ""
                mock_client.post = AsyncMock(return_value=resp)
                mock_client_cls.return_value.__aenter__.return_value = mock_client
                r = await ld.test_model("http://x:1234/v1", "ghost-model")
                self.assertFalse(r.ok)
                self.assertIn("404", r.error)
                self.assertIn("model not loaded", r.error)

        self._run(t())

    def test_read_timeout_hints_at_not_loaded(self):
        async def t():
            with patch(
                "shared.services.ai.local_discovery.httpx.AsyncClient"
            ) as mock_client_cls:
                mock_client = MagicMock()
                mock_client.post = AsyncMock(
                    side_effect=httpx.ReadTimeout("slow")
                )
                mock_client_cls.return_value.__aenter__.return_value = mock_client
                r = await ld.test_model("http://x:1234/v1", "big")
                self.assertFalse(r.ok)
                self.assertIn("not be loaded", r.error)

        self._run(t())

    def test_no_choices_is_failure(self):
        async def t():
            with patch(
                "shared.services.ai.local_discovery.httpx.AsyncClient"
            ) as mock_client_cls:
                mock_client = MagicMock()
                resp = MagicMock()
                resp.status_code = 200
                resp.json = lambda: {"choices": []}
                mock_client.post = AsyncMock(return_value=resp)
                mock_client_cls.return_value.__aenter__.return_value = mock_client
                r = await ld.test_model("http://x:1234/v1", "quiet")
                self.assertFalse(r.ok)
                self.assertIn("no choices", r.error)

        self._run(t())

    def test_api_key_forwarded_as_bearer(self):
        """Operator-supplied token must reach the server as Bearer."""
        async def t():
            captured = {}

            async def fake_post(url, **kw):
                captured["headers"] = kw.get("headers") or {}
                resp = MagicMock()
                resp.status_code = 200
                resp.json = lambda: {
                    "choices": [{"message": {"content": "pong"}}]
                }
                return resp

            with patch(
                "shared.services.ai.local_discovery.httpx.AsyncClient"
            ) as mock_client_cls:
                mock_client = MagicMock()
                mock_client.post = fake_post
                mock_client_cls.return_value.__aenter__.return_value = mock_client
                await ld.test_model(
                    "http://x:1234/v1", "qwen", api_key="sk-live-abc"
                )
                self.assertEqual(
                    captured["headers"]["Authorization"], "Bearer sk-live-abc"
                )

        self._run(t())

    def test_api_key_absent_falls_back_to_local_placeholder(self):
        """No token still sends the Bearer shape so auth-aware proxies
        in front of a local server don't 401."""
        async def t():
            captured = {}

            async def fake_post(url, **kw):
                captured["headers"] = kw.get("headers") or {}
                resp = MagicMock()
                resp.status_code = 200
                resp.json = lambda: {
                    "choices": [{"message": {"content": "pong"}}]
                }
                return resp

            with patch(
                "shared.services.ai.local_discovery.httpx.AsyncClient"
            ) as mock_client_cls:
                mock_client = MagicMock()
                mock_client.post = fake_post
                mock_client_cls.return_value.__aenter__.return_value = mock_client
                await ld.test_model("http://x:1234/v1", "qwen")
                self.assertEqual(
                    captured["headers"]["Authorization"], "Bearer local"
                )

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

    def test_probe_custom_forwards_api_key_as_bearer(self):
        """A remote /v1/models that gates on bearer still probes."""
        async def t():
            captured = {}

            async def fake_get(url, **kw):
                captured["headers"] = kw.get("headers") or {}
                resp = MagicMock()
                resp.status_code = 200
                resp.headers = {}
                resp.json = lambda: {"data": [{"id": "m1"}]}
                return resp

            with patch(
                "shared.services.ai.local_discovery.httpx.AsyncClient"
            ) as mock_client_cls:
                mock_client = MagicMock()
                mock_client.get = fake_get
                mock_client_cls.return_value.__aenter__.return_value = mock_client
                result = await ld.probe_custom(
                    "https://remote-ai/v1", api_key="sk-remote-xyz"
                )
                self.assertEqual(
                    captured["headers"].get("Authorization"),
                    "Bearer sk-remote-xyz",
                )
                self.assertIsNone(result.error)
                self.assertEqual([m.id for m in result.models], ["m1"])

        self._run(t())

    def test_probe_custom_sends_no_auth_header_when_no_token(self):
        """Truly-local probe stays header-free so no auth-aware
        wrapper rejects a bearer we never meant."""
        async def t():
            captured = {}

            async def fake_get(url, **kw):
                captured["headers"] = kw.get("headers") or {}
                resp = MagicMock()
                resp.status_code = 200
                resp.headers = {}
                resp.json = lambda: {"data": []}
                return resp

            with patch(
                "shared.services.ai.local_discovery.httpx.AsyncClient"
            ) as mock_client_cls:
                mock_client = MagicMock()
                mock_client.get = fake_get
                mock_client_cls.return_value.__aenter__.return_value = mock_client
                await ld.probe_custom("http://127.0.0.1:1234/v1")
                self.assertNotIn("Authorization", captured["headers"])

        self._run(t())


if __name__ == "__main__":
    unittest.main()
