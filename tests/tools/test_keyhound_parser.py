"""Unit tests for tools.keyhound.parser."""

from __future__ import annotations

import unittest

from tools.keyhound.parser import (
    KIND_TO_KEYHOUND,
    ValidateResult,
    keyhound_type_for,
    parse_validate_json,
)


REAL_BANNER = """
    ╦╔═╔═╗╦ ╦╦ ╦╔═╗╦ ╦╔╗╔╔╦╗
    ╠╩╗║╣ ╚╦╝╠═╣║ ║║ ║║║║ ║║
    ╩ ╩╚═╝ ╩ ╩ ╩╚═╝╚═╝╝╚╝═╩╝
        multi-surface secret hunter · bugbounty & redteam · v2.0.0

╭─────────────────────────────────────────────────────────────────────╮
│   patterns: 183   validators: 169   recon tools: 17/18   workers: 6 │
╰─────────────────────────────────────────────────────────────────────╯

  validating github …
  ✖ invalid
"""


class ParseValidateJson(unittest.TestCase):
    def test_invalid_key_shape(self):
        stdout = REAL_BANNER + """
  {
    "valid": false,
    "details": "status=401",
    "capabilities": [],
    "impact": ""
  }
"""
        out = parse_validate_json(stdout)
        self.assertIsNotNone(out)
        assert out is not None  # mypy nudge
        self.assertFalse(out.valid)
        self.assertEqual(out.details, "status=401")
        self.assertEqual(out.capabilities, [])

    def test_valid_key_with_capabilities(self):
        stdout = REAL_BANNER + """
  {
    "valid": true,
    "details": "org=acme",
    "capabilities": ["text", "image", "tts"],
    "impact": "~$120/mo at observed quota"
  }
"""
        out = parse_validate_json(stdout)
        assert out is not None
        self.assertTrue(out.valid)
        self.assertEqual(out.capabilities, ["text", "image", "tts"])
        self.assertIn("org=acme", out.details)

    def test_handles_trailing_newlines_and_prose(self):
        stdout = """
  validating stripe …
  ✓ valid
  {"valid": true, "details": "live", "capabilities": ["payments"], "impact": ""}
  (extra footer the tool might print later)
"""
        out = parse_validate_json(stdout)
        assert out is not None
        self.assertTrue(out.valid)
        self.assertEqual(out.capabilities, ["payments"])

    def test_empty_stdout_returns_none(self):
        self.assertIsNone(parse_validate_json(""))
        self.assertIsNone(parse_validate_json("   \n\n"))

    def test_no_json_returns_none(self):
        self.assertIsNone(parse_validate_json(REAL_BANNER + "\n  (no payload)"))

    def test_malformed_json_returns_none(self):
        stdout = REAL_BANNER + "\n{not valid json"
        self.assertIsNone(parse_validate_json(stdout))

    def test_non_dict_json_returns_none(self):
        stdout = REAL_BANNER + "\n[1,2,3]"
        self.assertIsNone(parse_validate_json(stdout))

    def test_unexpected_fields_ignored_safely(self):
        stdout = REAL_BANNER + """
  {"valid": true, "details": null, "capabilities": null,
   "impact": null, "extra": "ignored"}
"""
        out = parse_validate_json(stdout)
        assert out is not None
        self.assertTrue(out.valid)
        self.assertEqual(out.details, "")
        self.assertEqual(out.capabilities, [])


class KindMap(unittest.TestCase):
    def test_google_api_maps_to_google_api(self):
        self.assertEqual(keyhound_type_for("google_api_key"), "google_api")

    def test_stripe_publishable_maps_to_pub(self):
        self.assertEqual(
            keyhound_type_for("stripe_publishable_key"), "stripe_pub"
        )

    def test_stripe_live_secret_maps_to_stripe(self):
        self.assertEqual(keyhound_type_for("stripe_live_secret"), "stripe")

    def test_jwt_is_explicitly_unmapped(self):
        # jwt is validated via jwt-hack, not keyhound. None means "not us."
        self.assertIsNone(keyhound_type_for("jwt"))

    def test_email_is_unmapped(self):
        # Email addresses are not credentials.
        self.assertIsNone(keyhound_type_for("email"))

    def test_google_oauth_client_id_unmapped(self):
        # client_id is public by design; client_secret is the credential.
        self.assertIsNone(keyhound_type_for("google_oauth_client_id"))
        self.assertEqual(
            keyhound_type_for("google_oauth_client_secret"), "google_oauth"
        )

    def test_unknown_kind_returns_none(self):
        self.assertIsNone(keyhound_type_for("totally_unknown_kind_xyz"))

    def test_map_only_points_at_declared_keyhound_types(self):
        """All non-None values here must be the exact pattern-id keyhound
        accepts after `validate`. If keyhound renames one, this test
        catches it at next upgrade rather than at runtime."""
        # The mapping keeps the set small — hard-code the known-good
        # keyhound type names we depend on; a typo blows up here.
        known_good = {
            "google_api",
            "google_oauth",
            "aws_access_key",
            "aws_secret",
            "aws_session",
            "gcp_sa",
            "azure_storage",
            "azure_client_sec",
            "stripe",
            "stripe_pub",
            "github",
            "gitlab",
            "slack",
            "slack_webhook",
            "discord_user",
            "discord_bot",
            "discord_webhook",
            "anthropic",
            "openai",
            "cohere",
            "huggingface",
            "cloudflare",
            "do_pat",
            "heroku",
            "sendgrid",
            "twilio",
            "mailgun",
            "sentry",
            "mapbox",
            "notion",
            "linear",
            "figma",
            "jira",
            "datadog",
            "intercom",
            "clerk",
            "firebase",
            "algolia",
            "bitbucket",
            "circleci",
            "auth0",
        }
        mapped = {v for v in KIND_TO_KEYHOUND.values() if v is not None}
        self.assertTrue(
            mapped.issubset(known_good),
            f"Unknown keyhound type names: {mapped - known_good}",
        )


if __name__ == "__main__":
    unittest.main()
