"""Pure-function parser + kind-mapping for the keyhound subprocess wrapper.

[sidecar-ok: parser module per the stock tools/<name>/parser.py pattern
(see tools/npm_audit/parser.py). Keeps subprocess-coupled client code
separate so host-side unit tests can import parse helpers without the
subprocess/asyncio stack.]

keyhound v2.0.0 (hahwul/keyhound) emits its validate-command JSON as the
trailing lines of the terminal output after an ASCII banner. The tool
has 183 patterns and 169 live validators. This module:

- maps our `Secret.kind` taxonomy to the keyhound pattern-type id its
  `validate` subcommand accepts;
- extracts the trailing JSON object from stdout even though keyhound
  prints an ASCII banner before it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field


# Our Secret.kind values (as populated by secret_mining) → the exact
# pattern-type id keyhound expects after `validate`. None = we do not
# attempt to validate this kind (it is not a credential, or it has no
# live validator). Add new rows here as secret_mining grows kinds.
KIND_TO_KEYHOUND: dict[str, str | None] = {
    "google_api_key": "google_api",
    "google_oauth_client_id": None,  # ID, not a credential — public by design
    "google_oauth_client_secret": "google_oauth",
    "aws_access_key_id": "aws_access_key",
    "aws_secret_access_key": "aws_secret",
    "aws_session_token": "aws_session",
    "gcp_service_account": "gcp_sa",
    "azure_storage_key": "azure_storage",
    "azure_client_secret": "azure_client_sec",
    "stripe_live_secret": "stripe",
    "stripe_restricted": "stripe",
    "stripe_test_key": "stripe",
    "stripe_publishable_key": "stripe_pub",
    "github_token": "github",
    "gitlab_token": "gitlab",
    "slack_token": "slack",
    "slack_webhook": "slack_webhook",
    "discord_token": "discord_user",
    "discord_bot_token": "discord_bot",
    "discord_webhook": "discord_webhook",
    "anthropic_api_key": "anthropic",
    "openai_api_key": "openai",
    "cohere_api_key": "cohere",
    "huggingface_token": "huggingface",
    "cloudflare_api_token": "cloudflare",
    "digitalocean_pat": "do_pat",
    "heroku_api_key": "heroku",
    "sendgrid_api_key": "sendgrid",
    "twilio_api_key": "twilio",
    "mailgun_api_key": "mailgun",
    "sentry_dsn": "sentry",
    "mapbox_public_token": "mapbox",
    "mapbox_secret_token": "mapbox",
    "notion_token": "notion",
    "linear_api_key": "linear",
    "figma_pat": "figma",
    "jira_token": "jira",
    "datadog_api_key": "datadog",
    "intercom_token": "intercom",
    "clerk_secret": "clerk",
    "firebase_key": "firebase",
    "algolia_key": "algolia",
    "bitbucket_token": "bitbucket",
    "circleci_token": "circleci",
    "auth0_token": "auth0",
    # explicitly not keyhound territory — dispatcher routes these
    # elsewhere (jwt → jwt-hack) or skips them (email, non-credential ids)
    "jwt": None,
    "email": None,
}


@dataclass
class ValidateResult:
    """keyhound validate JSON payload, normalized."""

    valid: bool
    details: str = ""
    capabilities: list[str] = field(default_factory=list)
    impact: str = ""
    raw_stdout: str = ""


def keyhound_type_for(kind: str) -> str | None:
    """Our Secret.kind → the keyhound validate-type id, or None if we can't."""
    return KIND_TO_KEYHOUND.get(kind)


def parse_validate_json(stdout: str) -> ValidateResult | None:
    """Extract the trailing JSON object from `keyhound validate --format json`.

    keyhound prints an ASCII banner before the payload. We scan from
    the end backward for a balanced `{…}` and json-decode it. Returns
    None if the stdout has no JSON object (crash, zero bytes, …).
    """
    if not stdout:
        return None

    # Walk back over the text to find the last top-level `{…}` block.
    end = stdout.rfind("}")
    if end == -1:
        return None
    depth = 0
    start = -1
    for i in range(end, -1, -1):
        ch = stdout[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            depth -= 1
            if depth == 0:
                start = i
                break
    if start == -1:
        return None

    try:
        obj = json.loads(stdout[start : end + 1])
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    return ValidateResult(
        valid=bool(obj.get("valid")),
        details=str(obj.get("details") or ""),
        capabilities=[str(c) for c in (obj.get("capabilities") or []) if c],
        impact=str(obj.get("impact") or ""),
        raw_stdout=stdout,
    )
