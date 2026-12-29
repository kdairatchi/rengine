"""Ticket 32 — reNgine Browser Extension (MV3).

Operator-driven capture from Chrome/Firefox. Two supported clients:

1. **The ars0n framework MV3 extension** (vendor/ars0n/extension/) —
   the recommended client. The fork exposes a path-compatible shim
   at /api/v1/ars0n-ext that maps the ars0n endpoint set onto this
   connector's native intake. Operator installs the ars0n ext, sets
   its apiBase to `<fork>/api/v1/ars0n-ext`, and the ext's
   manual-crawl + auth-recording pipelines flow into
   ConnectorCandidate rows and ScanContext.auth sealed credentials.

2. **A native MV3 build** (not yet shipped) that would speak the
   fork's /api/v1/connectors/{ingest,scope,findings} directly.

Either way the plumbing on the fork side is this one connector.
"""

from __future__ import annotations

from connectors.base import ProxyConnector, SetupStep
from shared.definitions.connectors import ConnectorKind, SetupControl


class BrowserExtensionConnector(ProxyConnector):
    kind = ConnectorKind.BROWSER_EXTENSION.value
    title = "Browser Extension"
    short_title = "Extension"
    # The build script zips extension/ → binaries/rengine-browser-ext-<version>.zip
    client_pattern = "rengine-browser-ext-*.zip"

    def setup(self) -> list[SetupStep]:
        return [
            SetupStep(
                title="Install the ars0n framework extension",
                detail=(
                    "Chrome/Chromium MV3. Clone the ars0n framework and "
                    "load vendor/ars0n/extension/ unpacked via "
                    "chrome://extensions. (A native reNgine build is "
                    "planned; today the recommended client is the ars0n "
                    "ext, which this fork speaks path-compatibly.)"
                ),
                control=SetupControl.DOWNLOAD.value,
            ),
            SetupStep(
                title="Point the extension at this instance",
                detail=(
                    "Open the extension popup. Set the framework URL to "
                    "<this instance>/api/v1/ars0n-ext — do NOT drop the "
                    "/ars0n-ext suffix. Paste this connector's token into "
                    "the Authorization header field."
                ),
                control=SetupControl.CREDENTIALS.value,
            ),
            SetupStep(
                title="Pick the target you're browsing",
                detail=(
                    "In the popup, set scopeTargetId to this target's "
                    "UUID (visible in the target detail URL). Scope "
                    "streams live from the fork — only in-scope requests "
                    "are captured."
                ),
            ),
            SetupStep(
                title="Browse, and optionally record a login",
                detail=(
                    "Manual crawl: browse normally; in-scope requests "
                    "stream to ConnectorCandidate rows and promote to "
                    "Endpoints once this target has a covering scan. "
                    "Auth recording: open the popup's 'record auth flow' "
                    "section before logging in; on stop, the captured "
                    "cookies/bearer land in this connector's bound "
                    "ScanContext.auth sealed column, so launched scans "
                    "speak the recorded session."
                ),
            ),
        ]
