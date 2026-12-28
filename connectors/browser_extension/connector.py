"""Ticket 32 — reNgine Browser Extension (MV3).

Operator-driven capture from Chrome/Firefox:
- Pairs with a reNgine instance (URL + bearer token).
- Pulls scope from /connectors/scope live, filters requests client-side.
- Streams in-scope requests through /connectors/ingest with dedup.
- Shows a finding overlay for the current page.

The extension itself ships under extension/ in the repo. A build
script zips it into binaries/ for /connectors/client/browser_extension.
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
                title="Download the extension",
                detail=(
                    "Manifest V3 Chrome and Firefox. Unzip; "
                    "chrome://extensions → Load unpacked."
                ),
                control=SetupControl.DOWNLOAD.value,
            ),
            SetupStep(
                title="Pair with this instance",
                detail=(
                    "Click the reNgine icon in the toolbar. Paste "
                    "this instance's URL and the token. Press Save."
                ),
                control=SetupControl.CREDENTIALS.value,
            ),
            SetupStep(
                title="Pick the target you're browsing",
                detail=(
                    "Under Working on, select the target. Scope streams "
                    "live from reNgine — only matching requests are "
                    "captured. The icon badge shows pending → sent."
                ),
            ),
            SetupStep(
                title="Browse normally",
                detail=(
                    "In-scope requests stream to reNgine as they happen. "
                    "An overlay in the top-right of each page shows what "
                    "reNgine already knows about this URL (findings, "
                    "CVEs, triage state)."
                ),
            ),
        ]
