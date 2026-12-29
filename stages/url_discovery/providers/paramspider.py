# [sidecar-ok: stock url_discovery/providers/<name>.py pattern per FORK_MAP.md]
"""paramspider URL provider.

Passive mining of wayback archives for URLs that carry `?key=value`
query parameters — the primary surface for reflected-XSS, SQLi and SSRF
discovery. Lands under the existing EndpointSource.PARAM_MINING bucket
rather than inventing a new source, since the stock enum already covers
"parameter the endpoint accepts" semantics.

Twin to ArchiveProvider (urlfinder): same MAX_ARCHIVE_DOMAINS cap, same
MAX_URLS cap, same per-domain iteration. We dedupe within the provider
but trust the scope filter and inventory writer downstream for
cross-provider dedupe.
"""

from __future__ import annotations

from shared.definitions.endpoints import EndpointSource
from shared.definitions.vulnerabilities import CoverageStatus
from shared.services.endpoint_inventory import EndpointObservation
from stages.url_discovery.config import MAX_ARCHIVE_DOMAINS, MAX_URLS
from stages.url_discovery.providers.base import ProviderResult, UrlProvider
from tools.paramspider.client import ParamspiderClient, ParamspiderError


class ParamspiderProvider(UrlProvider):
    """Wayback-archived URLs that carry query parameters."""

    source = EndpointSource.PARAM_MINING.value
    tool = "paramspider"
    binary = "paramspider"
    touches_target = False
    needs_hosts = False

    def discover(self, result: ProviderResult) -> None:
        domains = self.ctx.apex_domains[:MAX_ARCHIVE_DOMAINS]
        if not domains:
            return
        try:
            client = ParamspiderClient(
                proxy_url=self.ctx.net.proxy_url,
                recorder=self.ctx.recorder,
                extra_args=self.extra_args,
            )
        except ParamspiderError as e:
            raise RuntimeError(str(e)) from e

        found = 0
        seen: set[str] = set()
        observations: list[EndpointObservation] = []
        cap = MAX_URLS
        scanned = 0

        for domain in domains:
            if self.aborted():
                result.capped = True
                result.cap_reason = "The scan was cancelled."
                break
            scanned += 1
            try:
                collected = client.collect(domain)
            except ParamspiderError as exc:
                result.status = CoverageStatus.FAILED.value
                result.error = str(exc)
                continue

            for url in collected.urls:
                found += 1
                if url in seen:
                    continue
                seen.add(url)
                if not self.in_scope(url):
                    continue
                if len(observations) >= cap:
                    result.capped = True
                    result.cap_reason = (
                        f"Stopped at the {cap} URL limit for this provider."
                    )
                    break
                observations.append(
                    EndpointObservation(
                        url=url,
                        detail=(
                            "Paramspider mined this URL with parameters "
                            "from a public archive"
                        ),
                    )
                )
            if result.capped:
                break

        result.observations = observations
        dropped = len(self.ctx.apex_domains) - len(domains)
        if dropped > 0 and not result.cap_reason:
            result.capped = True
            result.cap_reason = (
                f"{dropped} registrable domains not queried. Limit is "
                f"{MAX_ARCHIVE_DOMAINS} domains."
            )
        result.urls_found = found
        result.hosts_scanned = scanned
        self.progress(
            f"{len(result.observations)} param-decorated urls across {scanned} domains"
        )
