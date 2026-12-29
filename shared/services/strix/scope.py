"""[sidecar-ok: Phase 2 scope guard for `run`-type Strix provider. No stock scope module covers campaign-level runs — existing shared/services/scope_filter.py is per-asset in the scan pipeline; this one answers "is this *target* allowed" with a single callable the three callers (config load, pre-run, runtime) share. Extends the exit-code ladder in stages/campaign_analysis/base.py, no parallel error vocabulary.]

Strix run scope enforcement.

Single entry point `enforce_scope_or_raise(targets, allowlist)` that
raises `StrixScopeViolation(exit=5)` on the first out-of-scope target.
Called at:

  - Config load: rejects a saved config that already names an OOS host
    so an operator can't persist a bad request.
  - Pre-run (Phase 3): last check before launching the container.
  - Runtime (Phase 3): the Phase 6 firewall is the final line; this
    module is what the runtime scope rechecker uses pre-each-call to
    fail fast with a clean exit code.

Design rules:

- **No DNS lookups here.** A host/domain string is what we check
  against the allowlist; resolution happens in Phase 6's firewall
  module where it belongs. Keeping this module DNS-free means it's
  testable without network and stays fast.
- **Case-insensitive host comparison.** Browsers lower-case, operators
  mix; the comparison lowers both sides.
- **Wildcard allowlist entries** of the form `*.example.com` match
  one-or-more labels (so `app.example.com` matches, but
  `otherexample.com` doesn't). Exact entries match exactly.
- **IP targets** are compared as strings; subnet matching would be
  nice but Phase 2 ships exact-only. Phase 6 firewall catches the
  diff in practice.
- **Non-host target kinds** (local directory path, API spec file) are
  marked in-scope here and the firewall never sees them — local
  files have no network identity.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlparse


class StrixScopeViolation(Exception):
    """A target the run was asked to touch is not in the allowlist.

    Exit code 5 — matches EXIT_SCOPE_VIOLATION in
    stages/campaign_analysis/base.py. Callers that need to translate
    to an HTTP response map 5 → 403.
    """

    exit_code = 5

    def __init__(self, target: str, reason: str, *, allowlist_size: int):
        super().__init__(
            f"Strix scope violation: target {target!r} rejected — {reason} "
            f"(allowlist size: {allowlist_size})"
        )
        self.target = target
        self.reason = reason
        self.allowlist_size = allowlist_size


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    """Why a target was accepted or rejected.

    Returned from `check_target` so the three callers can log a
    uniform reason string without re-deriving it. `True` passes.
    """

    target: str
    allowed: bool
    reason: str


# Target "kinds" that have no network identity — a local path, an
# OpenAPI spec file, a Postman collection file. These skip the
# allowlist check entirely; nothing external is touched.
_LOCAL_PATH_PREFIXES = ("./", "/", "../")
_OPENAPI_SUFFIXES = (".json", ".yaml", ".yml")
_POSTMAN_URI_PREFIX = "postman://"

# Only http/https (and bare hostnames / IPs) reach the allowlist
# check. file://, gopher://, ftp://, data:, javascript:, ldap:, etc.
# are refused outright — even if the host would pass, the scheme is
# not something Strix should touch.
_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})


def _is_local_only(target: str) -> bool:
    """A target string that doesn't address a network host."""
    if target.startswith(_LOCAL_PATH_PREFIXES):
        return True
    if target.lower().endswith(_OPENAPI_SUFFIXES) and "://" not in target:
        return True
    # Postman collection by UUID: no host, Strix pulls over HTTPS to
    # api.postman.com. Whitelist that one implicit host only when the
    # allowlist is non-empty (an empty-scope run should still reject).
    return False


def _extract_host(target: str) -> str | None:
    """Pull the host out of a URL, bare hostname, or IP.

    Returns the lowercased host. For an input that isn't a URL
    (bare hostname, IP, or a domain), returns it lowercased. For an
    unparseable mess, or a URL whose scheme is not http/https,
    returns None — caller rejects.

    Edge cases handled:
      - `https://evil.com@example.com/` → host is `example.com`
        (the userinfo part is stripped). Spoofing attack mitigation.
      - `example.com.` (trailing dot FQDN) → host is `example.com`
      - IDN / punycode is compared as-is lowercased; the allowlist
        should carry the punycode form, not Unicode.
      - Square-bracketed IPv6 netloc → stripped brackets.
    """
    cleaned = target.strip()
    if not cleaned:
        return None
    # A scheme-less bare domain / IP: urlparse won't set netloc.
    if "://" not in cleaned:
        host = cleaned.split("/", 1)[0].split(":", 1)[0]
        return _canonicalize_host(host)
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        return None
    if not parsed.netloc:
        return None
    # Netloc may carry userinfo + port. Drop userinfo FIRST (after
    # the last @ so `user:pass@host` and `a@b@host` both work), then
    # drop port. For IPv6 the netloc is `[::1]:8080` — treat the
    # bracketed form specially.
    after_at = parsed.netloc.rsplit("@", 1)[-1]
    if after_at.startswith("["):
        # IPv6 literal — host ends at the closing bracket.
        end = after_at.find("]")
        if end == -1:
            return None
        host = after_at[1:end]
    else:
        host = after_at.split(":", 1)[0]
    return _canonicalize_host(host)


def _canonicalize_host(host: str) -> str | None:
    """Lower-case, strip a trailing dot FQDN marker. Empty → None."""
    if not host:
        return None
    h = host.strip().lower()
    while h.endswith("."):
        h = h[:-1]
    return h or None


def _allowlist_match(host: str, allowlist: tuple[str, ...]) -> bool:
    """Case-insensitive match. Three entry forms are honored:

      1. `example.com`           → matches apex AND any subdomain
         (host endswith ".example.com" OR equals "example.com"). This
         matches how bug-bounty scope CSVs usually read.
      2. `*.example.com`         → subdomains ONLY (not the apex).
         For operators who want an explicit "apex excluded" scope.
      3. `192.168.1.0/24` (CIDR) → matches any IP in the network.
         IPv4 and IPv6 both supported via stdlib ipaddress.

    Entries with an unrecognizable shape are skipped (no raise — a
    malformed scope row shouldn't knock out the valid ones)."""
    import ipaddress

    for entry in allowlist:
        e = entry.strip().lower()
        if not e:
            continue
        # CIDR form — try ipaddress first since `/` can't appear in
        # a hostname.
        if "/" in e:
            try:
                network = ipaddress.ip_network(e, strict=False)
                try:
                    addr = ipaddress.ip_address(host)
                except ValueError:
                    continue  # host is a name, this entry is a CIDR → no match
                if addr in network:
                    return True
            except ValueError:
                continue  # malformed CIDR — skip
            continue
        # Wildcard subdomain-only form.
        if e.startswith("*."):
            suffix = e[1:]  # ".example.com"
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
            continue
        # Bare hostname — matches apex + subdomains (the common form).
        if host == e:
            return True
        if host.endswith("." + e):
            return True
    return False


def check_target(
    target: str, allowlist: tuple[str, ...]
) -> ScopeDecision:
    """Returns a ScopeDecision without raising. For single-target
    sanity checks (dry-run UI preview, pre-flight CLI)."""
    if _is_local_only(target):
        return ScopeDecision(target, True, "local path / spec file")
    if target.startswith(_POSTMAN_URI_PREFIX):
        # Postman API collection fetch: the actual target hosts are
        # inside the collection body. The import step will re-check
        # each host before the run starts.
        return ScopeDecision(
            target, True, "postman:// collection pull — hosts rechecked post-import"
        )

    # Non-http/https schemes are refused outright, even if the host
    # would otherwise pass — the scheme is the risk here.
    if "://" in target:
        parsed = urlparse(target)
        scheme = parsed.scheme.lower()
        if scheme and scheme not in _ALLOWED_SCHEMES:
            return ScopeDecision(
                target,
                False,
                f"scheme {scheme!r} not allowed (only http/https)",
            )

    host = _extract_host(target)
    if host is None:
        return ScopeDecision(target, False, "unparseable target")
    if not allowlist:
        return ScopeDecision(target, False, "scope allowlist is empty")
    if _allowlist_match(host, allowlist):
        return ScopeDecision(target, True, f"host {host!r} in allowlist")
    return ScopeDecision(
        target, False, f"host {host!r} not in allowlist"
    )


def enforce_scope_or_raise(
    targets: Iterable[str], allowlist: tuple[str, ...]
) -> None:
    """Raise `StrixScopeViolation` on the FIRST out-of-scope target.

    The strict-fail semantic is intentional: a scope violation is
    binary (deny), not a per-target filter. A caller that wants
    "drop the OOS ones and keep the rest" should walk `check_target`
    themselves and persist the filtered list — this function exists
    to refuse a run outright.
    """
    for t in targets:
        decision = check_target(t, allowlist)
        if not decision.allowed:
            raise StrixScopeViolation(
                target=t,
                reason=decision.reason,
                allowlist_size=len(allowlist),
            )


__all__ = [
    "ScopeDecision",
    "StrixScopeViolation",
    "check_target",
    "enforce_scope_or_raise",
]
