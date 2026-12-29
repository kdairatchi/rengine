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

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlparse

# SCP-like git SSH URL: `git@github.com:user/repo.git`. Matched as
# user@host:path (no scheme). Must have one `@` and one `:`, with
# path after the colon not starting with `/` (which would make it
# an http-style URL).
_GIT_SSH_RE = re.compile(
    r"^(?P<user>[a-zA-Z0-9._-]+)@(?P<host>[a-zA-Z0-9.\-]+):(?P<path>[^/].*)$"
)

# CIDR target form (not a URL path): `/` followed by a numeric prefix.
# Distinguishes `example.com:8080/foo` (path) from `10.0.0.0/24` (CIDR).
_CIDR_TARGET_RE = re.compile(r"/(\d{1,3})$")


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


# Phase 2.2 rewrote this as an ALLOWLIST OF FIVE TARGET KINDS rather
# than a blocklist of schemes. Strix accepts several non-http target
# forms per its own --help, and every one of them must have an
# explicit allowed-kind rule here — anything that isn't one of the
# allowed kinds is denied.
#
# Allowed target kinds (operator review 2026-12-29):
#   1. http:// or https:// URL              → host → allowlist
#   2. postman://<uuid>[?env=<uuid>]        → opaque id, allowed
#                                             (hosts in the
#                                             collection body are
#                                             rechecked post-import)
#   3. local path (./, /, ../) or bare
#      OpenAPI/Postman-export spec file
#      (.json/.yaml/.yml without ://)       → allowed (no network
#                                             identity)
#   4. git@host:path (SCP-like SSH URL)
#      -or- ssh://user@host/path             → host → allowlist
#   5. bare hostname or IPv4/IPv6 address    → host → allowlist
#      (A CIDR target like 10.0.0.0/24 is REJECTED — Strix's -t
#       accepts "domain name, IP address" but not a CIDR; CIDRs
#       belong in the allowlist as a MATCH RULE, not as a target.)
#
# Anything else (file://, gopher://, ftp://, data:, javascript:,
# ldap:, chrome://, …) → DENY.
#
# **What this module does NOT enforce** (deferred to higher layers,
# flagged here so the gaps are visible):
#   - Kind 3 "path lives under the sandbox src_dir" — Phase 3's
#     runner must confirm the path is inside the extracted-source
#     copy before passing it to Strix. A caller can't use this guard
#     to validate `strix -t /etc` as "safe."
#   - Kind 2 "a lone postman:// without a companion scoped -t
#     <URL>" — must be rejected at StrixRunConfig build time (the
#     collection body carries the HTTP hosts; the postman:// pull
#     itself has no in-scope assertion a per-target guard can make).
#     Tracked for Phase 3 config layer.
_LOCAL_PATH_PREFIXES = ("./", "/", "../")
_OPENAPI_SUFFIXES = (".json", ".yaml", ".yml")
_POSTMAN_URI_PREFIX = "postman://"

# Network-identity schemes we DO extract a host from and send through
# the allowlist. Anything NOT in this set — after postman:// and
# local paths and git@ are handled — is refused.
_HOST_BEARING_SCHEMES: frozenset[str] = frozenset({"http", "https", "ssh"})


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
        # Bare IPv6 literal (two or more colons and valid as an
        # IPv6 address) is returned verbatim — don't split on `:`.
        if cleaned.count(":") >= 2:
            try:
                ipaddress.IPv6Address(cleaned.split("/", 1)[0])
                return _canonicalize_host(cleaned.split("/", 1)[0])
            except ValueError:
                pass
        host = cleaned.split("/", 1)[0].split(":", 1)[0]
        return _canonicalize_host(host)
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in _HOST_BEARING_SCHEMES:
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
    """Return a ScopeDecision for a single target. Implements the
    explicit allowlist-of-kinds (see module docstring). For single-
    target sanity checks (dry-run UI preview, pre-flight CLI)."""

    cleaned = target.strip()
    if not cleaned:
        return ScopeDecision(target, False, "empty target")

    # Kind 2: postman:// — opaque id, hosts in the collection body
    # are rechecked post-import.
    if cleaned.startswith(_POSTMAN_URI_PREFIX):
        return ScopeDecision(
            target,
            True,
            "postman:// collection pull — hosts rechecked post-import",
        )

    # Kind 3: local path / bare OpenAPI spec. Caller must additionally
    # confirm the path lives under the sandbox src_dir; this guard
    # only asserts "no network identity."
    if _is_local_only(cleaned):
        return ScopeDecision(target, True, "local path / spec file")

    # Kind 4a: git@host:path (SCP-like) — not a URL; host is in the
    # before-colon part.
    if "://" not in cleaned and "@" in cleaned:
        m = _GIT_SSH_RE.match(cleaned)
        if m:
            host = _canonicalize_host(m.group("host"))
            if host is None:
                return ScopeDecision(
                    target, False, "git-ssh target with unparseable host"
                )
            return _match_host_or_deny(
                target, host, allowlist, "git-ssh"
            )

    # Kind 1 + 4b: http://, https://, ssh:// — extract host via urlparse.
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in _HOST_BEARING_SCHEMES:
            # Every allowed scheme-bearing kind was handled above;
            # anything else is denied outright (file://, gopher://,
            # ftp://, data:, javascript:, ldap:, chrome://, …).
            return ScopeDecision(
                target,
                False,
                f"scheme {scheme!r} is not an allowed target kind",
            )
        host = _extract_host(cleaned)
        if host is None:
            return ScopeDecision(
                target, False, "unparseable host in URL target"
            )
        return _match_host_or_deny(target, host, allowlist, scheme)

    # Kind 5: bare hostname or IPv4/IPv6 address.
    # CIDR-as-target is explicitly REJECTED: Strix's --help accepts
    # "domain name, IP address" but not a network range.
    if _CIDR_TARGET_RE.search(cleaned):
        # Confirm it parses as a real CIDR before rejecting on this
        # reason — otherwise a goofy "example.com/42" with trailing
        # digits would mis-report. ipaddress.ip_network rejects
        # non-CIDRs cleanly.
        try:
            ipaddress.ip_network(cleaned, strict=False)
            return ScopeDecision(
                target,
                False,
                "CIDR is not an allowed target kind (use a single IP "
                "or hostname; CIDRs belong in the allowlist)",
            )
        except ValueError:
            pass  # fall through — it's some other `/`-ending string
    host = _extract_host(cleaned)
    if host is None:
        return ScopeDecision(target, False, "unparseable target")
    return _match_host_or_deny(target, host, allowlist, "bare host")


def _match_host_or_deny(
    target: str,
    host: str,
    allowlist: tuple[str, ...],
    kind_label: str,
) -> ScopeDecision:
    """Shared tail: run `host` against `allowlist` with a consistent
    reason string that names the matched target kind."""
    if not allowlist:
        return ScopeDecision(target, False, "scope allowlist is empty")
    if _allowlist_match(host, allowlist):
        return ScopeDecision(
            target, True, f"{kind_label}: host {host!r} in allowlist"
        )
    return ScopeDecision(
        target,
        False,
        f"{kind_label}: host {host!r} not in allowlist",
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
