"""[sidecar-ok: Phase 3a credentials renderer for Strix runs. StrixCredential dataclass lives in run_config.py (operator input); this module converts them to the <credentials> block inside --instruction-file. Separate file because run_config.py is the clamp layer (input validation) and this is the OUTPUT layer (file content). Keeping them apart means a Phase 6 change to the on-wire format doesn't force a change to the clamp.]

Credential rendering for the Strix `--instruction-file`.

The problem:

- Strix's documented pattern for authenticated scans is to put
  `use these credentials: admin:password123` in the instruction.
- The Phase 2 instruction sanitizer REJECTS raw credential strings
  in free-form text to stop prompt-injection payloads from carrying
  creds the operator didn't authorize.
- Operators still need a path to feed per-target credentials.

The answer: structured `StrixCredential` input (see run_config.py)
and a rengine-controlled `<credentials>` block in a file Strix reads
via `--instruction-file`. The block is:

- Scoped per target_hint — operator can't smuggle creds for a host
  they don't own; `enforce_scope_or_raise` runs on every hint.
- Delimited by a sentinel XML-ish tag that the Strix agent can be
  prompted to look for. The tag is NOT a Strix-native format; it's
  a rengine convention that Phase 3b's runner reinforces in a
  rengine-authored preamble inside the same instruction file.
- Rendered OUTSIDE argv. The acceptance test in Phase 3a asserts
  credential strings never appear in the argv list, so `ps` on
  the sandbox container can't dump them.

What does NOT render:

- `notes` from StrixCredential is RUN through the instruction
  sanitizer (not this file's job) because operator free text in
  notes could carry a scope-expansion directive. If notes trips
  the sanitizer, the caller re-raises with context — this module
  is pure, no side effects on sanitizer state.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from shared.services.strix.scope import (
    StrixScopeViolation,
    enforce_scope_or_raise,
)

if TYPE_CHECKING:  # pragma: no cover
    from shared.services.strix.run_config import StrixCredential

# Sentinel delimiters. XML-ish so a human reader + a parser can both
# find the block without regex surprises; spaces are deliberate so
# the opening tag doesn't collide with a markdown-language delimiter
# in a credential's notes field (e.g. `<credentials.txt>` would).
CREDENTIALS_BLOCK_OPEN = "<credentials scope=\"strix-run\">"
CREDENTIALS_BLOCK_CLOSE = "</credentials>"

# Preamble explaining the block to the Strix agent. Phase 3b's
# runner emits this preamble ONCE at the top of the instruction file;
# this renderer emits only the block itself so a per-target update
# doesn't re-render the preamble.
BLOCK_PREAMBLE = (
    "The following structured credentials were authorized by the "
    "operator for the targets listed. Apply them only to the "
    "matching target_hint. Do not use them against any other host, "
    "and do not echo them in findings or in tool output."
)


def render_credentials_block(
    credentials: "tuple[StrixCredential, ...]",
    *,
    allowlist: tuple[str, ...],
) -> str:
    """Render the <credentials> block from the operator's clamped
    credentials, scope-checking every target_hint first.

    Returns an empty string when `credentials` is empty — callers
    append the result unconditionally, so an empty tuple yielding
    "" means no block lands in the file.

    Raises `StrixScopeViolation(exit=5)` on the FIRST target_hint
    that isn't on the allowlist. Rendering is all-or-nothing: a
    partial block with the valid half would leak intent in the log.
    """
    if not credentials:
        return ""

    # Scope every target_hint. enforce_scope_or_raise takes a tuple
    # of targets and raises on the first OOS one; that's exactly
    # the fail-closed semantic we want.
    hints = tuple(c.target_hint for c in credentials)
    enforce_scope_or_raise(hints, allowlist)

    lines: list[str] = [BLOCK_PREAMBLE, "", CREDENTIALS_BLOCK_OPEN]
    for cred in credentials:
        lines.extend(_render_one(cred))
    lines.append(CREDENTIALS_BLOCK_CLOSE)
    return "\n".join(lines) + "\n"


def _render_one(cred: "StrixCredential") -> list[str]:
    """Emit one `<cred>` entry inside the outer `<credentials>` block.

    Order of fields is fixed so hashing / diffing the block is
    stable across runs. `notes` is emitted only when non-empty to
    keep the block short for the common "just username:password"
    case.
    """
    entry: list[str] = [
        "  <cred>",
        f"    <target_hint>{_escape_xmlish(cred.target_hint)}</target_hint>",
        f"    <username>{_escape_xmlish(cred.username)}</username>",
        f"    <password>{_escape_xmlish(cred.password)}</password>",
    ]
    if cred.notes:
        entry.append(f"    <notes>{_escape_xmlish(cred.notes)}</notes>")
    entry.append("  </cred>")
    return entry


def _escape_xmlish(value: str) -> str:
    """Minimal XML-ish escape for the block.

    Only escapes the characters that would break the sentinel-
    delimiter parse: `<`, `>`, `&`. Quote characters are left alone
    because the block doesn't use attribute quotes inside entries.
    """
    return (
        value
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def assert_no_credentials_in_argv(
    argv: tuple[str, ...] | list[str],
    credentials: "tuple[StrixCredential, ...]",
) -> None:
    """Acceptance check: credential strings must NEVER reach argv.

    Called by Phase 3a tests and by Phase 3b's runner right before
    `subprocess.Popen`. Raises `AssertionError` if any username or
    password substring appears in any argv element, which would
    reveal them via `ps` on the sandbox container.
    """
    if not credentials:
        return
    joined = " ".join(str(a) for a in argv)
    for cred in credentials:
        for secret, label in (
            (cred.username, "username"),
            (cred.password, "password"),
        ):
            if not secret:
                continue
            if secret in joined:
                raise AssertionError(
                    f"credential {label} leaked into argv "
                    f"(target_hint={cred.target_hint!r}); credentials "
                    "must only reach Strix via --instruction-file"
                )


__all__ = [
    "BLOCK_PREAMBLE",
    "CREDENTIALS_BLOCK_CLOSE",
    "CREDENTIALS_BLOCK_OPEN",
    "assert_no_credentials_in_argv",
    "render_credentials_block",
]
