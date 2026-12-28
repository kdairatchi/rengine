"""Ticket 42 — Android runtime harness.

Pluggable runtime slot: the `AndroidRuntimeAdapter` protocol lets
the service pick 'stub' (default), 'redroid', or 'mobsf'. v1 ships
the stub only — redroid + MobSF live under 42b/42c, same rhythm as
Strix 40a → 40b.
"""

from shared.services.android_runtime.adapter import (
    AndroidFinding,
    AndroidRuntimeAdapter,
    AndroidRunResult,
    StubRuntime,
    build_adapter,
)


__all__ = [
    "AndroidFinding",
    "AndroidRunResult",
    "AndroidRuntimeAdapter",
    "StubRuntime",
    "build_adapter",
]
