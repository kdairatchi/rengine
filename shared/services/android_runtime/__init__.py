"""Android dynamic-analysis runtime harness.

Only runtimes that run REAL analysis are exposed. `redroid` runs the
real container + Frida scripts. Additional runtimes land here when
their adapter is implemented, not before. Nothing in this package
emits synthetic findings — a worker without the runtime installed
raises `NotImplementedError` at adapter build time so a half-built
environment cannot pretend to scan (ADR-0004).
"""

from shared.services.android_runtime.adapter import (
    AndroidFinding,
    AndroidRunResult,
    AndroidRuntimeAdapter,
    build_adapter,
)


__all__ = [
    "AndroidFinding",
    "AndroidRunResult",
    "AndroidRuntimeAdapter",
    "build_adapter",
]
