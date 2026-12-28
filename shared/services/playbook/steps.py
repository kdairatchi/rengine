"""Step kind registry — one spec per Playbook step kind.

A spec declares:
  - required_keys  : config keys that must be present (and non-empty)
  - optional_keys  : config keys that may be present
  - defaults       : values applied to optional_keys when absent

normalize_step validates a step dict against the spec for its kind and
returns a cleaned step ready for the runner. Unknown keys inside config
are dropped silently — operators may have hand-edited older recipes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from shared.models.playbook import PLAYBOOK_STEP_KINDS


class StepValidationError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class StepSpec:
    kind: str
    required_keys: tuple[str, ...] = ()
    optional_keys: tuple[str, ...] = ()
    defaults: dict[str, Any] = field(default_factory=dict)


STEP_SPECS: dict[str, StepSpec] = {
    "marketplace_install": StepSpec(
        kind="marketplace_install",
        required_keys=("slug",),
        optional_keys=("skip_if_installed",),
        defaults={"skip_if_installed": True},
    ),
    "strix_source": StepSpec(
        kind="strix_source",
        required_keys=("source_repo_url",),
        optional_keys=("source_ref", "budget_usd", "hypothesis_hint"),
        defaults={"budget_usd": 2.0},
    ),
    "android_scan": StepSpec(
        kind="android_scan",
        required_keys=("sha256",),
        optional_keys=("runtime", "frida_scripts", "test_plan"),
        defaults={"runtime": "redroid", "frida_scripts": []},
    ),
    "doctor": StepSpec(
        kind="doctor",
        required_keys=(),
        optional_keys=("intake_kind",),
        defaults={"intake_kind": "target.url"},
    ),
}


def step_kinds() -> tuple[str, ...]:
    return PLAYBOOK_STEP_KINDS


def normalize_step(step: dict, *, idx: int) -> dict:
    """Validate + normalize one step. Raises StepValidationError."""
    if not isinstance(step, dict):
        raise StepValidationError(
            f"step {idx}: must be object, got {type(step).__name__}"
        )

    kind = step.get("kind")
    if kind not in STEP_SPECS:
        raise StepValidationError(
            f"step {idx}: unknown kind {kind!r}; "
            f"must be one of {sorted(STEP_SPECS)}"
        )

    spec = STEP_SPECS[kind]
    config = step.get("config") or {}
    if not isinstance(config, dict):
        raise StepValidationError(
            f"step {idx}: config must be object, got {type(config).__name__}"
        )

    missing = [
        k for k in spec.required_keys
        if k not in config or config[k] in (None, "", [])
    ]
    if missing:
        raise StepValidationError(
            f"step {idx} ({kind}): missing required config keys: "
            f"{', '.join(missing)}"
        )

    # Keep only known keys; apply defaults for missing optional keys
    cleaned_config: dict[str, Any] = {}
    for k in spec.required_keys:
        cleaned_config[k] = config[k]
    for k in spec.optional_keys:
        cleaned_config[k] = config.get(k, spec.defaults.get(k))

    return {
        "idx": idx,
        "kind": kind,
        "config": cleaned_config,
    }


def normalize_steps(steps: list) -> list[dict]:
    if not isinstance(steps, list):
        raise StepValidationError("steps must be a list")
    if not steps:
        raise StepValidationError("playbook needs at least one step")
    if len(steps) > 50:
        raise StepValidationError(
            f"playbook has {len(steps)} steps; max is 50"
        )
    return [normalize_step(s, idx=i) for i, s in enumerate(steps)]
