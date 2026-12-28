"""Provider registry for the artifact_analysis stage."""

from __future__ import annotations

from stages.artifact_analysis.providers.apk_manifest import (
    ApkManifestProvider,
)
from stages.artifact_analysis.providers.mitigation_audit import (
    ElfMitigationAuditProvider,
)
from stages.artifact_analysis.providers.rea_release_exposure import (
    ReaReleaseExposureProvider,
)
from stages.artifact_analysis.providers.strings_secrets import (
    StringsSecretsProvider,
)
from stages.artifact_analysis.providers.zword_auth_compare import (
    ZwordAuthCompareConstantsProvider,
)
from stages.artifact_analysis.providers.zword_dangerous_imports import (
    ZwordDangerousImportsProvider,
)
from stages.artifact_analysis.providers.zword_strings_hygiene import (
    ZwordStringsHygieneProvider,
)
from stages.artifact_analysis.template_engine import (
    load_template_providers as _load_template_providers,
)

# Hardcoded Python providers first (reference implementations; always
# in the fleet). Template-driven providers next, loaded from JSON at
# import time and grouped at the end. Operators authoring a new check
# drop a JSON file in stages/artifact_analysis/templates/; the next
# worker restart picks it up with zero Python changes.
#
# Order matters: pure-Python baselines run first (always work, no I/O
# gating), then real rea/zword subprocess providers when the tools are
# present in the worker image. Each provider is independent — failure
# of one never masks another (see stages/artifact_analysis/stage.py
# analyze_blob error capture).
_HARDCODED_PROVIDERS: tuple = (
    ElfMitigationAuditProvider(),
    ApkManifestProvider(),
    StringsSecretsProvider(),
    ReaReleaseExposureProvider(),
    ZwordStringsHygieneProvider(),
    ZwordDangerousImportsProvider(),
    ZwordAuthCompareConstantsProvider(),
)

ARTIFACT_PROVIDERS: tuple = _HARDCODED_PROVIDERS + _load_template_providers()

__all__ = [
    "ARTIFACT_PROVIDERS",
    "ApkManifestProvider",
    "ElfMitigationAuditProvider",
    "ReaReleaseExposureProvider",
    "StringsSecretsProvider",
    "ZwordAuthCompareConstantsProvider",
    "ZwordDangerousImportsProvider",
    "ZwordStringsHygieneProvider",
]
