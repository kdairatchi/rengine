"""Pure-domain tests for the package-registry preview pipeline.

Covers:
- PURL parsing
- Registry resolution (download URL per PURL type)
- Host allowlist check from env
- Metadata extraction from npm / pypi wheel / pypi sdist / docker image
"""

from __future__ import annotations

import io
import os
import tarfile
import unittest
import zipfile
from unittest import mock

from shared.services.package_registry.allowlist import (
    DEFAULT_ALLOWLIST,
    allowlist_from_env,
    is_allowed,
)
from shared.services.package_registry.metadata import (
    extract_docker_metadata,
    extract_npm_metadata,
    extract_pypi_sdist_metadata,
    extract_pypi_wheel_metadata,
)
from shared.services.package_registry.purl import (
    InvalidPurl,
    PackageCoord,
    parse_purl,
)
from shared.services.package_registry.resolve import (
    DownloadPlan,
    PlanKind,
    UnsupportedCoordType,
    resolve_coord,
)


# ---------------- PURL ----------------

class Purl(unittest.TestCase):
    def test_npm_simple(self) -> None:
        self.assertEqual(
            parse_purl("pkg:npm/lodash@4.17.21"),
            PackageCoord(type="npm", name="lodash", version="4.17.21"),
        )

    def test_npm_scoped(self) -> None:
        self.assertEqual(
            parse_purl("pkg:npm/%40babel/core@7.24.0"),
            PackageCoord(type="npm", name="@babel/core", version="7.24.0"),
        )

    def test_pypi(self) -> None:
        self.assertEqual(
            parse_purl("pkg:pypi/requests@2.31.0"),
            PackageCoord(type="pypi", name="requests", version="2.31.0"),
        )

    def test_docker_digest(self) -> None:
        coord = parse_purl("pkg:docker/library/nginx@sha256:abc123")
        self.assertEqual(coord.type, "docker")
        self.assertEqual(coord.name, "library/nginx")
        self.assertEqual(coord.version, "sha256:abc123")

    def test_missing_version_is_invalid(self) -> None:
        with self.assertRaises(InvalidPurl):
            parse_purl("pkg:npm/lodash")

    def test_missing_scheme_is_invalid(self) -> None:
        with self.assertRaises(InvalidPurl):
            parse_purl("npm/lodash@1.0.0")

    def test_empty_name_is_invalid(self) -> None:
        with self.assertRaises(InvalidPurl):
            parse_purl("pkg:npm/@1.0.0")


# ---------------- Resolve ----------------

class Resolve(unittest.TestCase):
    def test_npm_resolves_to_registry_tarball(self) -> None:
        plan = resolve_coord(parse_purl("pkg:npm/lodash@4.17.21"))
        self.assertEqual(plan.kind, PlanKind.URL)
        self.assertEqual(
            plan.url,
            "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
        )
        self.assertEqual(plan.host, "registry.npmjs.org")

    def test_npm_scoped_resolves_with_encoded_scope_segment(self) -> None:
        plan = resolve_coord(parse_purl("pkg:npm/%40babel/core@7.24.0"))
        self.assertEqual(
            plan.url,
            "https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz",
        )

    def test_pypi_resolves_to_json_api(self) -> None:
        plan = resolve_coord(parse_purl("pkg:pypi/requests@2.31.0"))
        self.assertEqual(plan.kind, PlanKind.PYPI_JSON)
        self.assertEqual(
            plan.url,
            "https://pypi.org/pypi/requests/2.31.0/json",
        )
        self.assertEqual(plan.host, "pypi.org")

    def test_docker_uses_skopeo_plan(self) -> None:
        plan = resolve_coord(parse_purl("pkg:docker/library/nginx@sha256:abc123"))
        self.assertEqual(plan.kind, PlanKind.SKOPEO)
        # skopeo plans carry a docker:// ref, not an https url
        self.assertTrue(plan.url.startswith("docker://"))
        self.assertIn("library/nginx@sha256:abc123", plan.url)

    def test_unsupported_type_raises(self) -> None:
        with self.assertRaises(UnsupportedCoordType):
            resolve_coord(parse_purl("pkg:cargo/serde@1.0.0"))


# ---------------- Allowlist ----------------

class Allowlist(unittest.TestCase):
    def test_default_contains_launch_hosts(self) -> None:
        self.assertIn("registry.npmjs.org", DEFAULT_ALLOWLIST)
        self.assertIn("pypi.org", DEFAULT_ALLOWLIST)
        self.assertIn("files.pythonhosted.org", DEFAULT_ALLOWLIST)

    def test_is_allowed_exact_match(self) -> None:
        self.assertTrue(is_allowed("registry.npmjs.org", ("registry.npmjs.org",)))

    def test_is_allowed_case_insensitive(self) -> None:
        self.assertTrue(is_allowed("Registry.NPMJS.org", ("registry.npmjs.org",)))

    def test_is_allowed_rejects_non_member(self) -> None:
        self.assertFalse(is_allowed("evil.example.com", DEFAULT_ALLOWLIST))

    def test_is_allowed_rejects_subdomain_of_allowed_host(self) -> None:
        self.assertFalse(
            is_allowed("evil.registry.npmjs.org", ("registry.npmjs.org",))
        )

    def test_env_override_parses_csv(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"PACKAGE_REGISTRY_ALLOWLIST": "a.example.com,  b.example.com "},
        ):
            parsed = allowlist_from_env()
        self.assertEqual(parsed, ("a.example.com", "b.example.com"))

    def test_env_empty_falls_back_to_default(self) -> None:
        with mock.patch.dict(os.environ, {"PACKAGE_REGISTRY_ALLOWLIST": ""}):
            parsed = allowlist_from_env()
        self.assertEqual(parsed, DEFAULT_ALLOWLIST)


# ---------------- Metadata ----------------

def _npm_tarball(name: str, version: str, license_: str, deps: dict) -> bytes:
    buf = io.BytesIO()
    import json as _json
    pkg = {"name": name, "version": version, "license": license_, "dependencies": deps}
    body = _json.dumps(pkg).encode()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        ti = tarfile.TarInfo(name="package/package.json")
        ti.size = len(body)
        tar.addfile(ti, io.BytesIO(body))
    return buf.getvalue()


def _wheel(name: str, version: str, license_: str, deps: list[str]) -> bytes:
    buf = io.BytesIO()
    requires = "\n".join(f"Requires-Dist: {d}" for d in deps)
    body = (
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        f"License: {license_}\n{requires}\n"
    ).encode()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{name}-{version}.dist-info/METADATA", body)
    return buf.getvalue()


def _sdist(name: str, version: str, license_: str) -> bytes:
    buf = io.BytesIO()
    body = (
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        f"License: {license_}\n"
    ).encode()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        ti = tarfile.TarInfo(name=f"{name}-{version}/PKG-INFO")
        ti.size = len(body)
        tar.addfile(ti, io.BytesIO(body))
    return buf.getvalue()


def _docker_oci(arch: str = "amd64") -> bytes:
    buf = io.BytesIO()
    cfg = f'{{"architecture":"{arch}","os":"linux"}}'.encode()
    manifest = b'[{"Config":"c.json","Layers":["l.tar"]}]'
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, body in (
            ("manifest.json", manifest),
            ("config.json", cfg),
            ("l.tar", b"layer"),
        ):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(body)
            tar.addfile(ti, io.BytesIO(body))
    return buf.getvalue()


class Metadata(unittest.TestCase):
    def test_npm_metadata(self) -> None:
        tgz = _npm_tarball("lodash", "4.17.21", "MIT", {"a": "^1.0"})
        meta = extract_npm_metadata(tgz)
        self.assertEqual(meta.declared_version, "4.17.21")
        self.assertEqual(meta.license, "MIT")
        self.assertIn("a", meta.dependencies)

    def test_pypi_wheel_metadata(self) -> None:
        wheel = _wheel("requests", "2.31.0", "Apache-2.0", ["charset-normalizer", "idna"])
        meta = extract_pypi_wheel_metadata(wheel)
        self.assertEqual(meta.declared_version, "2.31.0")
        self.assertEqual(meta.license, "Apache-2.0")
        self.assertIn("charset-normalizer", meta.dependencies)

    def test_pypi_sdist_metadata(self) -> None:
        sdist = _sdist("flask", "3.0.0", "BSD-3-Clause")
        meta = extract_pypi_sdist_metadata(sdist)
        self.assertEqual(meta.declared_version, "3.0.0")
        self.assertEqual(meta.license, "BSD-3-Clause")

    def test_docker_metadata(self) -> None:
        img = _docker_oci(arch="arm64")
        meta = extract_docker_metadata(img)
        self.assertEqual(meta.declared_version, "")  # digest comes from coord
        self.assertEqual(meta.license, "")
        self.assertIn("arm64", meta.extras.get("architecture", ""))

    def test_missing_fields_tolerated(self) -> None:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            body = b'{"name":"x"}'
            ti = tarfile.TarInfo(name="package/package.json")
            ti.size = len(body)
            tar.addfile(ti, io.BytesIO(body))
        meta = extract_npm_metadata(buf.getvalue())
        self.assertEqual(meta.declared_version, "")
        self.assertEqual(meta.license, "")
        self.assertEqual(meta.dependencies, ())


if __name__ == "__main__":
    unittest.main()
