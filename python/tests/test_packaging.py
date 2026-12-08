"""Packaging guardrails for the PyPI distribution (Phase 6.1).

These run in the python CI job for the price of a few file reads and one
subprocess. They exist so packaging regressions fail *before* a release rather
than after: a ``pyproject.toml`` that lost its PEP 639 license block, a CVE
dependency floor quietly lowered, or the LICENSE/CHANGES.md copies drifting
from the repository root are all invisible at runtime.

Artifact *content* (LICENSE and CHANGES.md actually inside the sdist and the
wheel) is verified where the real artifacts exist: the build job of
``.github/workflows/publish-pypi.yml``.
"""

import importlib.util
import pathlib
import re
import subprocess
import sys
import tomllib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]  # python/
REPO_ROOT = ROOT.parent


def _document() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _project() -> dict:
    return _document()["project"]


def _upper_bound_major(requirement: str) -> int:
    """Major version of the exclusive upper bound in a requirement string.

    ``cryptography>=48.0.1,<52`` yields 52; ``requests>=2.32.4,<3`` yields 3.
    """
    match = re.search(r"<\s*(\d+)", requirement)
    assert match, f"no upper bound in {requirement!r}"
    return int(match.group(1))


def test_distribution_metadata_is_static_and_current():
    project = _project()
    import mpesa

    assert project["name"] == "mpesa-daraja-core"
    # The version lives here and in `mpesa/__init__.py`; `python/setup.py`
    # mirrors it for the CI parity gate and the release assertion, so all
    # three literals have to move together.
    assert project["version"] == mpesa.__version__
    assert project["readme"] == "README.md"
    assert project["requires-python"] == ">=3.11"
    # PEP 639 shape: an SPDX expression, not the deprecated free-text
    # `License` string and not the `License :: OSI Approved` classifier.
    assert project["license"] == "MIT"
    assert [c for c in project["classifiers"] if c.startswith("License ::")] == []


def test_build_backend_is_pinned_and_pep639_capable():
    build_system = _document()["build-system"]

    assert build_system["build-backend"] == "setuptools.build_meta"
    requires = build_system["requires"]
    assert len(requires) == 1, "one pinned backend, not a committee"

    requirement = requires[0]
    prefix, _, version = requirement.partition("==")
    assert prefix == "setuptools", requirement
    assert version, "exact pin: no ranges, no `>=`, no floating floor"
    major, minor = (int(part) for part in version.split(".")[:2])
    assert (major, minor) >= (77, 0), "PEP 639 needs setuptools >= 77"


def test_runtime_dependencies_keep_their_cve_floors():
    dependencies = _project()["dependencies"]

    requests = next(d for d in dependencies if d.startswith("requests"))
    assert ">=2.32.4" in requests, "CVE-2024-35195 / CVE-2024-47081 floor"
    # The ceiling is maintenance, not a CVE control: dependabot raising it is
    # the expected move and must not redden CI, but a ceiling that drops to or
    # below the floor's major would exclude the very series that carries the
    # fix — so pin the RELATION (above the floor), not the literal bound.
    assert _upper_bound_major(requests) > 2

    cryptography = next(d for d in dependencies if d.startswith("cryptography"))
    assert ">=48.0.1" in cryptography, "CVE floor for the 48.x series"
    # Same relation for the cryptography ceiling: 48.0.1,<51 -> <52 is a
    # routine dependabot bump, not a regression.
    assert _upper_bound_major(cryptography) > 48

    # Dev tooling must not ride along as a runtime dependency.
    assert not any(d.startswith(("pytest", "ruff")) for d in dependencies)


def test_license_files_are_mirrored_from_the_repository_root():
    for name in ("LICENSE", "CHANGES.md"):
        mirrored = (ROOT / name).read_bytes()
        original = REPO_ROOT / name
        if not original.exists():
            # Not a checkout of the monorepo (e.g. tests run from an sdist
            # extraction): the mirror is the only copy, so it must be there.
            assert mirrored, f"{name} is mirrored into python/ but empty/absent"
            continue
        assert mirrored, f"{name} is declared in license-files but missing"
        # Compared with newlines normalised: the repository stores LF, and
        # core.autocrlf checkouts (and editors) round-trip through CRLF.
        assert mirrored.replace(b"\r\n", b"\n") == original.read_bytes().replace(
            b"\r\n", b"\n"
        ), f"python/{name} has drifted from the repository root"


def test_setup_py_shim_reports_the_pyproject_version():
    """`publish-pypi.yml` asserts the release version via `setup.py --version`."""
    if importlib.util.find_spec("setuptools") is None:
        pytest.skip("setuptools is not installed in this environment")
    import setuptools

    ambient = tuple(int(part) for part in setuptools.__version__.split(".")[:2])
    if ambient < (77, 0):
        # A pre-PEP-639 setuptools cannot parse this pyproject.toml at all;
        # the pinned build backend in [build-system] is what actually builds.
        pytest.skip(f"ambient setuptools {setuptools.__version__} predates PEP 639")

    result = subprocess.run(
        [sys.executable, "setup.py", "--version"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().splitlines()[-1] == _project()["version"]