"""Backwards-compatibility shim. The authoritative metadata is ``pyproject.toml``.

Every field (name, version, classifiers, dependencies, license expression and
license files) is declared statically in ``pyproject.toml`` so the sdist and
the wheel are identical whichever front end builds them. This file exists only
so that:

* ``python setup.py --version`` and other legacy distutils-style invocations
  keep working — ``.github/workflows/publish-pypi.yml`` asserts the release
  version that way, and contributors reach for the muscle-memory command;
* ``pip install -e .[dev]`` on pip versions that still shell out to
  ``setup.py`` behaves exactly like ``pip install .``;
* contributors do not maintain a second, drifting copy of the metadata.

It must stay small. setuptools gives ``setup()`` arguments precedence over the
``[project]`` table and warns for each field declared in both places
("``license`` overwritten by ``pyproject.toml``", "``install_requires``
overwritten in ``pyproject.toml``"), and ignores arguments that
``pyproject.toml`` has no equivalent for ("``keywords`` defined outside of
``pyproject.toml`` is ignored"). A metadata argument here would either shadow
the static declaration or add a second source of truth.

The one deliberate exception is ``version`` (see ``setup()`` at the bottom).
"""

from pathlib import Path

from setuptools import setup

# pyproject.toml declares `readme = "README.md"`. Reading the same file here is
# a smoke test, not a second declaration: a missing or empty README fails the
# build loudly instead of quietly publishing an empty PyPI long description.
LONG_DESCRIPTION = Path(__file__).with_name("README.md").read_text(encoding="utf-8")

if not LONG_DESCRIPTION.strip():
    raise SystemExit(
        "python/README.md is empty or whitespace-only; the published long "
        "description would be empty. Write the README pyproject.toml points at."
    )

# `version` is mirrored rather than delegated because two other gates read
# this literal, and neither of them can follow it into pyproject.toml:
#
#   * ci.yml's "Version parity" step greps the quoted version literal out of every
#     language binding's manifest (go/version.go, python/setup.py,
#     python/mpesa/__init__.py, typescript/package.json,
#     typescript/src/index.ts, package-lock.json) and fails on drift;
#   * the release ritual in CONTRIBUTING.md names python/setup.py as one of
#     the literals a version bump must move.
#
# pyproject.toml remains authoritative — setuptools applies `[project]` after
# these arguments, so a disagreement resolves to pyproject and prints a
# warning instead of silently producing a differently-versioned artifact.
# Drift in either direction is caught before it ships:
#
#   pyproject bumped, setup.py forgotten -> tests/test_packaging.py compares
#       [project].version against mpesa.__version__ and fails;
#   setup.py bumped, pyproject forgotten -> the same parity gate fails on the
#       go/version.go and mpesa/__init__.py literals, and publish-pypi.yml's
#       "Assert distribution version" (this very call) fails against the tag.
setup(version="0.12.1")