"""Packaging manifest for mpesa-sdk (Python engine of the M-Pesa Daraja SDK monorepo).

Import package: ``mpesa`` (source at python/mpesa/).
Runtime dependencies:
    requests     -- HTTP transport for Daraja REST endpoints.
    cryptography -- RSA PKCS#1 v1.5 encryption for SecurityCredential
                    generation (stdlib cannot do this safely).

Go reference implementation lives in go/ ; API contracts live in docs/apis/.
"""

from pathlib import Path

from setuptools import find_packages, setup

LONG_DESCRIPTION = Path(__file__).with_name("README.md").read_text(encoding="utf-8")

setup(
    name="mpesa-daraja-core",
    version="0.9.0",
    description=("M-Pesa Daraja SDK for Python — one hardened core shared with Go "
                 "and TypeScript under a single executable wire contract."),
    long_description=LONG_DESCRIPTION,
    long_description_content_type="text/markdown",
    author="mpesa-sdk maintainers",
    url="https://github.com/anthrodjear/mpesa-sdk",
    project_urls={
        "Source": "https://github.com/anthrodjear/mpesa-sdk",
        "Issues": "https://github.com/anthrodjear/mpesa-sdk/issues",
        "Changelog": "https://github.com/anthrodjear/mpesa-sdk/blob/main/CHANGES.md",
    },
    license="MIT",
    packages=find_packages(exclude=["tests", "tests.*"]),
    # PEP 561 marker: the package ships inline annotations, so downstream
    # type checkers must find mpesa/py.typed inside the installed wheel.
    package_data={"mpesa": ["py.typed"]},
    include_package_data=True,
    python_requires=">=3.11",
    install_requires=[
        # >=2.32.4 fixes CVE-2024-35195 (verify=False persistence) and
        # CVE-2024-47081 (netrc credential leak).
        "requests>=2.32.4,<3",
        # Minimum floor for the bundled-OpenSSL advisory lineage; bounded
        # before the next major line. (An earlier revision cited
        # CVE-2026-34181/12797 here; 12797 is a litellm advisory and
        # 34181 is a PKCS#12 PBMAC1 issue this SDK never exercises — the
        # SDK only parses public DER/PEM X.509 certificates.)
        "cryptography>=48.0.1,<51",
    ],
    extras_require={
        "dev": [
            "pytest>=8",
            # Coverage measurement (the 0.4.0 review's open item: Python
            # statement coverage was unmeasurable, so a regression in test
            # depth was invisible to CI). Run with
            #   python -m pytest tests --cov=mpesa --cov-report=term-missing
            "pytest-cov>=6",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Office/Business :: Financial",
        "Topic :: Software Development :: Libraries :: Python Modules",
    ],
    keywords=["mpesa", "daraja", "safaricom", "stk-push", "payments", "mobile-money", "kenya"],
)
