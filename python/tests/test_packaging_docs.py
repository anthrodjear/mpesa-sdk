from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_pypi_readme_is_a_self_contained_quickstart():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "pip install mpesa-daraja-core" in readme
    assert "MpesaClient.from_env()" in readme
    assert "MPESA_CONSUMER_KEY" in readme
    assert "stk_push(" in readme


def test_setup_reads_long_description_from_readme():
    setup = (ROOT / "setup.py").read_text(encoding="utf-8")
    assert 'read_text(encoding="utf-8")' in setup
    assert "LONG_DESCRIPTION = \"\"\"" not in setup
