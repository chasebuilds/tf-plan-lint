"""Repository hygiene: no em dash anywhere, version in sync, fixtures stay synthetic."""

import re
import tomllib

from conftest import ROOT

import tf_plan_lint

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache", "build", "dist"}
TEXT_SUFFIXES = {".py", ".md", ".toml", ".json", ".yml", ".yaml", ".html", ".txt", ".cfg", ".sarif", ""}


def _text_files():
    for p in ROOT.rglob("*"):
        if p.is_file() and not (set(p.relative_to(ROOT).parts) & SKIP_DIRS) and not p.name.endswith(".egg-info") \
                and p.suffix in TEXT_SUFFIXES and ".egg-info" not in str(p):
            yield p


def test_no_em_dash_anywhere():
    dash = chr(0x2014)
    offenders = [str(p.relative_to(ROOT)) for p in _text_files()
                 if dash in p.read_text(encoding="utf-8", errors="ignore")]
    assert offenders == []


def test_text_files_found():
    names = {p.name for p in _text_files()}
    assert {"README.md", "pyproject.toml", "ci.yml", "LICENSE"} <= names


def test_version_matches_pyproject():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["version"] == tf_plan_lint.__version__


def test_no_real_looking_secrets_or_accounts():
    for p in _text_files():
        text = p.read_text(encoding="utf-8", errors="ignore")
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), p
        assert not re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", text), p
        accounts = set(re.findall(r"arn:aws:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):", text))
        assert accounts <= {"123456789012"}, p
