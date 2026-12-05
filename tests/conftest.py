import importlib.util
import json
from pathlib import Path

import pytest

from tf_plan_lint.audit import audit
from tf_plan_lint.plan import parse_plan

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "src" / "tf_plan_lint" / "corpus"


def _load_builder():
    spec = importlib.util.spec_from_file_location("build_corpus", ROOT / "scripts" / "build_corpus.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BUILDER = _load_builder()


@pytest.fixture(scope="session")
def bc():
    return BUILDER


def run(doc, **kw):
    """Parse a plan dict and audit it; returns the Report."""
    return audit(parse_plan(json.loads(json.dumps(doc)), "test.json"), **kw)


def pairs(report):
    return {(f.rule_id, f.address) for f in report.findings}


def gaps(report):
    return {(u.rule_id, u.address) for u in report.unknowns}


@pytest.fixture
def demo_doc():
    return json.loads((CORPUS / "demo_plan.json").read_text(encoding="utf-8"))
