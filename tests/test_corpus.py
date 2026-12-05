import json

import pytest
from conftest import BUILDER, CORPUS, gaps, pairs, run

from tf_plan_lint.evaluate import evaluate, load_cases
from tf_plan_lint.model import RULES

CASES = load_cases(CORPUS)


def test_committed_corpus_matches_builder():
    files = BUILDER.build_all()
    on_disk = {p.name for p in CORPUS.glob("*.json")}
    assert on_disk == set(files)
    for name, doc in files.items():
        assert json.loads((CORPUS / name).read_text(encoding="utf-8")) == json.loads(json.dumps(doc)), name


def test_every_rule_is_planted():
    planted = {rid for c in CASES if c.kind == "planted" for rid, _ in c.expected}
    assert planted == set(RULES)


def test_corpus_has_every_kind():
    kinds = {c.kind for c in CASES}
    assert kinds == {"planted", "hard_negative", "safe", "unknown", "known_limit"}
    assert sum(c.kind == "hard_negative" for c in CASES) >= 10


@pytest.mark.parametrize("case", [c for c in CASES if c.kind != "known_limit"], ids=lambda c: c.id)
def test_case_exact(case):
    doc = json.loads((CORPUS / case.file).read_text(encoding="utf-8"))
    report = run(doc)
    assert pairs(report) == case.expected
    if case.expected_unknown is not None:
        assert gaps(report) == case.expected_unknown


@pytest.mark.parametrize("case", [c for c in CASES if c.kind == "known_limit"], ids=lambda c: c.id)
def test_known_limit_behaves_as_documented(case):
    doc = json.loads((CORPUS / case.file).read_text(encoding="utf-8"))
    found = pairs(run(doc))
    assert found == case.tool_expected
    assert found != case.expected, "a known limit that is fixed should move to the core corpus"


def test_evaluate_scores():
    res = evaluate(CORPUS)
    assert res["clean"]
    assert res["overall"]["precision"] == 1.0 and res["overall"]["recall"] == 1.0
    assert res["overall_with_known_limits"]["recall"] < 1.0
    assert len(res["per_rule"]) == len(RULES)


def test_fixtures_use_fake_account_only():
    import re

    for p in CORPUS.glob("*.json"):
        text = p.read_text(encoding="utf-8")
        assert set(re.findall(r"(?<!\d)\d{12}(?!\d)", text)) <= {"123456789012"}, p.name
        assert not re.search(r"AKIA[0-9A-Z]{16}", text)
