import json
import re

import pytest
from conftest import BUILDER as bc
from conftest import run

from tf_plan_lint.config import parse_config
from tf_plan_lint.html_report import to_html
from tf_plan_lint.model import RULES
from tf_plan_lint.render import to_json, to_markdown, to_sarif, to_text
from tf_plan_lint.summary import change_line, summarize


@pytest.fixture
def report(demo_doc):
    cfg = parse_config({"suppress": [{"rule": "TPL052", "reason": "edge logs shipped elsewhere"}]})
    return run(demo_doc, config=cfg)


def test_text_report(report):
    text = to_text(report)
    assert "Destructive changes" in text and "Result: FAIL" in text
    assert text.index("DELETE") < text.index("Findings:")
    assert "Unknown at plan time" in text and "suppressed TPL052" in text


def test_json_report_shape(report):
    data = json.loads(to_json(report))
    assert data["result"]["status"] == "fail" and data["result"]["exit_code"] == 1
    assert data["suppressed"][0]["reason"] == "edge logs shipped elsewhere"
    assert {"fingerprint", "rule_id", "address", "fix"} <= set(data["findings"][0])
    assert data["unknowns"][0]["rule_id"] == "TPL022"


def test_sarif_structure(report):
    doc = json.loads(to_sarif(report))
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    run_ = doc["runs"][0]
    rules = run_["tool"]["driver"]["rules"]
    assert len(rules) == len(RULES)
    for res in run_["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note")
        assert res["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
    suppressed = [r for r in run_["results"] if "suppressions" in r]
    assert suppressed and suppressed[0]["suppressions"][0]["justification"]


def test_sarif_baseline_state(demo_doc):
    first = run(demo_doc)
    fp = {first.findings[0].fingerprint}
    doc = json.loads(to_sarif(run(demo_doc, baseline=fp)))
    states = {r["baselineState"] for r in doc["runs"][0]["results"]}
    assert states == {"new", "unchanged"}


def test_markdown_report(report):
    md = to_markdown(report)
    assert md.startswith("## tf-plan-lint: FAIL")
    assert "| Severity | Rule | Resource | Problem | Fix |" in md
    assert "<details><summary>Unknown at plan time" in md and "Suppressed (1)" in md


def test_markdown_escapes_pipes():
    doc = bc.plan(bc.sg('aws_security_group.x["a|b"]', [bc.ing(22)]))
    md = to_markdown(run(doc))
    assert '`aws_security_group.x["a|b"]`' in md or "a\\|b" in md


def test_html_self_contained(report):
    html = to_html(report)
    assert html.startswith("<!doctype html>")
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", html)
    assert "@import" not in html and "url(http" not in html and "fonts.googleapis" not in html
    assert "prefers-reduced-motion" in html and "prefers-color-scheme: dark" in html
    assert 'data-theme="dark"' in html and 'id="theme"' in html


def test_html_payload_cannot_break_out_of_script():
    doc = bc.plan(bc.sg('aws_security_group.x["</script><b>"]', [bc.ing(22)]))
    html = to_html(run(doc))
    payload = html.split('id="data">', 1)[1].split("</script>", 1)[0]
    assert "<" not in payload
    data = json.loads(payload)
    assert data["findings"][0]["address"].endswith('["</script><b>"]')


def test_summary_counts_and_order(demo_doc):
    from tf_plan_lint.plan import parse_plan

    s = summarize(parse_plan(demo_doc))
    assert s["by_action"]["replace"] == 1 and s["by_action"]["delete"] == 1
    assert [d["action"] for d in s["destructive"]] == ["delete", "replace"]
    assert s["modules"][0]["destructive"] >= s["modules"][-1]["destructive"]
    assert "1 to replace" in change_line(s)
    assert len(s["drift"]) == 1 and s["outputs"] == {"create": 3}


def test_change_line_empty():
    from tf_plan_lint.plan import parse_plan

    assert change_line(summarize(parse_plan(bc.plan()))) == "no resource changes"
