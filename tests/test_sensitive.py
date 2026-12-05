"""Sensitive values must never appear in any output format."""

import json

import pytest
from conftest import BUILDER as bc
from conftest import run

from tf_plan_lint.cli import main
from tf_plan_lint.html_report import to_html
from tf_plan_lint.render import summary_markdown, summary_text, to_json, to_markdown, to_sarif, to_text

CANARY = "CANARY-SENSITIVE-7f3a"


def canary_plan():
    """Sensitive canaries in a resource, a policy, an output, prior state, drift and a variable."""
    db = bc.db("aws_db_instance.main", actions=("update",), before=bc.db_after("main", password=CANARY),
               password=CANARY, publicly_accessible=True)
    pol = bc.iam("aws_iam_policy.p", json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*",
                                                                "Sid": CANARY}]}))
    pol["change"]["after_sensitive"] = {"policy": True}
    sg_name = bc.sg(f"aws_security_group.{'x'}", [bc.ing(22)])
    sg_name["change"]["after"]["description"] = CANARY
    sg_name["change"]["after_sensitive"] = {"description": True}
    drift = bc.drift_entry("aws_db_instance.main", {"password": CANARY}, {"password": CANARY})
    drift["change"]["before_sensitive"] = {"password": True}
    drift["change"]["after_sensitive"] = {"password": True}
    doc = bc.plan(db, pol, sg_name, outputs=[bc.out("db_password", CANARY, sensitive=True, refs=["var.p"]),
                                              bc.out("api_token", CANARY, sensitive=True)],
                  drift=[drift], variables={"db_password": {"value": CANARY}})
    assert CANARY in json.dumps(doc)
    return doc


RENDERERS = [to_text, to_json, to_sarif, to_markdown, to_html]


@pytest.mark.parametrize("render", RENDERERS, ids=lambda r: r.__name__)
def test_no_canary_in_report(render):
    report = run(canary_plan())
    assert report.findings  # the plan is not empty of findings
    assert CANARY not in render(report)


def test_sensitive_policy_is_unknown_not_finding():
    report = run(canary_plan())
    assert ("TPL030", "aws_iam_policy.p") in {(u.rule_id, u.address) for u in report.unknowns}


def test_no_canary_in_summary():
    from tf_plan_lint.plan import parse_plan
    from tf_plan_lint.summary import summarize

    s = summarize(parse_plan(canary_plan()))
    assert CANARY not in json.dumps(s) + summary_text(s) + summary_markdown(s)


@pytest.mark.parametrize("fmt", ["text", "json", "sarif", "markdown", "html"])
def test_no_canary_via_cli(tmp_path, capsys, fmt):
    p = tmp_path / "plan.json"
    p.write_text(json.dumps(canary_plan()), encoding="utf-8")
    main(["check", str(p), "--format", fmt, "--no-config"])
    out = capsys.readouterr()
    assert CANARY not in out.out + out.err


def test_no_canary_in_summary_cli_or_baseline(tmp_path, capsys):
    p = tmp_path / "plan.json"
    p.write_text(json.dumps(canary_plan()), encoding="utf-8")
    base = tmp_path / "base.json"
    main(["summary", str(p), "--format", "json"])
    main(["check", str(p), "--no-config", "--write-baseline", str(base)])
    out = capsys.readouterr()
    assert CANARY not in out.out + out.err + base.read_text(encoding="utf-8")
