import datetime as dt
import json

import pytest
from conftest import run

from tf_plan_lint.config import (
    ConfigError,
    Suppression,
    baseline_document,
    load_baseline,
    load_config,
    parse_config,
)


def test_suppression_requires_reason():
    with pytest.raises(ConfigError, match="reason"):
        parse_config({"suppress": [{"rule": "TPL052"}]})
    with pytest.raises(ConfigError, match="reason"):
        parse_config({"suppress": [{"rule": "TPL052", "reason": "  "}]})


@pytest.mark.parametrize("data,msg", [
    ({"fail_on": "severe"}, "fail_on"),
    ({"min_severity": 3}, "min_severity"),
    ({"bogus": 1}, "unknown key"),
    ({"suppress": {"rule": "x"}}, "array"),
    ({"suppress": [{"reason": "because"}]}, "rule id"),
    ({"suppress": [{"rule": "TPL001", "reason": "ok ok", "extra": 1}]}, "unknown key"),
    ({"suppress": [{"rule": "TPL001", "reason": "ok ok", "expires": "soon"}]}, "date"),
    ({"changed_only": "yes"}, "changed_only"),
])
def test_config_validation(data, msg):
    with pytest.raises(ConfigError, match=msg):
        parse_config(data)


def test_load_config_toml(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text('fail_on = "critical"\n[[suppress]]\nrule = "TPL05*"\naddress = "module.network.*"\n'
                 'reason = "edge LB logs ship through a firehose"\nexpires = 2099-01-01\n', encoding="utf-8")
    cfg = load_config(p)
    assert cfg.fail_on == "critical"
    assert cfg.suppressions[0].expires == dt.date(2099, 1, 1)


def test_load_config_errors(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "nope.toml")
    bad = tmp_path / "bad.toml"
    bad.write_text("fail_on = ", encoding="utf-8")
    with pytest.raises(ConfigError, match="TOML"):
        load_config(bad)


def test_suppression_glob_applies_and_keeps_reason(demo_doc):
    cfg = parse_config({"suppress": [{"rule": "TPL052", "address": "module.network.*", "reason": "logs elsewhere"}]})
    report = run(demo_doc, config=cfg)
    assert "TPL052" not in {f.rule_id for f in report.findings}
    assert [(f.rule_id, r) for f, r in report.suppressed] == [("TPL052", "logs elsewhere")]


def test_expired_suppression_not_applied(demo_doc):
    cfg = parse_config({"suppress": [{"rule": "TPL052", "reason": "temporary", "expires": "2020-01-01"}]})
    report = run(demo_doc, config=cfg, today=dt.date(2026, 1, 1))
    assert "TPL052" in {f.rule_id for f in report.findings}
    assert any("expired" in w for w in report.warnings)


def test_suppression_matches():
    from tf_plan_lint.model import Finding

    f = Finding("TPL010", "critical", "t", "module.a.aws_security_group.x", "module.a", "create", "m", "fix", "network")
    assert Suppression("TPL01*", "module.a.*", "r").matches(f)
    assert not Suppression("TPL011", "*", "r").matches(f)


@pytest.mark.parametrize("fail_on,code", [("critical", 1), ("high", 1), ("info", 1)])
def test_thresholds(demo_doc, fail_on, code):
    assert run(demo_doc, fail_on=fail_on).exit_code == code


def test_threshold_passes_when_only_lower_findings():
    from conftest import BUILDER as bc

    doc = bc.plan(bc.lb("aws_lb.web", []))
    assert run(doc, fail_on="medium").exit_code == 0
    assert run(doc, fail_on="low").exit_code == 1


def test_min_severity_hides_but_counts(demo_doc):
    report = run(demo_doc, min_severity="high")
    assert all(f.severity in ("high", "critical") for f in report.findings)
    assert report.below_min > 0


def test_baseline_roundtrip(tmp_path, demo_doc):
    first = run(demo_doc)
    p = tmp_path / "baseline.json"
    p.write_text(json.dumps(baseline_document(first.all_findings)), encoding="utf-8")
    second = run(demo_doc, baseline=load_baseline(p))
    assert not second.findings and len(second.baselined) == len(first.findings)
    assert second.exit_code == 0


@pytest.mark.parametrize("content,msg", [("[]", "findings"), ("{", "JSON"), ('{"findings": [{}]}', "fingerprint")])
def test_baseline_errors(tmp_path, content, msg):
    p = tmp_path / "b.json"
    p.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError, match=msg):
        load_baseline(p)
