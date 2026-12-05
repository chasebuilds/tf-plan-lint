import io
import json

import pytest
from conftest import BUILDER as bc
from conftest import CORPUS

from tf_plan_lint import __version__
from tf_plan_lint.cli import main

DEMO = str(CORPUS / "demo_plan.json")


@pytest.fixture
def clean_plan(tmp_path):
    p = tmp_path / "clean.json"
    p.write_text((CORPUS / "s01_clean_stack.json").read_text(encoding="utf-8"), encoding="utf-8")
    return str(p)


@pytest.fixture(autouse=True)
def _isolate_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def test_check_findings_exit_1(capsys):
    assert main(["check", DEMO]) == 1
    assert "Result: FAIL" in capsys.readouterr().out


def test_check_clean_exit_0(clean_plan, capsys):
    assert main(["check", clean_plan]) == 0
    assert "Result: PASS" in capsys.readouterr().out


def test_fail_on_critical_still_fails_demo():
    assert main(["check", DEMO, "--fail-on", "critical"]) == 1


def test_fail_on_threshold_passes_low_only(tmp_path):
    p = tmp_path / "lb.json"
    p.write_text(json.dumps(bc.plan(bc.lb("aws_lb.web", []))), encoding="utf-8")
    assert main(["check", str(p)]) == 0
    assert main(["check", str(p), "--fail-on", "low"]) == 1


@pytest.mark.parametrize("argv", [
    [], ["bogus"], ["check"], ["check", "x.json", "--format", "pdf"], ["check", "x.json", "--fail-on", "huge"],
])
def test_usage_errors_exit_2(argv):
    assert main(argv) == 2


def test_missing_file_exit_2(capsys):
    assert main(["check", "does-not-exist.json"]) == 2
    assert "error: cannot read" in capsys.readouterr().err


def test_state_json_exit_2(tmp_path, capsys):
    p = tmp_path / "state.json"
    p.write_text('{"format_version": "1.0", "values": {"root_module": {}}}', encoding="utf-8")
    assert main(["check", str(p)]) == 2
    assert "state JSON" in capsys.readouterr().err


def test_unknown_rule_exit_2():
    assert main(["check", DEMO, "--rule", "TPL999"]) == 2
    assert main(["rules", "TPL999"]) == 2


def test_bad_config_exit_2(tmp_path):
    cfg = tmp_path / "c.toml"
    cfg.write_text('[[suppress]]\nrule = "TPL052"\n', encoding="utf-8")
    assert main(["check", DEMO, "--config", str(cfg)]) == 2


def test_default_config_discovered(tmp_path):
    (tmp_path / ".tf-plan-lint.toml").write_text('fail_on = "critical"\n[[suppress]]\nrule = "*"\n'
                                                 'reason = "accept everything for this test"\n', encoding="utf-8")
    assert main(["check", DEMO]) == 0
    assert main(["check", DEMO, "--no-config"]) == 1


@pytest.mark.parametrize("fmt,probe", [("json", '"findings"'), ("sarif", '"2.1.0"'), ("markdown", "## tf-plan-lint"),
                                       ("html", "<!doctype html>"), ("text", "Result:")])
def test_output_file(tmp_path, fmt, probe):
    out = tmp_path / f"r.{fmt}"
    assert main(["check", DEMO, "-f", fmt, "-o", str(out)]) == 1
    assert probe in out.read_text(encoding="utf-8")


def test_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO((CORPUS / "demo_plan.json").read_text(encoding="utf-8")))
    assert main(["check", "-", "-f", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["plan"]["source"] == "stdin"


def test_baseline_flow(tmp_path):
    base = tmp_path / "base.json"
    assert main(["check", DEMO, "--write-baseline", str(base)]) == 0
    assert main(["check", DEMO, "--baseline", str(base)]) == 0
    assert main(["check", DEMO, "--baseline", str(tmp_path / "missing.json")]) == 2


def test_changed_only_flag(tmp_path):
    p = tmp_path / "noop.json"
    p.write_text(json.dumps(bc.plan(bc.sg("aws_security_group.x", [bc.ing(22)], actions=("no-op",),
                                          before={"name": "x"}))), encoding="utf-8")
    assert main(["check", str(p)]) == 1
    assert main(["check", str(p), "--changed-only"]) == 0


@pytest.mark.parametrize("fmt", ["text", "json", "markdown"])
def test_summary_command(capsys, fmt):
    assert main(["summary", DEMO, "-f", fmt]) == 0
    out = capsys.readouterr().out
    assert "aws_s3_bucket.old_reports" in out


def test_rules_command(capsys):
    assert main(["rules", "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data) >= 20 and data[0]["id"] == "TPL001"
    assert main(["rules", "TPL010"]) == 0
    assert "TPL010" in capsys.readouterr().out
    assert main(["rules", "-f", "markdown"]) == 0


@pytest.mark.parametrize("fmt", ["text", "json", "markdown"])
def test_eval_command(capsys, fmt):
    assert main(["eval", "-f", fmt]) == 0
    assert "TPL001" in capsys.readouterr().out


def test_eval_bad_corpus(tmp_path):
    assert main(["eval", "--corpus", str(tmp_path)]) == 2


def test_eval_mismatch_exit_1(tmp_path):
    (tmp_path / "manifest.json").write_text(json.dumps({"cases": [{
        "id": "x", "file": "x.json", "kind": "planted", "description": "wrong on purpose",
        "expected": [["TPL001", "aws_s3_bucket.nope"]]}]}), encoding="utf-8")
    (tmp_path / "x.json").write_text(json.dumps(bc.plan()), encoding="utf-8")
    assert main(["eval", "--corpus", str(tmp_path)]) == 1


def test_demo_writes_all_formats(tmp_path, capsys):
    out = tmp_path / "demo"
    assert main(["demo", "--out", str(out)]) == 0
    names = sorted(p.name for p in out.iterdir())
    assert names == ["demo-plan.json", "report.html", "report.json", "report.md", "report.sarif", "report.txt"]
    assert "Result: FAIL" in capsys.readouterr().out


def test_version(capsys):
    assert main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out


def test_module_entry_point():
    import subprocess
    import sys

    res = subprocess.run([sys.executable, "-m", "tf_plan_lint", "rules", "TPL001"], capture_output=True, text=True,
                         cwd=str(CORPUS.parents[1]))
    assert res.returncode == 0 and "TPL001" in res.stdout
