"""Console › Policy screen: validation of each policy, deployment drift, readable summary."""
import copy
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "admin"))

from govadmin import policy_view  # noqa: E402

POLICY = ROOT / "policy" / "policy.json"
OK_PROXY = {"reachable": True, "config_error": None}


@pytest.fixture
def deployed(tmp_path, monkeypatch):
    """A faithful copy of what `make hooks` installs, in a temporary prefix."""
    d = tmp_path / "opt"
    (d / "hooks" / "_vendor" / "sqlglot-30.36.0.dist-info").mkdir(parents=True)
    (d / "policy").mkdir()
    for f in (ROOT / "hooks").glob("*.py"):
        shutil.copy(f, d / "hooks" / f.name)
    shutil.copy(ROOT / "proxy" / "app" / "pii.py", d / "hooks" / "pii.py")
    shutil.copy(POLICY, d / "policy" / "policy.json")
    monkeypatch.setattr(policy_view, "DEPLOYED_DIR", d)
    return d


def ids(rep):
    return [p["id"] for p in rep["problems"]]


def test_core_engine_loads():
    assert policy_view.core() is not None and policy_view.core().validate_policy


def test_in_sync_deployment_has_no_problem(deployed):
    rep = policy_view.report(POLICY, {}, OK_PROXY)
    assert rep["problems"] == [], rep["problems"]
    assert {f["state"] for f in rep["deployment"]["files"]} == {"same"}
    assert "hooks/sql_guard.py" in {f["path"] for f in rep["deployment"]["files"]}


def test_drift_and_missing_files_reported(deployed):
    (deployed / "hooks" / "sql_guard.py").unlink()
    (deployed / "hooks" / "guard_tool.py").write_text("# old version\n")
    rep = policy_view.report(POLICY, {}, OK_PROXY)
    states = {f["path"]: f["state"] for f in rep["deployment"]["files"]}
    assert states["hooks/sql_guard.py"] == "missing" and states["hooks/guard_tool.py"] == "differs"
    assert ids(rep) == ["deploy_drift"]


def test_missing_sqlglot_reported(deployed):
    shutil.rmtree(deployed / "hooks" / "_vendor")
    assert ids(policy_view.report(POLICY, {}, OK_PROXY)) == ["sqlglot_missing"]


def test_invalid_deployed_policy_is_danger(deployed):
    p = json.loads(POLICY.read_text())
    p["tool_guard"].pop("c3_markers")
    (deployed / "policy" / "policy.json").write_text(json.dumps(p))
    rep = policy_view.report(POLICY, {}, OK_PROXY)
    assert ids(rep) == ["hooks_invalid", "deploy_drift"]
    assert "c3_markers" in rep["problems"][0]["detail"] and rep["problems"][0]["tone"] == "danger"


def test_invalid_repo_policy_and_proxy_rejection(tmp_path, monkeypatch):
    monkeypatch.setattr(policy_view, "DEPLOYED_DIR", None)
    p = json.loads(POLICY.read_text())
    p["pii"]["patterns"].append({"type": "X", "regex": "(unclosed"})
    bad = tmp_path / "policy.json"
    bad.write_text(json.dumps(p))
    rep = policy_view.report(bad, {}, {"reachable": True, "config_error": "invalid policy.json: …"})
    assert ids(rep) == ["proxy_rejected", "repo_invalid"]
    assert rep["deployment"]["visible"] is False and rep["hooks"] is None


def test_unreadable_policy(tmp_path, monkeypatch):
    monkeypatch.setattr(policy_view, "DEPLOYED_DIR", None)
    bad = tmp_path / "policy.json"
    bad.write_text("{not json")
    rep = policy_view.report(bad, {}, OK_PROXY)
    assert ids(rep) == ["repo_invalid"] and "unreadable" in rep["problems"][0]["detail"] and rep["summary"] is None


def test_summary_and_console_changes(monkeypatch):
    monkeypatch.setattr(policy_view, "DEPLOYED_DIR", None)
    overrides = {"mask_types": {"SIRET": False}, "pii_tables": ["leads"], "decisions": {"pii_tables_decision": "deny"}}
    s = policy_view.report(POLICY, overrides, OK_PROXY)["summary"]
    assert {"pii.patterns.SIRET", "tool_guard.pii_tables", "tool_guard.pii_tables_decision"} <= set(s["changed"])
    siret = next(t for t in s["detection"]["types"] if t["type"] == "SIRET")
    assert siret["enabled"] is False
    assert s["detection"]["types"][0]["type"].startswith("SECRET_")  # secrets listed first
    g = s["guardrails"]
    assert g["pii_tables"] == ["leads"] and g["decisions"]["pii_tables_decision"] == "deny"
    sql = {tuple(r["statement"]): r for r in g["sql_rules"]}
    assert sql[("DELETE", "UPDATE")]["without_where"] and sql[("DELETE", "UPDATE")]["reason"]["fr"]
    assert g["c3_markers"]["folders"] and s["hooks"]["fail_mode"] == "closed"


def test_reports_policy_without_core(monkeypatch):
    monkeypatch.setattr(policy_view, "DEPLOYED_DIR", None)
    monkeypatch.setattr(policy_view, "core", lambda: None)
    rep = policy_view.report(POLICY, {}, OK_PROXY)
    assert rep["repo"]["unchecked"] and rep["problems"] == [] and rep["summary"]


def test_api_policy_and_status(tmp_path, monkeypatch, deployed):
    pytest.importorskip("fastapi")
    pytest.importorskip("multipart")
    from fastapi.testclient import TestClient
    webapp = tmp_path / "webapp"
    webapp.mkdir()
    (webapp / "index.html").write_text("<!doctype html>")
    pwd = "p" * 20
    for k, v in {"ADMIN_PASSWORD": pwd, "GOV_CONFIG_DIR": str(tmp_path / "config"),
                 "CLIENTS_DIR": str(tmp_path / "clients"), "GOV_LOG_DIR": str(tmp_path / "logs"),
                 "PROXY_URL": "http://127.0.0.1:9", "WEBAPP_DIR": str(webapp), "POLICY_PATH": str(POLICY)}.items():
        monkeypatch.setenv(k, v)
    sys.modules.pop("govadmin.main", None)
    import govadmin.main
    c = TestClient(govadmin.main.app)
    assert c.get("/api/policy").status_code == 401
    assert c.post("/api/session", json={"password": pwd}).status_code == 200
    r = c.get("/api/policy").json()
    assert r["proxy"]["reachable"] is False and r["summary"]["guardrails"]["sql_rules"] and r["raw"]["tool_guard"]
    (deployed / "hooks" / "guard_tool.py").write_text("# old\n")
    assert [p["id"] for p in c.get("/api/status").json()["policy_problems"]] == ["deploy_drift"]


def test_summary_lists_shell_rules(monkeypatch):
    monkeypatch.setattr(policy_view, "DEPLOYED_DIR", None)
    rules = policy_view.report(POLICY, {}, OK_PROXY)["summary"]["guardrails"]["shell_rules"]
    assert rules and not any(r["regex"] for r in rules)
    dbt = next(r for r in rules if r["command"] == "dbt")
    assert dbt["options"] and dbt["decision"] == "ask" and dbt["reason"]["fr"]
