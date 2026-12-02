"""Console › Journal: every audit log (current and rotated), filters, sessions, summary and exports."""
import csv
import gzip
import io
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "admin"))

from govadmin import journal  # noqa: E402

HOOKS = [
    {"ts": "2026-11-20T09:00:00+00:00", "event": "PreToolUse", "decision": "deny", "rule": "sql_dml_without_where",
     "reason": "DELETE without a WHERE clause", "tool_name": "Bash", "session_id": "old", "cwd": "/w/a",
     "target": "psql -c ..."},
    {"ts": "2026-12-01T10:00:00+00:00", "event": "SessionStart", "session_id": "s1", "cwd": "/w/b", "source": "startup"},
    {"ts": "2026-12-01T10:01:00+00:00", "event": "PreToolUse", "decision": "pass", "tool_name": "Read",
     "session_id": "s1", "cwd": "/w/b", "target": "src/app.py"},
    {"ts": "2026-12-01T10:02:00+00:00", "event": "PreToolUse", "decision": "deny", "rule": "sensitive_paths",
     "reason": "Sensitive file", "tool_name": "Read", "session_id": "s1", "cwd": "/w/b", "target": "=cmd|' /C calc'!A0"},
    {"ts": "2026-12-01T10:03:00+00:00", "event": "PreToolUse", "decision": "ask", "rule": "bash_ask",
     "reason": "Publishing code (git push)", "tool_name": "Bash", "session_id": "s1", "cwd": "/w/b",
     "target": "git push origin x"},
    {"ts": "2026-12-01T10:04:00+00:00", "event": "PreToolUse", "decision": "pass", "c3": True, "provider": "trusted",
     "tool_name": "Read", "session_id": "s2", "cwd": "/w/c", "target": "offer.md"},
]
PROXY = [
    {"ts": "2026-12-01T10:01:30+00:00", "event": "pii_pseudonymized", "session_id": "s1", "model": "claude",
     "provider": "claude", "counts": {"EMAIL": 2, "SECRET_AWS_KEY": 1}, "total": 3},
    {"ts": "2026-12-01T11:00:00+00:00", "event": "config_rejected", "error": "invalid policy.json: x"},
]
SETTINGS = [{"ts": "2026-12-01T12:00:00+00:00", "event": "settings_changed", "component": "console",
             "details_text": "SIRET: on -> off", "reduces": True}]


@pytest.fixture
def logs(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    (d / "hooks-audit.jsonl").write_text("".join(json.dumps(e) + "\n" for e in HOOKS[1:]) + "not json\n")
    with gzip.open(d / "hooks-audit.jsonl.1.gz", "wt") as f:  # rotated by logrotate
        f.write(json.dumps(HOOKS[0]) + "\n")
    (d / "proxy-audit.jsonl").write_text("".join(json.dumps(e) + "\n" for e in PROXY))
    journal._cache.clear()
    return d


def query(logs, **kw):
    return journal.select(journal.load(logs, SETTINGS), **kw)


def test_reads_rotated_logs_newest_first(logs):
    events = journal.load(logs, SETTINGS)
    assert len(events) == 9 and events[0]["event"] == "settings_changed" and events[-1]["session"] == "old"


def test_routine_hidden_by_default(logs):
    matched, _ = query(logs)
    assert {e["kind"] for e in matched} == {"deny", "ask", "pseudo", "c3", "config"}
    assert len(query(logs, routine=True)[0]) == 9


def test_period_and_kind_filters(logs):
    matched, period = query(logs, since="2026-12-01T00:00:00Z", kinds=["deny"])
    assert [e["rule"] for e in matched] == ["sensitive_paths"]
    assert all(e["ts"] >= "2026-12-01" for e in period)
    assert len(query(logs, until="2026-11-21T00:00:00Z")[0]) == 1


def test_session_timeline_includes_routine_and_proxy(logs):
    matched, _ = query(logs, session="s1")
    assert [e["event"] for e in reversed(matched)] == [
        "SessionStart", "PreToolUse", "pii_pseudonymized", "PreToolUse", "PreToolUse"]


def test_search_rule_tool(logs):
    assert [e["rule"] for e in query(logs, q="git push")[0]] == ["bash_ask"]
    assert len(query(logs, rule="sensitive_paths")[0]) == 1
    assert {e["tool"] for e in query(logs, tool="Bash")[0]} == {"Bash"}


def test_facets_and_summary(logs):
    _, period = query(logs)
    f = journal.facets(period)
    assert f["kinds"]["deny"] == 2 and f["rules"]["bash_ask"] == 1
    s1 = next(s for s in f["sessions"] if s["id"] == "s1")
    assert s1["denied"] == 1 and s1["cwd"] == "/w/b"
    assert next(s for s in f["sessions"] if s["id"] == "s2")["c3"]
    s = journal.summary(period)
    assert (s["denied"], s["confirmations"], s["c3"]) == (2, 1, 1)
    assert s["pseudonymized_requests"] == 1 and s["pseudonymized_types"] == {"EMAIL": 1, "SECRET_AWS_KEY": 1}
    assert s["protection_reduced"] == 1 and s["rejected_policies"] == 1


def test_csv_export_neutralizes_formulas(logs):
    matched, _ = query(logs)
    rows = list(csv.reader(io.StringIO("".join(journal.to_csv(matched)))))
    assert rows[0] == list(journal.CSV_COLUMNS)
    target = next(r[9] for r in rows[1:] if r[5] == "sensitive_paths")
    assert target.startswith("'=")
    assert any("EMAILx2;SECRET_AWS_KEYx1" in r for r in rows)


def test_cache_follows_file_changes(logs):
    assert len(journal.load(logs)) == 8
    with open(logs / "proxy-audit.jsonl", "a") as f:
        f.write(json.dumps({"ts": "2026-12-02T00:00:00+00:00", "event": "config_reloaded", "terms": 3}) + "\n")
    assert len(journal.load(logs)) == 9


def test_api_journal_and_export(tmp_path, monkeypatch, logs):
    pytest.importorskip("fastapi")
    pytest.importorskip("multipart")
    from fastapi.testclient import TestClient
    webapp = tmp_path / "webapp"
    webapp.mkdir()
    (webapp / "index.html").write_text("<!doctype html>")
    pwd = "p" * 20
    for k, v in {"ADMIN_PASSWORD": pwd, "GOV_CONFIG_DIR": str(tmp_path / "config"),
                 "CLIENTS_DIR": str(tmp_path / "clients"), "GOV_LOG_DIR": str(logs),
                 "PROXY_URL": "http://127.0.0.1:9", "WEBAPP_DIR": str(webapp),
                 "POLICY_PATH": str(ROOT / "policy" / "policy.json")}.items():
        monkeypatch.setenv(k, v)
    sys.modules.pop("govadmin.main", None)
    import govadmin.main
    c = TestClient(govadmin.main.app)
    assert c.get("/api/journal").status_code == 401
    assert c.post("/api/session", json={"password": pwd}).status_code == 200
    r = c.get("/api/journal", params={"kinds": "deny,ask", "limit": 1}).json()
    assert r["total"] == 3 and len(r["items"]) == 1 and r["summary"]["denied"] == 2
    assert c.get("/api/journal", params={"session": "s1"}).json()["total"] == 5
    e = c.get("/api/journal/export", params={"format": "csv", "kinds": "deny"})
    assert e.status_code == 200 and "attachment" in e.headers["content-disposition"] and e.text.count("\n") == 3
    assert c.get("/api/journal/export", params={"format": "xml"}).status_code == 400
