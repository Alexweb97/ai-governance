"""SQL guard: declarative rules evaluated on statements parsed by sqlglot (hooks/sql_guard.py)."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hooks"))

sqlglot = pytest.importorskip("sqlglot")
import sql_guard  # noqa: E402

CFG = json.loads((ROOT / "policy" / "policy.json").read_text())["tool_guard"]


def decide(text, shell=True, cfg=CFG):
    out = sql_guard.check(text, cfg, shell, lambda r: r.get("reason", ""), lambda k, **kw: f"{k}:{kw}")
    return out[0] if out else None


@pytest.mark.parametrize("command,expected", [
    # parity with the former regex rules
    ('psql -c "DROP TABLE orders"', "deny"),
    ('psql -c "drop database prod"', "deny"),
    ("psql -c 'TRUNCATE staging.events'", "deny"),
    ('psql -c "GRANT SELECT ON t TO bob"', "deny"),
    ('psql -c "REVOKE ALL ON t FROM bob"', "deny"),
    ("psql -c \"ALTER USER bob WITH PASSWORD 'x'\"", "deny"),
    ('psql -c "DELETE FROM orders"', "deny"),
    ('psql -c "DELETE FROM orders WHERE id = 3"', None),
    ('psql -c "UPDATE orders SET paid = true"', "deny"),
    ('psql -c "UPDATE orders SET paid = true WHERE id = 3"', None),
    ("psql -c 'SELECT count(*) FROM orders'", None),
    ('psql -c "select * from public.patients"', "ask"),
    # what the regex could not see
    ('psql -c "DrOp/**/TABLE orders"', "deny"),                      # comment between keywords
    ('psql -c "SELECT 1; DROP TABLE orders"', "deny"),                # second statement
    ("psql -c \"DELETE FROM orders WHERE note = 'x'; DELETE FROM items\"", "deny"),  # 2nd DELETE has no WHERE
    ('psql -c "WITH x AS (SELECT * FROM customers) SELECT * FROM x"', "ask"),  # table inside a CTE
    ('psql -c "SELECT * FROM \\"Customers\\""', "ask"),               # quoted identifier
    ("psql <<'SQL'\nBEGIN;\nDELETE FROM orders;\nCOMMIT;\nSQL", "deny"),  # heredoc
    ("echo DROP TABLE orders | psql", "deny"),                        # unquoted SQL
    ("python -c \"cur.execute('DELETE FROM orders')\"", "deny"),      # SQL embedded in code
    ('duckdb db.duckdb "UPDATE t SET a = 1" && echo done', "deny"),
    # prose must not trigger anything
    ('git commit -m "update the docs"', None),
    ('git commit -m "delete files older than 3 days"', None),
    ('git commit -m "drop support for python 3.8"', None),
    ('git commit -m "select the right file"', None),
    ('git commit -m "create a new branch with care"', None),
    ("ls -la", None),
    # programs whose subcommands are SQL verbs, and commit messages (false positives found on 2026-12-02)
    ("kubectl delete pod x", None),
    ("helm delete my-release", None),
    ("gh release delete v1", None),
    ("truncate -s 0 app.log", None),
    ('git commit -m "delete old logs"', None),
    ('git commit -m "Truncate long lines in output"', None),
    ('git commit -m "grant access to bob"', None),
    ('git commit -m "Revoke stale tokens"', None),
    ('git commit -m "update user set of fixtures"', None),
    ('git commit -m "select from customers list"', None),
    ('git commit -m "drop table support in v2"', None),
    # still caught
    ("psql -c 'delete from orders'", "deny"),
    ("psql -c \"alter user bob with password 'x'\"", "deny"),
    ('psql -c "GRANT admin TO bob"', "deny"),
    ('psql -c "DROP TABLE IF EXISTS a, b CASCADE"', "deny"),
    ('psql -c "TRUNCATE TABLE ONLY staging.events RESTART IDENTITY"', "deny"),
    ("psql <<'SQL'\ndelete from orders;\nSQL", "deny"),
    ("printf 'DELETE FROM orders' | psql", "deny"),
    ("grep -n 'customers' src/app.py", None),
])
def test_bash(command, expected):
    assert decide(command) == expected


@pytest.mark.parametrize("sql,expected", [
    ("TRUNCATE staging.events", "deny"),
    ("select * from public.patients", "ask"),
    ("SELECT id FROM orders o JOIN users u ON u.id = o.user_id", "ask"),
    ("INSERT INTO contacts (email) VALUES ('x')", "ask"),
    ("MERGE INTO customers c USING s ON c.id = s.id WHEN MATCHED THEN DELETE", "ask"),
    ("ALTER TABLE orders ADD COLUMN note text", None),
    ("SELECT count(*) FROM orders", None),
])
def test_mcp(sql, expected):
    assert decide(sql, shell=False) == expected


def test_reason_names_the_statement():
    out = sql_guard.check('psql -c "DELETE FROM orders"', CFG, True, lambda r: r["reason"], lambda k, **kw: k)
    assert out == ("deny", "DELETE without a WHERE clause", "sql_dml_without_where")


def test_new_rule_needs_no_regex():
    cfg = {**CFG, "sql_rules": [*CFG["sql_rules"], {"statement": "COPY", "decision": "ask", "reason": "Export"}]}
    assert decide("psql -c \"COPY orders TO '/tmp/o.csv'\"", cfg=cfg) == "ask"
    assert decide("psql -c \"COPY orders TO '/tmp/o.csv'\"") is None


def test_legacy_regex_rules_still_apply():
    cfg = {"sql_deny": [{"regex": r"(?i)\bVACUUM\b", "reason": "no"}]}
    assert decide('psql -c "VACUUM FULL"', cfg=cfg) == "deny"


def test_legacy_switch_disables_without_where():
    cfg = {**CFG, "sql_deny_dml_without_where": False}
    assert decide('psql -c "DELETE FROM orders"', cfg=cfg) is None


def test_schema_qualified_pii_table():
    cfg = {**CFG, "pii_tables": ["crm.leads"]}
    assert decide('psql -c "SELECT * FROM crm.leads"', cfg=cfg) == "ask"
    assert decide('psql -c "SELECT * FROM staging.leads"', cfg=cfg) is None


def _python_without_sqlglot():
    py = shutil.which("python3", path="/usr/bin")
    if not py:
        return None
    r = subprocess.run([py, "-I", "-c", "import sqlglot"], capture_output=True)
    return py if r.returncode else None


@pytest.mark.skipif(_python_without_sqlglot() is None, reason="no system python without sqlglot")
def test_missing_parser_asks_instead_of_allowing(tmp_path):
    env = {"CLAUDE_GOV_POLICY": str(ROOT / "policy" / "policy.json"),
           "CLAUDE_GOV_AUDIT_LOG": str(tmp_path / "audit.jsonl"),
           "CLAUDE_GOV_CONFIG_DIR": str(tmp_path / "config"), "PATH": "/usr/bin:/bin"}
    payload = {"tool_name": "Bash", "tool_input": {"command": 'psql -c "DELETE FROM orders"'}, "cwd": str(tmp_path)}
    r = subprocess.run([_python_without_sqlglot(), str(ROOT / "hooks" / "guard_tool.py")],
                       input=json.dumps(payload), capture_output=True, text=True, env=env, timeout=20)
    out = json.loads(r.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask" and "sqlglot" in out["permissionDecisionReason"]
