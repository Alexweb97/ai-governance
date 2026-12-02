"""policy.json: validation at load time and C3 markers shared by hooks, proxy and console."""
import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "proxy" / "app"))
sys.path.insert(0, str(ROOT / "admin"))

from pii import PolicyError, c3_marker_pattern, check_policy, validate_policy  # noqa: E402
from govadmin.projects import MARKER_WORD, c3_name_matcher  # noqa: E402

POLICY = json.loads((ROOT / "policy" / "policy.json").read_text())
W = MARKER_WORD  # never written literally: the live C3 lock matches it in any tool input


def test_shipped_policy_is_valid():
    assert validate_policy(POLICY) == []


@pytest.mark.parametrize("mutate,fragment", [
    (lambda p: p["pii"].pop("patterns"), "pii.patterns is missing"),
    (lambda p: p["tool_guard"].__setitem__("shell_rules", []), "tool_guard.shell_rules is missing"),
    (lambda p: p["tool_guard"]["shell_rules"].append({"command": "git", "flag_any": ["-f"]}), "unknown field(s) flag_any"),
    (lambda p: p["tool_guard"]["shell_rules"].append({"subcommand": "push"}), "needs a command"),
    (lambda p: p["tool_guard"]["sql_rules"].append({"statement": "COPY", "withoutwhere": True}), "unknown field(s) withoutwhere"),
    (lambda p: p["tool_guard"].pop("sensitive_paths"), "tool_guard.sensitive_paths is missing"),
    (lambda p: p["tool_guard"].pop("sql_rules"), "tool_guard.sql_rules is missing"),
    (lambda p: p["tool_guard"].pop("c3_markers"), "tool_guard.c3_markers is missing"),
    (lambda p: p["pii"]["patterns"].append({"type": "X", "regex": "(unclosed"}), "invalid regex"),
    (lambda p: p["tool_guard"].__setitem__("bash_ask", [{"regex": "[a-"}]), "tool_guard.bash_ask[0]: invalid regex"),
    (lambda p: p["tool_guard"]["sql_rules"].append({"statement": "COPY", "decision": "allow"}), "sql_rules[5]"),
    (lambda p: p["hooks"].__setitem__("fail_mode", "maybe"), "fail_mode"),
])
def test_broken_policy_is_rejected(mutate, fragment):
    p = copy.deepcopy(POLICY)
    mutate(p)
    with pytest.raises(PolicyError, match=None) as e:
        check_policy(p)
    assert fragment in str(e.value)


def test_all_problems_reported_at_once():
    p = copy.deepcopy(POLICY)
    p["pii"].pop("patterns")
    p["tool_guard"].pop("c3_markers")
    assert len(validate_policy(p)) == 2


def test_broken_policy_makes_hook_deny(tmp_path):
    p = copy.deepcopy(POLICY)
    p["tool_guard"].pop("sensitive_paths")
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(p))
    env = {**os.environ, "CLAUDE_GOV_POLICY": str(path), "CLAUDE_GOV_AUDIT_LOG": str(tmp_path / "a.jsonl"),
           "CLAUDE_GOV_CONFIG_DIR": str(tmp_path / "config")}
    payload = {"tool_name": "Read", "tool_input": {"file_path": "src/main.py"}, "cwd": str(tmp_path)}
    r = subprocess.run([sys.executable, str(ROOT / "hooks" / "guard_tool.py")], input=json.dumps(payload),
                       capture_output=True, text=True, env=env, timeout=20)
    out = json.loads(r.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and "sensitive_paths" in out["permissionDecisionReason"]


@pytest.mark.parametrize("text,expected", [
    (f"/srv/a/_{W}/offre.docx", True),
    (f"cat _{W}/prix.md", True),
    (f"/srv/a/_{W.upper()}/x", True),
    (f"/srv/a/_{W.capitalize()}/x", True),
    (f"memoire.{W}.pdf", True),
    (f"memoire.{W.upper()}.pdf", True),
    (f"/srv/a/x_{W}/y", False),
    (f"/srv/a/_{W}s/y", False),
    (f"memoire{W}.pdf", False),
    ("/srv/a/travail/notes.md", False),
])
def test_c3_marker_pattern(text, expected):
    assert bool(c3_marker_pattern(POLICY["tool_guard"]).search(text)) is expected


def test_legacy_marker_regex_still_honoured():
    assert c3_marker_pattern({"c3_marker_regex": r"/vault/"}).search("/srv/vault/x")


@pytest.mark.parametrize("name,expected", [
    (f"_{W}", True), (f"_{W.upper()}", True), (f"offre.{W}.pdf", True),
    (f"x_{W}", False), ("README.md", False),
])
def test_console_uses_policy_markers(name, expected):
    assert c3_name_matcher(POLICY)(name) is expected


def test_custom_marker_applies_everywhere():
    policy = {"tool_guard": {"c3_markers": {"folders": ["_secret-client"], "file_tags": ["c3"]}}}
    rx = c3_marker_pattern(policy["tool_guard"])
    is_c3 = c3_name_matcher(policy)
    for name in ("_secret-client", "devis.c3.xlsx"):
        assert rx.search(f"/srv/{name}") and is_c3(name)
    assert not rx.search(f"/srv/_{W}/x") and not is_c3(f"_{W}")
