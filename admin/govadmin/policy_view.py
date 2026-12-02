"""
Effective policy screen: what is really enforced, and whether every component enforces the same thing.

Three sources are compared:
  - the repository policy (./policy, mounted read-only) + console settings: what the proxy applies;
  - the policy and hooks deployed in /opt/claude-governance (mounted read-only): what the hooks apply;
  - the proxy's own state (/healthz): a policy it rejected while keeping the previous one.

Validation uses the core engine (pii.py: validate_policy, apply_overrides), loaded from the repository so
that the console never carries a copy of the rules that could drift.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import logging
import os
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, Optional

log = logging.getLogger("govadmin.policy")
HERE = Path(__file__).resolve().parent
_REPO = HERE.parents[1]  # in development: the repository root


def _first(*candidates: Optional[str]) -> Optional[Path]:
    for c in candidates:
        if c and Path(c).exists():
            return Path(c)
    return None


# In the container: mounts declared in docker-compose.yml. In development and tests: the repository.
REPO_HOOKS_DIR = _first(os.environ.get("GOV_REPO_HOOKS_DIR"), "/srv/governance/repo/hooks", str(_REPO / "hooks"))
REPO_PII = _first(os.environ.get("GOV_REPO_PII"), "/srv/governance/repo/proxy/pii.py", str(_REPO / "proxy" / "app" / "pii.py"))
DEPLOYED_DIR = _first(os.environ.get("GOV_DEPLOYED_DIR"), "/srv/governance/deployed")

_core: Optional[ModuleType] = None
_core_sig: Optional[int] = None


def core() -> Optional[ModuleType]:
    """The detection engine of the repository (reloaded when the file changes)."""
    global _core, _core_sig
    if REPO_PII is None:
        return None
    try:
        sig = REPO_PII.stat().st_mtime_ns
        if _core is None or sig != _core_sig:
            spec = importlib.util.spec_from_file_location("gov_core_pii", REPO_PII)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = mod  # required by dataclasses while the module executes
            spec.loader.exec_module(mod)  # type: ignore[union-attr]
            _core, _core_sig = mod, sig
    except Exception as e:
        log.error("core engine not loadable from %s: %s", REPO_PII, e)
        return None
    return _core


def _sha(path: Path) -> Optional[str]:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _load(path: Optional[Path]) -> tuple[Optional[dict], Optional[str]]:
    if path is None:
        return None, "not found"
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except FileNotFoundError:
        return None, "not found"
    except (OSError, ValueError) as e:
        return None, f"unreadable: {e}"


def _check(policy: Optional[dict], overrides: dict, load_error: Optional[str]) -> dict:
    """Validate a policy as its consumer sees it (console settings applied)."""
    if policy is None:
        return {"loaded": False, "errors": [f"policy.json {load_error}"], "effective": None}
    c = core()
    if c is None:
        return {"loaded": True, "errors": [], "effective": policy, "unchecked": True}
    try:
        effective = c.apply_overrides(policy, overrides)
    except Exception as e:  # pragma: no cover - apply_overrides ignores invalid values
        return {"loaded": True, "errors": [f"console settings: {e}"], "effective": policy}
    return {"loaded": True, "errors": c.validate_policy(effective), "effective": effective}


# ------------------------------------------------------------------ deployment
def deployment(policy_path: Path) -> dict:
    """Files deployed in /opt/claude-governance compared with the repository."""
    if DEPLOYED_DIR is None or REPO_HOOKS_DIR is None:
        return {"visible": False, "files": [], "sqlglot": None}
    pairs: dict[str, Optional[Path]] = {f"hooks/{p.name}": p for p in sorted(REPO_HOOKS_DIR.glob("*.py"))}
    pairs["hooks/pii.py"] = REPO_PII
    pairs["policy/policy.json"] = policy_path
    files = []
    for rel, repo in sorted(pairs.items()):
        deployed = _sha(DEPLOYED_DIR / rel)
        source = _sha(repo) if repo else None
        state = "missing" if deployed is None else "same" if deployed == source else "differs"
        files.append({"path": rel, "state": state})
    pinned = None
    req = REPO_HOOKS_DIR / "requirements.txt"
    if req.is_file():
        for line in req.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("sqlglot=="):
                pinned = line.split("==", 1)[1].strip()
    installed = sorted(p.name[len("sqlglot-"):-len(".dist-info")]
                       for p in (DEPLOYED_DIR / "hooks" / "_vendor").glob("sqlglot-*.dist-info"))
    sqlglot = None if pinned is None else {"pinned": pinned, "installed": installed[-1] if installed else None}
    return {"visible": True, "files": files, "sqlglot": sqlglot}


# ------------------------------------------------------------------ readable summary
def _list(v) -> list:
    return [] if v is None else [v] if isinstance(v, str) else list(v)


def _reason(rule: dict) -> dict:
    return {"en": rule.get("reason", ""), "fr": rule.get("reason_fr") or rule.get("reason", "")}


def _changed(base: dict, eff: dict) -> list[str]:
    """Policy entries changed by the console settings (section.key, or pii.patterns.TYPE)."""
    out = []
    for section in ("pii", "tool_guard", "prompt_guard"):
        b, e = base.get(section) or {}, eff.get(section) or {}
        for key in sorted(set(b) | set(e)):
            if key.startswith("_"):
                continue
            if key == "patterns":
                bt = {p.get("type"): p.get("enabled", True) for p in b.get(key, [])}
                et = {p.get("type"): p.get("enabled", True) for p in e.get(key, [])}
                out += [f"pii.patterns.{t}" for t in sorted(set(bt) | set(et), key=str) if bt.get(t) != et.get(t)]
            elif key == "presidio":
                pb, pe = b.get(key) or {}, e.get(key) or {}
                out += [f"pii.presidio.{k}" for k in sorted(set(pb) | set(pe)) if not k.startswith("_") and pb.get(k) != pe.get(k)]
            elif b.get(key) != e.get(key):
                out.append(f"{section}.{key}")
    return out


def summary(eff: dict, base: dict) -> dict:
    pii, tg, pg = eff.get("pii") or {}, eff.get("tool_guard") or {}, eff.get("prompt_guard") or {}
    pres = pii.get("presidio") or {}
    types: dict[str, dict] = {}
    for p in pii.get("patterns") or []:
        t = p.get("type", "?")
        cur = types.setdefault(t, {"type": t, "enabled": False, "rules": 0})
        cur["rules"] += 1
        cur["enabled"] = cur["enabled"] or p.get("enabled", True)
    decisions = {k: tg[k] for k in sorted(tg) if k.endswith("_decision")}
    return {
        "detection": {
            "types": sorted(types.values(), key=lambda x: (not x["type"].startswith("SECRET_"), x["type"])),
            "ner": {"enabled": bool(pres.get("enabled", False)), "scopes": pres.get("scopes", []),
                    "threshold": pres.get("score_threshold"), "entities": pres.get("entities", []),
                    "required": bool(pres.get("required", True))},
            "allowlist": len(pii.get("allowlist") or []),
            "blocked_media": (pii.get("request") or {}).get("blocked_media", []),
            "mapping_ttl_hours": round(int(pii.get("mapping_ttl_seconds", 0)) / 3600, 1),
        },
        "prompt": {"block": pg.get("block_types", []), "warn": pg.get("warn_types", [])},
        "guardrails": {
            "sensitive_paths": tg.get("sensitive_paths", []),
            "sensitive_path_exceptions": tg.get("sensitive_path_exceptions", []),
            "shell_rules": [{"command": r.get("command"), "subcommand": r.get("subcommand"),
                             "flags": [*_list(r.get("flags_any"))], "args": [*_list(r.get("args_any")), *_list(r.get("args_glob"))],
                             "options": r.get("options") or {}, "pipe_to": r.get("pipe_to"), "no_args": bool(r.get("no_args")),
                             "decision": r.get("decision", "deny"), "regex": False, "reason": _reason(r)}
                            for r in tg.get("shell_rules", [])]
                           + [{"decision": d, "regex": True, "reason": _reason(r)}
                              for key, d in (("bash_deny", "deny"), ("bash_ask", "ask")) for r in tg.get(key, [])],
            "sql_rules": [{"statement": r.get("statement"), "object": r.get("object"),
                           "without_where": bool(r.get("without_where")), "decision": r.get("decision", "deny"),
                           "regex": bool(r.get("regex")), "reason": _reason(r)}
                          for r in [*tg.get("sql_rules", []), *tg.get("sql_deny", [])]],
            "pii_tables": tg.get("pii_tables", []),
            "web_deny_domains": tg.get("web_deny_domains", []),
            "read_media_extensions": tg.get("read_media_extensions", []),
            "c3_markers": tg.get("c3_markers") or {},
            "decisions": decisions,
        },
        "hooks": {"fail_mode": (eff.get("hooks") or {}).get("fail_mode", "closed"),
                  "language": (eff.get("hooks") or {}).get("language", "en")},
        "version": eff.get("version"),
        "changed": _changed(base, eff),
    }


# ------------------------------------------------------------------ report
def problems(repo: dict, hooks: Optional[dict], deploy: dict, proxy: dict) -> list[dict]:
    """What needs attention, most severe first. kind: danger (protection affected) or warning."""
    out = []
    if proxy.get("config_error"):
        out.append({"id": "proxy_rejected", "tone": "danger", "detail": proxy["config_error"]})
    if repo["errors"]:
        out.append({"id": "repo_invalid", "tone": "danger", "detail": "; ".join(repo["errors"])})
    if hooks is not None and hooks["errors"]:
        out.append({"id": "hooks_invalid", "tone": "danger", "detail": "; ".join(hooks["errors"])})
    stale = [f["path"] for f in deploy["files"] if f["state"] != "same"]
    if stale:
        out.append({"id": "deploy_drift", "tone": "warning", "detail": ", ".join(stale)})
    sq = deploy.get("sqlglot")
    if sq and sq["installed"] != sq["pinned"]:
        out.append({"id": "sqlglot_missing" if not sq["installed"] else "sqlglot_version", "tone": "warning",
                    "detail": f"{sq['installed'] or '-'} / {sq['pinned']}"})
    return out


def report(policy_path: Path, overrides: dict, proxy: dict, with_summary: bool = True) -> dict:
    base, err = _load(policy_path)
    repo = _check(base, overrides, err)
    deploy = deployment(policy_path)
    hooks = None
    if deploy["visible"]:
        dbase, derr = _load(DEPLOYED_DIR / "policy" / "policy.json")  # type: ignore[operator]
        hooks = _check(dbase, overrides, derr)
    out: dict[str, Any] = {
        "problems": problems(repo, hooks, deploy, proxy),
        "proxy": proxy,
        "repo": {"loaded": repo["loaded"], "errors": repo["errors"], "unchecked": repo.get("unchecked", False)},
        "hooks": None if hooks is None else {"loaded": hooks["loaded"], "errors": hooks["errors"]},
        "deployment": deploy,
    }
    if with_summary:
        out["summary"] = summary(repo["effective"], base) if repo["effective"] else None
        out["raw"] = repo["effective"]
    return out
