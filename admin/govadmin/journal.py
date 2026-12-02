"""
Journal: every governance event, current and rotated audit logs alike, filtered, summarized and exported.

Sources (read-only):
  hooks-audit.jsonl[.N][.gz]   decisions of the Claude Code hooks (one line per prompt / tool call)
  proxy-audit.jsonl[.N][.gz]   pseudonymizations, blocked requests, configuration reloads
  settings history             console setting changes (passed in by the caller)

The audit trail never stores sensitive values (types, counts, redacted targets): the journal and its exports
carry nothing more.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, Optional

KINDS = ("deny", "ask", "pseudo", "c3", "config", "session", "allow")
NOTABLE = {"deny", "ask", "pseudo", "c3", "config"}  # shown by default; the rest is routine
MAX_EVENTS = 300_000
MAX_LIMIT = 500
SOURCES = ("hooks-audit.jsonl", "proxy-audit.jsonl")
_ROTATED = re.compile(r"\.jsonl(?:\.(\d+))?(?:\.gz)?$")

_cache: dict[Path, tuple[tuple[int, int], list[dict]]] = {}


# ------------------------------------------------------------------ reading
def _files(log_dir: Path) -> list[Path]:
    out = []
    for name in SOURCES:
        out += [p for p in log_dir.glob(name + "*") if p.is_file() and _ROTATED.search(p.name)]
    return out


def _read(path: Path) -> list[dict]:
    st = path.stat()
    sig = (st.st_mtime_ns, st.st_size)
    hit = _cache.get(path)
    if hit and hit[0] == sig:
        return hit[1]
    opener = gzip.open if path.suffix == ".gz" else open
    events = []
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if isinstance(e, dict):
                    events.append(e)
    except (OSError, EOFError):
        return []
    _cache[path] = (sig, events)
    return events


def _parse_ts(value) -> Optional[datetime]:
    if not value:
        return None
    try:
        d = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


# ------------------------------------------------------------------ normalization
def _kind(e: dict) -> str:
    d, ev = e.get("decision"), e.get("event")
    if d in ("deny", "block") or ev in ("request_blocked", "c3_blocked"):
        return "deny"
    if d in ("ask", "warn"):
        return "ask"
    if ev == "pii_pseudonymized":
        return "pseudo"
    if e.get("c3"):
        return "c3"
    if ev in ("config_reloaded", "config_rejected", "config_changed", "settings_changed", "ConfigChange"):
        return "config"
    if ev in ("SessionStart", "SessionEnd"):
        return "session"
    return "allow"


def _details(e: dict) -> str:
    ev = e.get("event")
    if ev == "settings_changed":
        return e.get("details_text", "")
    if ev == "config_rejected":
        return e.get("error", "")
    if ev == "config_reloaded":
        return f"{e.get('terms', 0)} terms"
    if ev in ("SessionStart", "SessionEnd"):
        return " ".join(str(x) for x in (e.get("source") or e.get("reason") or "", e.get("model") or "") if x)
    return e.get("reason") or ""


def normalize(e: dict, source: str) -> dict:
    counts = e.get("counts") or e.get("detected") or {}
    return {
        "ts": e.get("ts", ""),
        "source": source,
        "event": e.get("event") or "",
        "kind": _kind(e),
        "decision": e.get("decision") or "",
        "rule": e.get("rule") or "",
        "tool": e.get("tool_name") or "",
        "session": e.get("session_id") or "",
        "cwd": e.get("cwd") or "",
        "target": e.get("target") or "",
        "details": _details(e),
        "counts": counts if isinstance(counts, dict) else {},
        "model": e.get("model") or "",
        "provider": e.get("provider") or "",
        "reduces": bool(e.get("reduces")),
        "outcome": e.get("outcome") or "",
    }


def load(log_dir: Path, extra: Iterable[dict] = ()) -> list[dict]:
    """All events, newest first."""
    out = []
    for path in _files(log_dir):
        source = "hooks" if path.name.startswith("hooks") else "proxy"
        out += [normalize(e, source) for e in _read(path)]
    out += [normalize(e, "console") for e in extra]
    out.sort(key=lambda x: x["ts"], reverse=True)
    return out[:MAX_EVENTS]


# ------------------------------------------------------------------ filters
def _in_period(e: dict, since: Optional[datetime], until: Optional[datetime]) -> bool:
    if not since and not until:
        return True
    d = _parse_ts(e["ts"])
    if d is None:
        return False
    return (not since or d >= since) and (not until or d < until)


def select(events: list[dict], *, since: Optional[str] = None, until: Optional[str] = None,
           kinds: Optional[list[str]] = None, routine: bool = False, rule: str = "", tool: str = "",
           session: str = "", q: str = "") -> tuple[list[dict], list[dict]]:
    """(matching events, events of the period used for the facets and the summary)."""
    s, u = _parse_ts(since), _parse_ts(until)
    period = [e for e in events if _in_period(e, s, u) and (routine or session or e["kind"] in NOTABLE)]
    wanted = set(kinds or []) & set(KINDS)
    needle = q.strip().lower()
    out = []
    for e in period:
        if wanted and e["kind"] not in wanted:
            continue
        if rule and e["rule"] != rule:
            continue
        if tool and e["tool"] != tool:
            continue
        if session and e["session"] != session:
            continue
        if needle and needle not in " ".join((e["target"], e["details"], e["rule"], e["tool"], e["cwd"],
                                              e["event"])).lower():
            continue
        out.append(e)
    return out, period


# ------------------------------------------------------------------ facets and summary
def facets(period: list[dict]) -> dict:
    sessions: dict[str, dict] = {}
    for e in period:
        if not e["session"]:
            continue
        s = sessions.setdefault(e["session"], {"id": e["session"], "first": e["ts"], "last": e["ts"], "events": 0,
                                               "denied": 0, "cwd": "", "c3": False})
        s["events"] += 1
        s["first"] = min(s["first"], e["ts"])
        s["last"] = max(s["last"], e["ts"])
        s["denied"] += e["kind"] == "deny"
        s["c3"] = s["c3"] or e["kind"] == "c3" or e["rule"].startswith("c3")
        s["cwd"] = s["cwd"] or e["cwd"]
    return {
        "kinds": dict(Counter(e["kind"] for e in period)),
        "rules": dict(Counter(e["rule"] for e in period if e["rule"]).most_common(50)),
        "tools": dict(Counter(e["tool"] for e in period if e["tool"]).most_common(50)),
        "sessions": sorted(sessions.values(), key=lambda x: x["last"], reverse=True)[:100],
    }


def summary(period: list[dict]) -> dict:
    """What a DPO asks for: what was stopped, what was pseudonymized, what changed."""
    # Requests in which each type was masked. Not a sum of values: every request resends the whole
    # conversation, so the same value would be counted again on every exchange.
    types: Counter = Counter()
    for e in period:
        if e["kind"] == "pseudo":
            types.update(k for k, v in e["counts"].items() if v)
    return {
        "denied": sum(e["kind"] == "deny" for e in period),
        "confirmations": sum(e["kind"] == "ask" for e in period),
        "pseudonymized_requests": sum(e["kind"] == "pseudo" for e in period),
        "pseudonymized_types": dict(types.most_common()),
        "c3": sum(e["kind"] == "c3" or e["rule"].startswith("c3") for e in period),
        "settings_changes": sum(e["event"] == "settings_changed" for e in period),
        "protection_reduced": sum(e["event"] == "settings_changed" and e["reduces"] for e in period),
        "rejected_policies": sum(e["event"] == "config_rejected" for e in period),
        "top_rules": Counter(e["rule"] for e in period if e["rule"] and e["kind"] in ("deny", "ask")).most_common(10),
        "sessions": len({e["session"] for e in period if e["session"]}),
        "first": min((e["ts"] for e in period), default=None),
        "last": max((e["ts"] for e in period), default=None),
    }


# ------------------------------------------------------------------ export
CSV_COLUMNS = ("ts", "source", "event", "kind", "decision", "rule", "tool", "session", "cwd", "target", "details",
               "types", "model", "provider")


def _cell(value: str) -> str:
    """Neutralize spreadsheet formulas (=, +, -, @ …) in exported text: the file is opened in Excel by a DPO."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def to_csv(events: list[dict]) -> Iterator[str]:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for e in events:
        types = ";".join(f"{k}x{v}" for k, v in sorted(e["counts"].items()))
        w.writerow([_cell(str(e.get(c, ""))) if c != "types" else types for c in CSV_COLUMNS])
        if buf.tell() > 64_000:
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate()
    yield buf.getvalue()


def to_jsonl(events: list[dict]) -> Iterator[str]:
    for e in events:
        yield json.dumps(e, ensure_ascii=False) + "\n"
