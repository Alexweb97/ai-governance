"""SQL analysis for Bash commands and MCP tool calls, based on a real SQL parser (sqlglot).

Rules in policy.json > tool_guard.sql_rules are declarative: no regular expression to write.

    {"statement": ["DROP"], "object": ["TABLE", "DATABASE"], "decision": "deny", "reason": "..."}
    {"statement": ["DELETE", "UPDATE"], "without_where": true, "decision": "deny",
     "reason": "{statement} without a WHERE clause"}

  statement      SQL verb(s): DROP, TRUNCATE, GRANT, REVOKE, ALTER, DELETE, UPDATE, INSERT, MERGE, COPY,
                 CREATE, SELECT…
  object         optional: what the statement targets (TABLE, DATABASE, SCHEMA, VIEW, INDEX, USER, ROLE…)
  without_where  optional: the rule only matches a statement that has no WHERE clause
  decision       deny | ask
  reason         shown to Claude; `{statement}` is replaced by the verb; `reason_fr` for French

`pii_tables` (table names, optionally schema-qualified) are matched against the tables the parser
finds in each statement (FROM, JOIN, INTO, UPDATE, MERGE, COPY, CTEs…), not against raw text.

How SQL is found in a shell command: the command is split into shell words (quotes removed), heredoc
bodies are extracted, and each fragment starting with a SQL verb is parsed. A fragment that the parser
does not understand (proprietary syntax, prose) is read token by token: its verb, the object that
follows and whether it contains WHERE / SET / FROM — never as free text.

Legacy rules with a `regex` key (`sql_deny`, or inside `sql_rules`) are still honoured.
"""
from __future__ import annotations

import logging
import os
import re
import shlex
import sys
from dataclasses import dataclass, field
from typing import Iterator, Optional

_VENDOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_vendor")
if os.path.isdir(_VENDOR) and _VENDOR not in sys.path:
    sys.path.insert(0, _VENDOR)  # sqlglot installed next to the hooks by `make hooks` / install.sh

Decision = Optional[tuple[str, str, str]]  # (decision, reason, rule id)

# Verbs that can open a SQL statement. Only used to locate where SQL starts inside a text.
STATEMENT_VERBS = ("SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE", "DROP", "TRUNCATE", "GRANT",
                   "REVOKE", "ALTER", "CREATE", "COPY", "REPLACE", "UPSERT")
_VERB_RE = re.compile(r"(?i)(?<![\w.$-])(?:%s)\b" % "|".join(STATEMENT_VERBS))
_HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_]\w*)\1")
_QUOTES = "'\"`"
_MAX_CANDIDATES = 200
_MAX_CANDIDATE_CHARS = 20000
_DECISION_RANK = {"deny": 0, "ask": 1}
_DIALECTS = (None, "postgres", "mysql", "tsql", "bigquery", "snowflake")

logging.getLogger("sqlglot").setLevel(logging.CRITICAL)  # "falling back to Command" warnings on stderr


@dataclass(frozen=True)
class Statement:
    verb: str                       # DROP, DELETE, SELECT…
    obj: Optional[str] = None       # TABLE, DATABASE, USER… (when the statement targets an object kind)
    has_where: bool = False
    tables: tuple[str, ...] = field(default_factory=tuple)  # lower-case, "name" and "schema.name"


# ----------------------------------------------------------------------------- finding SQL in text
def _is_operator(token: str) -> bool:
    return bool(token) and all(c in "();<>|&" for c in token)


def _heredocs(text: str) -> Iterator[str]:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        for m in _HEREDOC_RE.finditer(line):
            body = []
            for nxt in lines[i + 1:]:
                if nxt.strip() == m.group(2):
                    break
                body.append(nxt)
            yield "\n".join(body)


def _embedded(word: str) -> Iterator[str]:
    """SQL inside a word, e.g. python -c "cur.execute('DELETE FROM t')": from the verb to the next quote."""
    for m in _VERB_RE.finditer(word):
        rest = word[m.start():]
        cut = min((rest.find(q) for q in _QUOTES if q in rest), default=-1)
        yield rest if cut < 0 else rest[:cut]


def candidates(text: str, shell: bool) -> Iterator[str]:
    if not shell:
        yield text
        yield from _embedded(text)
        return
    yield from _heredocs(text)
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        words = list(lex)
    except ValueError:  # unbalanced quotes: fall back to each line
        for line in text.splitlines():
            yield from _embedded(line)
        return
    for i, word in enumerate(words):
        if _is_operator(word):
            continue
        if _VERB_RE.match(word.lstrip()):
            yield word                                   # psql -c "DELETE FROM t"
            run = []
            for w in words[i:]:
                if _is_operator(w):
                    break
                run.append(w)
            if len(run) > 1:
                yield " ".join(run)                      # echo DROP TABLE t | psql
        else:
            yield from _embedded(word)


# ----------------------------------------------------------------------------- parsing
def _tables(node, exp) -> tuple[str, ...]:
    out = []
    for tb in node.find_all(exp.Table):
        name = (tb.name or "").lower()
        if not name:
            continue
        out.append(name)
        if tb.db:
            out.append(f"{tb.db.lower()}.{name}")
    return tuple(out)


_VERB_ALIASES = {"TRUNCATETABLE": "TRUNCATE", "UNION": "SELECT", "INTERSECT": "SELECT", "EXCEPT": "SELECT"}


def _from_tree(node, exp) -> Optional[Statement]:
    verb = _VERB_ALIASES.get(node.key.upper(), node.key.upper())
    if verb == "UPDATE" and not node.args.get("expressions"):
        return None  # "update the docs": no SET clause, this is prose
    kind = node.args.get("kind")
    obj = kind.upper() if isinstance(kind, str) else None
    return Statement(verb, obj, node.args.get("where") is not None, _tables(node, exp))


def _from_tokens(text: str) -> list[Statement]:
    """Statements the parser cannot build: verb, object and clauses, read from the SQL tokens."""
    from sqlglot.tokens import Tokenizer, TokenType

    try:
        tokens = Tokenizer().tokenize(text)
    except Exception:
        return []
    out, chunk = [], []
    for tok in [*tokens, None]:
        if tok is not None and tok.token_type != TokenType.SEMICOLON:
            chunk.append(tok)
            continue
        if chunk:
            words = [tk.text.upper() for tk in chunk]
            verb, obj = words[0], (words[1] if len(words) > 1 else None)
            if verb in STATEMENT_VERBS and not (verb == "DELETE" and obj != "FROM") \
                    and not (verb == "UPDATE" and "SET" not in words):
                out.append(Statement(verb, obj, "WHERE" in words))
        chunk = []
    return out


def _parse(fragment: str) -> list[Statement]:
    import sqlglot
    from sqlglot import exp
    from sqlglot.errors import ErrorLevel

    fragment = fragment.strip()[:_MAX_CANDIDATE_CHARS]
    if not fragment or not _VERB_RE.search(fragment):
        return []
    for dialect in _DIALECTS:
        try:
            trees = sqlglot.parse(fragment, read=dialect, error_level=ErrorLevel.RAISE)
        except Exception:
            continue
        out = []
        for node in trees:
            if node is None:
                continue
            if isinstance(node, exp.Command):  # not understood by the parser: read its tokens
                out.extend(_from_tokens(f"{node.this} {node.expression or ''}"))
            else:
                st = _from_tree(node, exp)
                if st:
                    out.append(st)
        return out
    return _from_tokens(fragment)


def statements(text: str, shell: bool) -> list[Statement]:
    """Every SQL statement found in a shell command (shell=True) or a tool argument."""
    if not text or not _VERB_RE.search(text):
        return []
    seen, out = set(), []
    for i, frag in enumerate(candidates(text, shell)):
        if i >= _MAX_CANDIDATES:
            break
        for st in _parse(frag):
            if st not in seen:
                seen.add(st)
                out.append(st)
    return out


# ----------------------------------------------------------------------------- policy
def _as_set(value) -> set[str]:
    if value is None:
        return set()
    return {str(v).upper() for v in ([value] if isinstance(value, str) else value)}


def _matches(rule: dict, st: Statement) -> bool:
    if st.verb not in _as_set(rule.get("statement")):
        return False
    objects = _as_set(rule.get("object"))
    if objects and (st.obj or "") not in objects:
        return False
    if rule.get("without_where") and st.has_where:
        return False
    return True


def _rule_id(rule: dict) -> str:
    if rule.get("id"):
        return str(rule["id"])
    if rule.get("without_where"):
        return "sql_dml_without_where"
    return "sql_deny" if rule.get("decision", "deny") == "deny" else "sql_ask"


def check(text: str, cfg: dict, shell: bool, reason_of, t) -> Decision:
    """Decision for `text` under tool_guard `cfg`. `reason_of(rule)` / `t(key, **kw)` localize messages."""
    rules = list(cfg.get("sql_rules", []))
    legacy = [r for r in [*cfg.get("sql_deny", []), *rules] if r.get("regex")]
    for rule in legacy:
        if re.search(rule["regex"], text):
            return rule.get("decision", "deny"), reason_of(rule), "sql_deny"
    rules = [r for r in rules if not r.get("regex")]
    if cfg.get("sql_deny_dml_without_where") is False:  # legacy switch
        rules = [r for r in rules if not r.get("without_where")]
    tables = {str(x).lower() for x in cfg.get("pii_tables", [])}
    if not (rules or tables) or not _VERB_RE.search(text):
        return None
    try:
        import sqlglot  # noqa: F401
    except ImportError:
        return "ask", t("sql_unavailable"), "sql_parser"
    found = statements(text, shell)
    for rule in sorted(rules, key=lambda r: _DECISION_RANK.get(r.get("decision", "deny"), 2)):
        for st in found:
            if _matches(rule, st):
                reason = reason_of(rule) or t("dml_without_where", verb=st.verb)
                return rule.get("decision", "deny"), reason.replace("{statement}", st.verb), _rule_id(rule)
    for st in found:
        hit = next((tb for tb in st.tables if tb in tables), None)
        if hit:
            return cfg.get("pii_tables_decision", "ask"), t("pii_table", table=hit), "pii_tables"
    return None
