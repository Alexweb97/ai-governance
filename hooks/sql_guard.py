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

How SQL is found in a shell command: the command line is parsed like the shell rules (shell_guard), and SQL is
looked for where a program receives it (quoted arguments, heredocs, echo/printf, SQL inside code), never in bare
words. Each statement must read as SQL (DELETE needs FROM or WHERE, UPDATE … SET an "=", DROP/TRUNCATE a list of
objects…), so that commit messages and subcommands such as `kubectl delete` are not taken for SQL. A fragment that the parser
does not understand (proprietary syntax, prose) is read token by token: its verb, the object that
follows and whether it contains WHERE / SET / FROM — never as free text.

Legacy rules with a `regex` key (`sql_deny`, or inside `sql_rules`) are still honoured.
"""
from __future__ import annotations

import logging
import os
import re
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


def _embedded(word: str) -> Iterator[str]:
    """SQL inside a word, e.g. python -c "cur.execute('DELETE FROM t')": from the verb to the next quote."""
    for m in _VERB_RE.finditer(word):
        rest = word[m.start():]
        cut = min((rest.find(q) for q in _QUOTES if q in rest), default=-1)
        yield rest if cut < 0 else rest[:cut]


def candidates(text: str, shell: bool) -> Iterator[str]:
    """Texts that may hold SQL. In a shell command line, SQL is looked for where a program receives it, never in
    bare words: `kubectl delete pod x` or `truncate -s 0 app.log` are not SQL."""
    if not shell:
        yield text
        yield from _embedded(text)
        return
    import shell_guard  # same directory; parses the command line like the shell rules do

    _, _, heredocs = shell_guard.tokenize(text)
    for body in heredocs.values():                 # psql <<SQL … SQL
        yield "\n".join(body)
    for inv in shell_guard.invocations(text):
        for arg in inv.args:
            if any(c.isspace() for c in arg.strip()):
                yield arg                          # psql -c "DELETE FROM t"
                yield from _embedded(arg)          # python -c "cur.execute('DELETE FROM t')"
        if inv.name in ("echo", "printf") and inv.args:
            yield " ".join(inv.args)               # echo DROP TABLE t | psql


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


_NAME = re.compile(r'^[A-Za-z_"`\[][\w$"`\]]*$')
_TAIL_MODIFIERS = {"CASCADE", "RESTRICT", "RESTART", "CONTINUE", "IDENTITY", "PURGE"}
_DROP_KINDS = {"TABLE", "DATABASE", "SCHEMA", "VIEW", "INDEX", "FUNCTION", "PROCEDURE", "SEQUENCE", "TRIGGER",
               "TYPE", "USER", "ROLE", "MATERIALIZED", "EXTENSION", "TABLESPACE"}
_ALTER_ROLE_CLAUSES = {"WITH", "PASSWORD", "RENAME", "SET", "RESET", "IDENTIFIED", "VALID", "CONNECTION", "ACCOUNT",
                       "SUPERUSER", "NOSUPERUSER", "LOGIN", "NOLOGIN", "CREATEDB", "CREATEROLE", "INHERIT"}


def _names_then_modifiers(words: list[str], i: int) -> bool:
    """name[.name][, name…] then only CASCADE / RESTRICT…: a list of objects, not a sentence."""
    n = len(words)
    if i + 1 < n and words[i] == "IF" and words[i + 1] in ("EXISTS", "NOT"):
        i += 3 if words[i + 1] == "NOT" else 2
    if i >= n or not _NAME.match(words[i]):
        return False
    i += 1
    while i < n and words[i] in (".", ","):
        if i + 1 >= n or not _NAME.match(words[i + 1]):
            return False
        i += 2
    return all(w in _TAIL_MODIFIERS or w == ";" for w in words[i:])


def plausible(raw: list[str]) -> bool:
    """Does this token list read as an SQL statement rather than a sentence? (commit messages, prose…)"""
    if not raw:
        return False
    words = [w.upper() for w in raw]
    verb, uppercase = words[0], raw[0].isupper()
    if verb == "DELETE":
        return "FROM" in words or "WHERE" in words
    if verb == "UPDATE":
        return "SET" in words and "=" in raw
    if verb == "INSERT":
        return "INTO" in words
    if verb in ("SELECT", "WITH"):
        return "FROM" not in words or words.index("FROM") > 1
    if verb == "TRUNCATE":
        i = 1
        while i < len(words) and words[i] in ("TABLE", "ONLY"):
            i += 1
        return _names_then_modifiers(raw, i) if not uppercase else True
    if verb == "DROP":
        if len(words) < 2 or words[1] not in _DROP_KINDS:
            return False
        i = 2 + (words[1] == "MATERIALIZED")
        return uppercase or _names_then_modifiers(raw, i)
    if verb in ("GRANT", "REVOKE"):
        return "ON" in words or uppercase
    if verb == "ALTER" and len(words) > 1 and words[1] in ("USER", "ROLE"):
        return uppercase or bool(_ALTER_ROLE_CLAUSES & set(words[2:]))
    if verb == "MERGE":
        return "USING" in words
    if verb == "COPY":
        return "TO" in words or "FROM" in words
    return True


def _chunks(fragment: str) -> list[tuple[str, list[str]]]:
    """Statements of a fragment: (original text, original tokens), split on semicolons."""
    from sqlglot.tokens import Tokenizer, TokenType

    try:
        tokens = Tokenizer().tokenize(fragment)
    except Exception:
        return []
    out, cur = [], []
    for tk in [*tokens, None]:
        if tk is not None and tk.token_type != TokenType.SEMICOLON:
            cur.append(tk)
            continue
        if cur:
            text = fragment[cur[0].start:cur[-1].end + 1]
            out.append((text, [tk2.text for tk2 in cur]))
        cur = []
    return out


def _parse(fragment: str) -> list[Statement]:
    import sqlglot
    from sqlglot import exp
    from sqlglot.errors import ErrorLevel

    fragment = fragment.strip()[:_MAX_CANDIDATE_CHARS]
    if not fragment or not _VERB_RE.search(fragment):
        return []
    out = []
    for text, raw in _chunks(fragment):
        if not raw or raw[0].upper() not in STATEMENT_VERBS or not plausible(raw):
            continue
        node = None
        for dialect in _DIALECTS:
            try:
                node = sqlglot.parse_one(text, read=dialect, error_level=ErrorLevel.RAISE)
                break
            except Exception:
                continue
        st = _from_tree(node, exp) if node is not None and not isinstance(node, exp.Command) else None
        out.extend([st] if st else _from_tokens(text))
    return out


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
