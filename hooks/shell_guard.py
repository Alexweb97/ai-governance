"""Shell command analysis for the Bash tool: declarative rules evaluated on parsed commands.

Rules in policy.json > tool_guard.shell_rules need no regular expression:

    {"command": "git", "subcommand": "push", "flags_any": ["--force", "-f"], "decision": "deny", "reason": "..."}
    {"command": ["curl", "wget"], "pipe_to": ["sh", "bash"], "decision": "deny", "reason": "..."}

  command     program name(s), glob allowed ("mkfs*"); matched on the basename (/usr/bin/nc -> nc)
  subcommand  first argument(s) that are not options ("push", "system prune"); global options of known tools
              that take a value (git -C dir, kubectl -n ns…) are skipped
  flags_any   any of these options ("--force", "-f"; "-f" also matches a cluster such as "-uf")
  args_any    any argument equal to one of these values ("/", "~", "777"); "/*" means the literal /*
  args_glob   any argument matching one of these glob patterns ("of=/dev/*", "+*")
  options     {"--target": ["prod"]}: option given with one of these values ("--target prod", "--target=prod")
  pipe_to     the command's output goes, directly or further down the pipeline, to one of these programs
  no_args     true: the command is run without any argument (env, printenv)
  decision    deny | ask;   reason (English), reason_fr (French)

All the conditions of a rule must hold; inside a list, any value is enough.

What the parser sees through: ; && || | & and newlines, quotes and escapes, comments, redirections,
variable assignments (FOO=1 cmd), wrappers (sudo, doas, env, nohup, time, nice, timeout, stdbuf, ionice,
command, exec, xargs, watch), command substitutions $(…) and `…`, process substitutions <(…), interpreters
running a string (sh -c, bash -c, eval), find -exec, and heredocs fed to a shell (bash <<EOF).
It does not expand variables or aliases: a program built at run time ($CMD) is not identified.

Legacy rules with a `regex` key (bash_deny, bash_ask) are still honoured.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Callable, Iterable, Optional

Decision = Optional[tuple[str, str, str]]  # (decision, reason, rule id)

MAX_DEPTH = 6          # nested substitutions / interpreters
MAX_INVOCATIONS = 2000

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "busybox"}
# Global options that take a value, so that the value is not mistaken for the subcommand (git -C dir push).
OPTION_VALUES = {
    "git": {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"},
    "kubectl": {"-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-s", "--server", "-l",
                "--selector", "-o", "--output"},
    "docker": {"-H", "--host", "--context", "-c", "--config", "-l", "--log-level"},
    "helm": {"-n", "--namespace", "--kube-context", "--kubeconfig"},
    "terraform": set(), "tofu": set(),
    "dbt": {"--project-dir", "--profiles-dir"},
}
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_REDIRECT_OPS = {"<", ">", ">>", "<<", "<<-", "<<<", ">&", "<&", "&>", "&>>", ">|", "<>"}
_SEPARATORS = {";", "&", "&&", "||", "\n", "(", ")", ";;"}
_PIPES = {"|", "|&"}

# wrapper -> (options taking a value, behaviour)
_WRAPPERS: dict[str, set[str]] = {
    "sudo": {"-u", "-g", "-h", "-p", "-U", "-C", "-r", "-t", "-D", "-R", "--user", "--group", "--host", "--prompt",
             "--other-user", "--close-from", "--role", "--type", "--chdir", "--chroot"},
    "doas": {"-u", "-C"},
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"},
    "nohup": set(), "time": {"-f", "--format", "-o", "--output"},
    "nice": {"-n", "--adjustment"}, "ionice": {"-c", "-n", "-p", "--class", "--classdata"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "command": set(), "builtin": set(), "exec": {"-a"},
    "xargs": {"-n", "-I", "-i", "-P", "-L", "-l", "-d", "-a", "-s", "-E", "-e", "--max-args", "--replace",
              "--max-procs", "--max-lines", "--delimiter", "--arg-file", "--max-chars", "--eof"},
    "watch": {"-n", "--interval", "-d", "--differences"},
}


@dataclass
class Invocation:
    name: str                          # program basename
    args: list[str]
    pipeline: int                      # id of the pipeline it belongs to
    stage: int                         # position in that pipeline
    via: tuple[str, ...] = field(default_factory=tuple)  # wrappers it was found under


# ----------------------------------------------------------------------------- tokenizer
@dataclass
class _Tok:
    kind: str     # "word" | "op"
    value: str


def _balanced(text: str, i: int, open_: str, close: str) -> int:
    """Index just after the `close` matching the `open_` that precedes position i (quotes respected)."""
    depth, quote = 1, ""
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif c == "\\":
            i += 2
            continue
        elif c == open_:
            depth += 1
        elif c == close:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def tokenize(text: str) -> tuple[list[_Tok], list[str], dict[int, list[str]]]:
    """(tokens, command substitution bodies, heredoc bodies keyed by the index of the token that opened them)."""
    toks: list[_Tok] = []
    subst: list[str] = []
    heredocs: dict[int, list[str]] = {}
    pending: list[tuple[int, str, bool]] = []   # (token index of "<<", delimiter, strip tabs)
    word: list[str] = []
    in_word = False
    i, n = 0, len(text)

    def flush():
        nonlocal word, in_word
        if in_word:
            toks.append(_Tok("word", "".join(word)))
        word, in_word = [], False

    while i < n:
        c = text[i]
        if c == "\\":
            if i + 1 < n and text[i + 1] == "\n":   # line continuation
                i += 2
                continue
            if i + 1 < n:
                word.append(text[i + 1])
                in_word = True
            i += 2
            continue
        if c == "'":
            j = text.find("'", i + 1)
            j = n if j < 0 else j
            word.append(text[i + 1:j])
            in_word = True
            i = j + 1
            continue
        if c == '"':
            i += 1
            in_word = True
            while i < n and text[i] != '"':
                if text[i] == "\\" and i + 1 < n and text[i + 1] in '"\\$`\n':
                    word.append(text[i + 1])
                    i += 2
                elif text.startswith("$(", i):
                    end = _balanced(text, i + 2, "(", ")")
                    subst.append(text[i + 2:end - 1])
                    word.append("$(…)")
                    i = end
                elif text[i] == "`":
                    end = text.find("`", i + 1)
                    end = n if end < 0 else end
                    subst.append(text[i + 1:end])
                    word.append("`…`")
                    i = end + 1
                else:
                    word.append(text[i])
                    i += 1
            i += 1
            continue
        if text.startswith("$(", i) or ((c in "<>") and text.startswith("(", i + 1) and not in_word):
            start = i + 2
            end = _balanced(text, start, "(", ")")
            body = text[start:end - 1]
            subst.append(body[1:] if body.startswith("(") else body)   # $(( arithmetic )) is harmless
            word.append("$(…)")
            in_word = True
            i = end
            continue
        if c == "`":
            end = text.find("`", i + 1)
            end = n if end < 0 else end
            subst.append(text[i + 1:end])
            word.append("`…`")
            in_word = True
            i = end + 1
            continue
        if c == "#" and not in_word:
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c in " \t\r":
            flush()
            i += 1
            continue
        if c == "\n":
            flush()
            toks.append(_Tok("op", "\n"))
            i += 1
            for idx, delim, strip in pending:     # heredoc bodies start on the next line
                body = []
                while i < n:
                    j = text.find("\n", i)
                    line = text[i:] if j < 0 else text[i:j]
                    i = n if j < 0 else j + 1
                    if (line.lstrip("\t") if strip else line) == delim:
                        break
                    body.append(line)
                heredocs[idx] = body
            pending = []
            continue
        if c in ";&|<>()":
            # file descriptor before a redirection: 2>file, 2>&1
            if c in "<>" and in_word and "".join(word).isdigit():
                word, in_word = [], False
            flush()
            for op in ("<<<", "<<-", "&>>", ";;", "&&", "||", "|&", ">>", "<<", ">&", "<&", "&>", ">|", "<>"):
                if text.startswith(op, i):
                    break
            else:
                op = c
            toks.append(_Tok("op", op))
            i += len(op)
            if op in ("<<", "<<-"):
                # delimiter: next word, quotes removed
                while i < n and text[i] in " \t":
                    i += 1
                m = re.match(r"(['\"]?)([^\s;&|<>()'\"]+)\1", text[i:])
                if m:
                    pending.append((len(toks) - 1, m.group(2), op == "<<-"))
                    toks.append(_Tok("word", m.group(2)))
                    i += m.end()
            continue
        word.append(c)
        in_word = True
        i += 1
    flush()
    if pending:  # heredoc started on the last line without a newline
        for idx, _, _ in pending:
            heredocs.setdefault(idx, [])
    return toks, subst, heredocs


# ----------------------------------------------------------------------------- commands
class _Parser:
    def __init__(self):
        self.out: list[Invocation] = []
        self.pipelines = 0

    def parse(self, text: str, depth: int = 0) -> None:
        if depth > MAX_DEPTH or len(self.out) > MAX_INVOCATIONS or not text.strip():
            return
        toks, subst, heredocs = tokenize(text)
        for body in subst:
            self.parse(body, depth + 1)
        pipeline, stage = self._new_pipeline(), 0
        words: list[str] = []
        doc_lines: list[str] = []
        skip_next = False
        for idx, tok in enumerate(toks):
            if skip_next:
                skip_next = False
                continue
            if tok.kind == "word":
                words.append(tok.value)
                continue
            if tok.value in _REDIRECT_OPS:
                if idx in heredocs:
                    doc_lines += heredocs[idx]
                skip_next = True        # the redirection target is not an argument
                continue
            self._command(words, pipeline, stage, doc_lines, depth)
            words, doc_lines = [], []
            if tok.value in _PIPES:
                stage += 1
            else:
                pipeline, stage = self._new_pipeline(), 0
        self._command(words, pipeline, stage, doc_lines, depth)

    def _new_pipeline(self) -> int:
        self.pipelines += 1
        return self.pipelines

    def _command(self, words: list[str], pipeline: int, stage: int, doc: list[str], depth: int) -> None:
        while words and _ASSIGNMENT.match(words[0]):
            words = words[1:]
        via: tuple[str, ...] = ()
        while words:
            name = os.path.basename(words[0].lstrip("\\")) or words[0]
            args = words[1:]
            self.out.append(Invocation(name, args, pipeline, stage, via))
            if name in SHELLS or name == "eval":
                self._interpreter(name, args, doc, depth)
                return
            if name == "find":
                self._find_exec(args, depth)
                return
            if name not in _WRAPPERS:
                return
            via = via + (name,)
            words = self._unwrap(name, args, depth)

    def _unwrap(self, name: str, args: list[str], depth: int) -> list[str]:
        """Arguments of a wrapper -> the wrapped command."""
        takes_value = _WRAPPERS[name]
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                i += 1
                break
            if name == "env" and _ASSIGNMENT.match(a):
                i += 1
                continue
            if name == "env" and a in ("-S", "--split-string") and i + 1 < len(args):
                self.parse(args[i + 1], depth + 1)
                return []
            if a.startswith("-") and len(a) > 1:
                i += 2 if (a in takes_value and "=" not in a) else 1
                continue
            break
        rest = args[i:]
        if name == "timeout" and rest:      # timeout DURATION command
            rest = rest[1:]
        if name == "watch" and rest:        # watch runs its arguments through sh -c
            self.parse(" ".join(rest), depth + 1)
            return []
        return rest

    def _interpreter(self, name: str, args: list[str], doc: list[str], depth: int) -> None:
        if name == "eval":
            self.parse(" ".join(args), depth + 1)
            return
        for i, a in enumerate(args):
            if a.startswith("-") and not a.startswith("--") and "c" in a[1:] and i + 1 < len(args):
                self.parse(args[i + 1], depth + 1)
                return
        if doc and not [a for a in args if not a.startswith("-")]:   # bash <<EOF … EOF
            self.parse("\n".join(doc), depth + 1)

    def _find_exec(self, args: list[str], depth: int) -> None:
        i = 0
        while i < len(args):
            if args[i] in ("-exec", "-execdir", "-ok", "-okdir"):
                j = i + 1
                while j < len(args) and args[j] not in (";", "+"):
                    j += 1
                inner = args[i + 1:j]
                if inner:
                    self._command(inner, self._new_pipeline(), 0, [], depth + 1)
                i = j
            i += 1


def invocations(command: str) -> list[Invocation]:
    """Every program a shell command line would run, as far as can be told without executing it."""
    p = _Parser()
    p.parse(command or "")
    return p.out


# ----------------------------------------------------------------------------- matching
def _as_list(v) -> list[str]:
    if v is None:
        return []
    return [str(x) for x in ([v] if isinstance(v, (str, int)) else v)]


def positionals(inv: Invocation) -> list[str]:
    takes_value = OPTION_VALUES.get(inv.name, set())
    out, i, args = [], 0, inv.args
    while i < len(args):
        a = args[i]
        if a == "--":
            out += args[i + 1:]
            break
        if a.startswith("-") and len(a) > 1:
            i += 2 if (a in takes_value and "=" not in a) else 1
            continue
        out.append(a)
        i += 1
    return out


def _has_flag(args: list[str], flag: str) -> bool:
    if flag.startswith("--"):
        return any(a == flag or a.startswith(flag + "=") for a in args)
    if len(flag) == 2 and flag[0] == "-":
        return any(a == flag or (a.startswith("-") and not a.startswith("--") and len(a) > 2
                                 and a[1:].isalpha() and flag[1] in a[1:]) for a in args)
    return flag in args


def _option_value(args: list[str], opt: str, values: list[str]) -> bool:
    for i, a in enumerate(args):
        if a == opt and i + 1 < len(args) and any(fnmatchcase(args[i + 1], v) for v in values):
            return True
        if a.startswith(opt + "=") and any(fnmatchcase(a[len(opt) + 1:], v) for v in values):
            return True
    return False


INTERPRETERS = SHELLS | {"python", "python2", "python3", "perl", "ruby", "node", "php", "lua", "Rscript"}
_CODE_FLAGS = {"-c", "-e", "-E", "-m", "-p", "-r", "--eval", "--print", "--command"}


def runs_stdin(inv: Invocation) -> bool:
    """For an interpreter: does it execute the code it reads on standard input? `python3`, `python3 -`, `sh`,
    `sh -s` do; `python3 -c '…'`, `python3 tool.py`, `sh script.sh` read stdin only as data. Other programs: True."""
    name = re.sub(r"[\d.]+$", "", inv.name) or inv.name   # python3.12 -> python
    if inv.name not in INTERPRETERS and name not in INTERPRETERS:
        return True
    for a in inv.args:
        if a == "-" or a == "-s":
            return True
        if a in _CODE_FLAGS or (a.startswith("-") and not a.startswith("--") and len(a) > 2
                                and any(f"-{ch}" in _CODE_FLAGS for ch in a[1:])):
            return False
        if not a.startswith("-"):
            return False          # a script file
    return True


def matches(rule: dict, inv: Invocation, all_invs: list[Invocation]) -> bool:
    if not any(fnmatchcase(inv.name, c) for c in _as_list(rule.get("command"))):
        return False
    subs = _as_list(rule.get("subcommand"))
    if subs:
        pos = positionals(inv)
        if not any(pos[:len(s.split())] == s.split() for s in subs):
            return False
    flags = _as_list(rule.get("flags_any"))
    if flags and not any(_has_flag(inv.args, f) for f in flags):
        return False
    values = _as_list(rule.get("args_any"))
    if values and not any(a in values for a in inv.args):
        return False
    pats = _as_list(rule.get("args_glob"))
    if pats and not any(fnmatchcase(a, p) for a in inv.args for p in pats):
        return False
    for opt, values in (rule.get("options") or {}).items():
        if not _option_value(inv.args, opt, _as_list(values)):
            return False
    targets = _as_list(rule.get("pipe_to"))
    if targets and not any(o.pipeline == inv.pipeline and o.stage > inv.stage
                           and any(fnmatchcase(o.name, t) for t in targets) and runs_stdin(o) for o in all_invs):
        return False
    if rule.get("no_args") and inv.args:
        return False
    return True


def _rule_id(rule: dict, decision: str) -> str:
    return str(rule.get("id") or ("bash_deny" if decision == "deny" else "bash_ask"))


def check(command: str, cfg: dict, decision: str, reason_of: Callable[[dict], str],
          invs: Optional[list[Invocation]] = None) -> Decision:
    """First rule with this decision (deny or ask) matching the command line."""
    legacy_key = "bash_deny" if decision == "deny" else "bash_ask"
    for rule in cfg.get(legacy_key, []):
        if rule.get("regex") and re.search(rule["regex"], command):
            return decision, reason_of(rule), legacy_key
    rules = [r for r in cfg.get("shell_rules", []) if r.get("decision", "deny") == decision and not r.get("regex")]
    if not rules:
        return None
    invs = invocations(command) if invs is None else invs
    for rule in rules:
        for inv in invs:
            if matches(rule, inv, invs):
                return decision, reason_of(rule), _rule_id(rule, decision)
    return None


def runs_any(command: str, names: Iterable[str], invs: Optional[list[Invocation]] = None) -> Optional[str]:
    """Name of the first program among `names` (globs) that the command line runs."""
    names = list(names)
    for inv in invocations(command) if invs is None else invs:
        if any(fnmatchcase(inv.name, n) for n in names):
            return inv.name
    return None
