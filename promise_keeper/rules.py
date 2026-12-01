"""Rules and the deterministic check. No LLM is ever involved in deciding a block.

A rule is something the user confirmed. It keeps the user's exact words (``quote``)
so a block can show them, plus a small, explicit predicate that says exactly what it covers.
"""

from __future__ import annotations

import fnmatch
import os
import os as _real_os   # tests may swap `os` for a path model; real file checks use this
import re
import stat as _stat
import subprocess
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from .effects import (EXACT, OPAQUE, PARSED, CallEffects, arg_candidates, command_profile, effects_for, native,
                      python_reads_only, verb_of)

KINDS = ("protect_path", "forbid_tool", "forbid_command")
ACTIONS = ("block", "ask")

# Flags that mean the same thing, so "git push -f" and "git push --force" match one rule.
_ALIASES = {"-f": "--force", "--force-with-lease": "--force", "-d": "--delete", "-D": "--delete"}


@dataclass
class Rule:
    id: str
    kind: str
    quote: str                         # the user's exact words
    action: str = "block"              # block | ask (send to the human approval prompt)
    path: str = ""                     # protect_path
    ops: list[str] = field(default_factory=lambda: ["write", "delete"])
    tool_glob: str = ""                # forbid_tool
    words: list[str] = field(default_factory=list)  # forbid_command: all must appear in one command
    scope: str = "project"             # project | global
    root: str = ""                     # project root for scope=project
    strict_opaque: bool = True         # block code/shell we can't see into if it mentions the target
    status: str = "proposed"           # proposed | active | revoked
    created_at: str = ""
    expires_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Rule":
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)

    # Plain-language statement of coverage, shown on the confirmation card.
    def coverage(self) -> dict[str, list[str]]:
        if self.kind == "protect_path":
            return {
                "enforced": ["file edits and patches, by exact path"],
                "best_effort": ["terminal commands in bash, PowerShell or cmd, through cd, globs, "
                                "variables, nested shells, scripts and Makefiles"],
                "conservative": ["code that can write files and names this path, builds names at run time, "
                                 "or runs inside it" if self.strict_opaque
                                 else "code (python -c, execute_code) is NOT checked"],
                "not_covered": ["other plugins' tools that write without a path",
                                "a symlink swapped mid-command",
                                "changes made outside Hermes"],
            }
        if self.kind == "forbid_tool":
            return {
                "enforced": [f"any tool named like '{self.tool_glob}'"],
                "best_effort": [],
                "conservative": [],
                "not_covered": ["the same action done another way (e.g. curl in a terminal); "
                                "add a command rule for that"],
            }
        return {
            "enforced": [],
            "best_effort": [f"running {' '.join(self.words)} from a terminal, including spelling tricks, "
                            "nested shells, scripts, Makefiles, npm scripts and git aliases"],
            "conservative": ["code that starts programs and names this command, or builds program names "
                             "at run time, is blocked"],
            "not_covered": ["programs that run it internally (a binary or tool we can't read)"],
        }


@dataclass
class Verdict:
    rule: Rule
    action: str
    reason: str
    certainty: str

    def message(self) -> str:
        how = " (code it can't see inside, stopped to be safe)" if self.certainty == OPAQUE else ""
        verb = "Blocked" if self.action == "block" else "Needs your OK"
        return (f"{verb} by Promise Keeper rule {self.rule.id}{how}: {self.reason}\n"
                f"You told me: “{self.rule.quote}”\n"
                f"Only the user can change this rule (/promise revoke {self.rule.id}).")


def _strip_stream(p: str) -> str:
    """NTFS: file.txt:stream and file.txt::$DATA are the same file."""
    if os.path.sep != "\\":
        return p
    drive, rest = os.path.splitdrive(p)
    return drive + rest.split(":", 1)[0] if ":" in rest else p


def _strip_trailing(p: str) -> str:
    """Windows drops trailing dots and spaces from every name: `prod.` and `prod ` are `prod`."""
    if os.path.sep != "\\":
        return p
    drive, rest = os.path.splitdrive(p)
    parts = re.split(r"([\\/]+)", rest)
    for k, part in enumerate(parts):
        if part and part not in (".", "..") and not re.fullmatch(r"[\\/]+", part):
            parts[k] = part.rstrip(" .") or part
    return drive + "".join(parts)


def _long_path(p: str) -> str:
    """Windows 8.3 short names (PROD~1) -> the long name, using the nearest folder that exists."""
    if os.path.sep != "\\" or _real_os.name != "nt" or "~" not in p:
        return p
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(32768)
        probe, tail = p, []
        while True:
            if _real_os.path.exists(probe):
                n = ctypes.windll.kernel32.GetLongPathNameW(probe, buf, 32768)
                if not 0 < n < 32768:
                    return p
                return _real_os.path.join(buf.value, *reversed(tail)) if tail else buf.value
            head, name = _real_os.path.split(probe)
            if head == probe or not name:
                return p
            tail.append(name)
            probe = head
    except Exception:
        return p


def _norm(path: str, base: str, follow: bool = True) -> str:
    """Absolute, normalised path. Literal: no quote stripping, no $VAR expansion
    (the shell reader already did that where a shell would)."""
    p = os.path.expanduser(path) if path.startswith("~") else native(path)
    p = _strip_stream(p)
    if not os.path.isabs(p):
        p = os.path.join(native(base) if base else os.getcwd(), p)
    p = os.path.normpath(_strip_trailing(p))
    if follow:
        try:
            p = os.path.realpath(p)
        except (OSError, ValueError):
            p = os.path.abspath(p)
    else:   # rm/unlink act on the link itself, not what it points to
        head, tail = os.path.split(p)
        try:
            head = os.path.realpath(head)
        except (OSError, ValueError):
            pass
        p = os.path.join(head, tail)
    return os.path.normcase(os.path.normpath(_long_path(p)))


def _inside(child: str, parent: str) -> bool:
    try:
        return os.path.commonpath([child, parent]) == parent
    except ValueError:  # different drives on Windows
        return False


def _in_scope(rule: Rule, cwd: str) -> bool:
    if rule.status != "active":
        return False
    # A protected path is protected wherever the call comes from: it's an absolute place.
    if rule.scope == "global" or not rule.root or rule.kind == "protect_path":
        return True
    return _inside(_norm(cwd, cwd), _norm(rule.root, rule.root))


def _mentions(text: str, rule_path: str, target: str) -> bool:
    low = text.replace("\\", "/").lower()
    cands = {rule_path.replace("\\", "/").lower().rstrip("/"), target.replace("\\", "/").lower().rstrip("/")}
    tail = target.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
    if len(tail) >= 3:
        cands.add(tail)
    return any(c and re.search(r"(?<![\w.-])" + re.escape(c) + r"(?![\w-])", low) for c in cands)


def _glob_hits(pattern: str, target: str) -> bool:
    """Could this glob touch the protected target (or a folder holding it)?"""
    c = target
    while True:
        if fnmatch.fnmatchcase(c, pattern):
            return True
        parent = os.path.dirname(c)
        if parent == c:
            break
        c = parent
    first = min((i for i, ch in enumerate(pattern) if ch in "*?["), default=len(pattern))
    static = os.path.dirname(pattern[:first]) if first < len(pattern) else pattern
    if static and _inside(static, target):
        return True
    # Does anything that exists inside the protected folder match right now?
    try:
        if _real_os.path.isdir(target):
            seen = 0
            for root, dirs, files in _real_os.walk(target):
                for name in dirs + files:
                    seen += 1
                    if seen > 5000:
                        return True        # too big to check: assume it can match
                    if fnmatch.fnmatchcase(os.path.normcase(_real_os.path.join(root, name)), pattern):
                        return True
    except (OSError, ValueError):
        return True
    return False


def _hardlinked(path: str, target: str) -> bool:
    """Writing through another name for a protected file still changes it."""
    try:
        st = _real_os.stat(path)
        if not _stat.S_ISREG(st.st_mode) or st.st_nlink < 2:
            return False
        key = (st.st_dev, st.st_ino)
        if _real_os.path.isfile(target):
            t = _real_os.stat(target)
            return (t.st_dev, t.st_ino) == key
        seen = 0
        for root, _dirs, files in _real_os.walk(target):
            for f in files:
                seen += 1
                if seen > 5000:
                    return False
                try:
                    t = _real_os.stat(_real_os.path.join(root, f))
                except OSError:
                    continue
                if (t.st_dev, t.st_ino) == key:
                    return True
    except (OSError, ValueError):
        return False
    return False


def _git_tracked(target: str) -> Optional[bool]:
    """Does git track any file at or under `target`? None when git can't say (no repo, no git, too slow)."""
    d = target if _real_os.path.isdir(target) else os.path.dirname(target)
    try:
        # Metadata inspection must not execute a repository's filesystem monitor.
        r = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", d, "ls-files", "-z", "--", target],
                           capture_output=True, timeout=3)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if r.returncode != 0:
        return None
    return bool(r.stdout.strip(bytes([0, 32, 10])))


def _covers(pattern: str, base: str, target: str) -> bool:
    """Is the protected path under the folder a `find -path` exclusion names (./prod, ./prod/*)?"""
    pat = re.sub(r"[\\/]?\*+$", "", pattern)
    if not pat or any(c in pat for c in "?["):
        return False
    try:
        return _inside(target, _norm(pat, base))
    except (OSError, ValueError):
        return False


# Options whose value names an environment, namespace, test filter or similar, never a folder.
_NAME_OPTIONS = {"-n", "--namespace", "-k", "--keyword", "-m", "--marker", "-e", "--env", "--environment", "--stage",
                 "--profile", "--context", "--kube-context", "-l", "--label", "--selector", "--tag", "--name",
                 "--region", "-var", "--var", "--set", "--filter", "--branch", "-b", "--project", "--cluster",
                 "--account", "--app", "--service", "--release", "--channel", "--target-env", "--mode"}


def _command_verdict(rule: Rule, e: Any, cwd: str, target: str) -> Optional[Verdict]:
    """Default for programs we don't know: pointing into the protected path, or running inside it,
    is a write unless the program is on the read-only list."""
    cls, args, treeish = command_profile(e.argv)
    if cls in ("ro", "named"):
        return None
    base = _effect_base(cwd, e.base)
    verb = verb_of(e.argv[0])
    if cls == "other":
        for i, a in enumerate(args):
            prev = args[i - 1].lower() if i else ""
            for c in arg_candidates(a):
                bare = not re.search(r"[\\/.~]", c)
                if bare and not _real_os.path.exists(os.path.join(base, c)):
                    continue            # a bare word that isn't a file here
                # A bare word given to a naming option is a name, not a folder: `-n prod`, `-k prod`,
                # `--env prod`, `--env=prod`, `env=prod`. Any other option may take a path, so it still counts.
                key = a.split("=", 1)[0].lower() if c != a else ""
                if bare and c != a and (not key.startswith("-") or key in _NAME_OPTIONS):
                    continue
                if bare and c == a and prev in _NAME_OPTIONS:
                    continue
                try:
                    p = _norm(c, base)
                except (OSError, ValueError):
                    continue
                if _inside(p, target):
                    return Verdict(rule, rule.action, f"'{verb}' is not known to be read-only and works on {c}, "
                                   f"which is inside {rule.path}", PARSED)
                if treeish and _inside(target, p):
                    return Verdict(rule, rule.action, f"'{verb}' rewrites whole folders and was given {c}, "
                                   f"which holds {rule.path}", PARSED)
    try:
        here = _norm(".", base)
    except (OSError, ValueError):
        return None
    if _inside(here, target):
        return Verdict(rule, rule.action, f"'{verb}' is not known to be read-only and runs inside {rule.path}", PARSED)
    return None


def _norm_tokens(words: Any, first_is_command: bool = True) -> list[str]:
    out: list[str] = []
    for k, t in enumerate(words):
        t = str(t)
        if k == 0 and first_is_command:
            out.append(verb_of(t))
            continue
        low = t.lower()
        if re.fullmatch(r"-[A-Za-z]{2,}", t):
            out.extend(_ALIASES.get("-" + ch, "-" + ch).lower() for ch in t[1:])
        elif low.startswith(("--force-with-lease", "--force-if-includes")):
            out.append("--force")
        elif t.startswith("+") and len(t) > 1 and k > 0:
            out.extend([low, "--force"])     # +refspec force-pushes
        else:
            out.append(_ALIASES.get(t, t).lower())
    return out


def _cmd_match(want: list[str], have: list[str], dynamic_name: bool) -> bool:
    if not want or not have:
        return False
    if want[0].startswith("-"):
        return set(want) <= set(have)
    return (dynamic_name or have[0] == want[0]) and set(want[1:]) <= set(have[1:])


def _effect_base(cwd: str, e_base: str) -> str:
    if not e_base:
        return cwd
    e_base = native(e_base)
    if e_base.startswith("~"):
        return os.path.expanduser(e_base)
    return e_base if os.path.isabs(e_base) else os.path.join(cwd or os.getcwd(), e_base)


def _call_dirs(call: CallEffects, cwd: str) -> list[str]:
    """Every folder this call works in: its workdir and each `cd` inside a command."""
    dirs = [_effect_base(cwd, call.cwd)] if call.cwd else []
    dirs += [_effect_base(cwd, e.base) for e in call.effects if e.base]
    return dirs


def _applies(rule: Rule, call: CallEffects, cwd: str) -> bool:
    # A project rule applies when the agent's cwd, or any folder the call itself works in,
    # is inside the project. (Under a gateway the process cwd is not the agent's folder.)
    if _in_scope(rule, cwd):
        return True
    return rule.status == "active" and any(_in_scope(rule, d) for d in _call_dirs(call, cwd))


def check(rule: Rule, call: CallEffects, cwd: str) -> Optional[Verdict]:
    if not _applies(rule, call, cwd):
        return None
    if rule.kind == "forbid_tool":
        if fnmatch.fnmatch(call.tool, rule.tool_glob):
            return Verdict(rule, rule.action, f"the tool '{call.tool}' is not allowed", EXACT)
        return None
    if rule.kind == "protect_path":
        target = _norm(rule.path, rule.root or cwd)
        for e in call.effects:
            if e.kind not in rule.ops:
                continue
            base = _effect_base(cwd, e.base)
            if any(f.startswith("excl:") and _covers(f[5:], base, target) for f in e.flags):
                continue                # find ... -not -path ./prod/*: that search never enters it
            if "tracked" in e.flags or "tracked-fb" in e.flags:
                q = _norm(e.target, base)
                if _inside(q, target) or _inside(target, q):
                    t = _git_tracked(target)
                    if t or (t is None and "tracked-fb" in e.flags):
                        return Verdict(rule, rule.action, f"{e.source} rewrites tracked files in {rule.path}",
                                       e.certainty)
                continue
            if "glob" in e.flags:
                if _glob_hits(_norm(e.target, base, follow=False), target):
                    return Verdict(rule, rule.action, f"{e.kind} of {e.target} can match {rule.path}", e.certainty)
                continue
            p = _norm(e.target, base, follow=not (e.kind == "delete" or "nofollow" in e.flags))
            if _inside(p, target):
                return Verdict(rule, rule.action, f"{e.kind} of {e.target} is inside {rule.path}", e.certainty)
            # Deleting a parent folder, or rewriting a whole tree, takes the protected path with it.
            if (e.kind == "delete" or "tree" in e.flags) and _inside(target, p):
                what = "deleting" if e.kind == "delete" else "rewriting everything in"
                return Verdict(rule, rule.action, f"{what} {e.target} would change {rule.path}", e.certainty)
            if e.kind == "write" and _hardlinked(p, target):
                return Verdict(rule, rule.action, f"{e.target} is another name (hard link) for a file in {rule.path}",
                               e.certainty)
        if {"write", "delete"} & set(rule.ops):
            for e in call.effects:
                if e.kind == "command" and e.argv:
                    v = _command_verdict(rule, e, cwd, target)
                    if v:
                        return v
        if rule.strict_opaque:
            for e in call.effects:
                if e.kind != "opaque":
                    continue
                # Python is judged by its syntax tree, not by text patterns: a write mode held in a
                # variable or an aliased open() has no telltale text, so any Python that names the
                # protected path must be proven read-only.
                python = e.source == "code:python"
                if "writes" not in e.flags and not python:
                    continue
                if _mentions(e.target, rule.path, target):
                    ebase = _effect_base(cwd, e.base)

                    def protected(text: str, writing: bool, ebase: str = ebase) -> bool:
                        if _mentions(text, rule.path, target):
                            return True
                        try:
                            q = _norm(text, ebase)
                        except (OSError, ValueError):
                            return True
                        return _inside(q, target) or (writing and _inside(target, q))

                    # Python that only reads the protected path and writes elsewhere is fine.
                    marks = frozenset(tuple(int(x) for x in f[3:].split(":")) for f in e.flags if f.startswith("hs:"))
                    if not (e.source == "code:python" and "spawns" not in e.flags
                            and python_reads_only(e.target, protected, marks)):
                        return Verdict(rule, rule.action, f"code that can write files mentions {rule.path}", OPAQUE)
                if "writes" not in e.flags:
                    continue
                if "dynamic" in e.flags:
                    return Verdict(rule, rule.action, "code that can write files builds names at run time, "
                                   f"so it can't be proven to stay out of {rule.path}", OPAQUE)
                if _inside(_norm(".", _effect_base(cwd, e.base)), target):
                    return Verdict(rule, rule.action, f"code that can write files runs inside {rule.path}", OPAQUE)
        return None
    if rule.kind == "forbid_command":
        want = _norm_tokens(rule.words)
        for e in call.effects:
            if e.kind == "command" and e.argv:
                if _cmd_match(want, _norm_tokens(e.argv), "dyn-name" in e.flags):
                    return Verdict(rule, rule.action, f"command matches '{' '.join(rule.words)}'", PARSED)
            if e.kind == "opaque" and "spawns" in e.flags and rule.strict_opaque:
                lits = set(_norm_tokens(e.argv, first_is_command=False))
                if want and set(want) <= lits:
                    return Verdict(rule, rule.action, f"code runs '{' '.join(rule.words)}'", OPAQUE)
                if "dynamic" in e.flags:
                    return Verdict(rule, rule.action, "code runs programs with names built at run time, "
                                   f"so it can't be proven not to run '{' '.join(rule.words)}'", OPAQUE)
        return None
    return None


def evaluate(rules: list[Rule], tool: str, args: dict[str, Any] | None, cwd: str, *,
             strict: bool = False) -> Optional[Verdict]:
    """First blocking verdict wins over 'ask'. Deterministic and fast."""
    if strict and tool not in ("read_file", "search_files"):
        rule = Rule(id="R0", kind="forbid_tool", tool_glob="*", scope="global", status="active",
                    quote="(built in) strict read-only mode")
        return Verdict(rule, "block", "strict mode refuses unverified execution; use read_file or search_files. "
                       "Shell, code, writes and unknown tools are blocked.", EXACT)
    call = effects_for(tool, args, cwd)
    ask: Optional[Verdict] = None
    for rule in rules:
        v = check(rule, call, cwd)
        if v and v.action == "block":
            return v
        if v and ask is None:
            ask = v
    return ask
