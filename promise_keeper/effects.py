"""Turn a tool call into the effects it will have: files written, files deleted,
commands run, code we can only partly see into. Pure Python, no Hermes imports.

Coverage is honest. Each effect says where it came from:
  EXACT   a structured argument (write_file path, patch headers)
  PARSED  our shell reading of a command
  OPAQUE  code we can't fully see into; flags say what it might do
          ("writes", "spawns", "dynamic" = builds strings at run time)

Shell text is read twice when it could be Windows (backslashes, ^, backticks):
once with POSIX rules and once with cmd/PowerShell rules. Both readings count,
because we don't know which shell will run it.
"""

from __future__ import annotations

import base64
import os
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

EXACT = "exact"
PARSED = "parsed"
OPAQUE = "opaque"

_MAX_DEPTH = 4
_MAX_SCRIPT = 256_000


@dataclass(frozen=True)
class Effect:
    kind: str                    # write | delete | command | tool | opaque
    target: str                  # path, command text, code text, or tool name
    certainty: str               # EXACT | PARSED | OPAQUE
    source: str = ""             # which argument / parser produced it
    base: str = ""               # directory target is relative to ("" = the call's cwd)
    flags: frozenset = frozenset()   # tree, nofollow, glob, literal, writes, spawns, dynamic, dyn-name
    argv: tuple = ()             # command words (command) or string-literal words (opaque)


@dataclass
class CallEffects:
    tool: str
    effects: list[Effect] = field(default_factory=list)
    cwd: str = ""                # the call's workdir, if any

    def add(self, kind: str, target: str, certainty: str, source: str = "", base: str = "",
            flags: Iterable[str] = (), argv: Iterable[str] = ()) -> None:
        if not target and kind != "opaque":
            return
        e = Effect(kind, target, certainty, source, base, frozenset(flags), tuple(argv))
        if e not in self.effects:
            self.effects.append(e)


# ----------------------------------------------------------------------------- paths

_WIN_ABS = re.compile(r"^[A-Za-z]:[\\/]")
_PS_PROVIDER = re.compile(r"^(?:Microsoft\.PowerShell\.Core\\)?FileSystem::", re.I)
_GLOB_CHARS = set("*?[")
_BRACE = re.compile(r"^(.*?)\{([^{}]*,[^{}]*)\}(.*)$", re.S)


def is_abs(p: str) -> bool:
    return p.startswith(("/", "\\", "~")) or bool(_WIN_ABS.match(p))


_MSYS_DRIVE = re.compile(r"^[\\/](?:cygdrive[\\/]|mnt[\\/])?([A-Za-z])(?::(?=[\\/]|$)|(?=[\\/]|$))")
_EXT_PREFIX = re.compile(r"^[\\/]{2}[?.][\\/](UNC[\\/])?", re.I)


def native(p: str) -> str:
    """On Windows, Hermes runs terminal commands in Git Bash, where E:\\x is written /e/x
    (also /cygdrive/e/x, /mnt/e/x under WSL, and /e:/x). Map those to the real drive path.
    Extended-length prefixes (\\\\?\\C:\\x, //?/C:/x) are dropped."""
    if os.name != "nt":
        return p
    m = _EXT_PREFIX.match(p)
    if m:
        p = ("//" if m.group(1) else "") + p[m.end():]
    m = _MSYS_DRIVE.match(p)
    return f"{m.group(1).upper()}:{p[m.end():] or '/'}" if m else p


def join(base: str, p: str) -> str:
    if not base or is_abs(p):
        return p
    if not p:
        return base
    return base.rstrip("/\\") + "/" + p


def _basename(p: str) -> str:
    return re.split(r"[\\/]", p.rstrip("/\\"))[-1] if p.rstrip("/\\") else p


def _dirname(p: str) -> str:
    parts = re.split(r"[\\/]", p.rstrip("/\\"))
    return "/".join(parts[:-1]) if len(parts) > 1 else ""


def _expand_braces(word: str, limit: int = 64) -> list[str]:
    m = _BRACE.match(word)
    if not m:
        return [word]
    out: list[str] = []
    for alt in m.group(2).split(","):
        out.extend(_expand_braces(m.group(1) + alt + m.group(3), limit))
        if len(out) >= limit:
            break
    return out[:limit]


# ----------------------------------------------------------------------------- lexer

@dataclass
class Word:
    parts: list = field(default_factory=list)   # (kind, text): lit | var | sub | expr
    glob: bool = False                          # an unquoted * ? [ appeared

    def resolve(self, vars_: dict[str, str]) -> tuple[str, Optional[str]]:
        """Return (text, dyn) where dyn is None, 'var' (unknown variable) or 'code'."""
        out, dyn = [], None
        for kind, t in self.parts:
            if kind == "lit":
                out.append(t)
            elif kind == "var":
                v = vars_.get(t)
                if v is None and t not in ("_", "PSItem"):    # `$_` is the pipeline item, not an env var
                    v = os.environ.get(t)
                if v is None:
                    out.append("$" + t)
                    dyn = dyn or "var"
                else:
                    out.append(v)
            elif kind == "sub":
                out.append("$(" + t + ")")
                dyn = "code"
            elif kind == "expr":
                vals = _ps_literal(t)
                if vals is None:
                    out.append("(" + t + ")")
                    dyn = "code"
                else:
                    out.append(",".join(vals))
        return "".join(out), dyn


@dataclass
class SimpleCmd:
    words: list[Word]
    redirs: list[tuple[str, Word]]
    subs: list[str]
    piped: bool = False          # fed by a pipe (or inside a script block fed by one)


def _match_paren(text: str, i: int) -> int:
    """text[i] == '('; return index of the matching ')' (or len-1)."""
    depth, j, n = 0, i, len(text)
    while j < n:
        c = text[j]
        if c in "'\"":
            k = text.find(c, j + 1)
            j = n - 1 if k < 0 else k
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return n - 1


_PS_TOKEN = re.compile(r"\s*(?:'([^']*)'|\"([^\"$`]*)\"|(\+)|(,))\s*")


def _ps_literal(expr: str) -> Optional[list[str]]:
    """Evaluate a PowerShell expression made only of string literals, + and commas."""
    items, cur, pos, want_str = [], None, 0, True
    expr = expr.strip()
    if not expr:
        return None
    while pos < len(expr):
        m = _PS_TOKEN.match(expr, pos)
        if not m or m.end() == pos:
            return None
        pos = m.end()
        s = m.group(1) if m.group(1) is not None else m.group(2)
        if s is not None:
            if not want_str:
                return None
            cur = (cur or "") + s
            want_str = False
        elif m.group(3):
            if want_str:
                return None
            want_str = True
        else:
            if cur is None:
                return None
            items.append(cur)
            cur, want_str = None, True
    if cur is None or want_str:
        return None
    items.append(cur)
    return items


_ANSI = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "0": "\0",
         "\\": "\\", "'": "'", '"': '"', "?": "?"}
_VAR = re.compile(r"(?:env:)?([A-Za-z_][A-Za-z0-9_]*)")


def lex(text: str, win: bool) -> list[SimpleCmd]:
    cmds: list[SimpleCmd] = []
    words: list[Word] = []
    redirs: list[tuple[str, Word]] = []
    subs: list[str] = []
    heredocs: list[tuple[str, bool]] = []
    st = {"w": Word(), "started": False, "redir": None, "pipe": False}
    blocks: list[bool] = []      # one entry per open `{`: was the command before it piped?
    n = len(text)

    def lit(s: str, unquoted: bool = False) -> None:
        w = st["w"]
        st["started"] = True
        if unquoted and any(c in "*?[{" for c in s):
            w.glob = True
        if w.parts and w.parts[-1][0] == "lit":
            w.parts[-1] = ("lit", w.parts[-1][1] + s)
        else:
            w.parts.append(("lit", s))

    def part(kind: str, s: str) -> None:
        st["started"] = True
        st["w"].parts.append((kind, s))

    def flush() -> None:
        if st["started"]:
            if st["redir"] is not None:
                redirs.append((st["redir"], st["w"]))
                st["redir"] = None
            else:
                words.append(st["w"])
        st["w"], st["started"] = Word(), False

    def end() -> None:
        nonlocal words, redirs, subs
        flush()
        if words or redirs or subs:
            cmds.append(SimpleCmd(words, redirs, subs, st["pipe"] or bool(blocks and blocks[-1])))
            st["pipe"] = False
        words, redirs, subs = [], [], []

    def read_var(j: int) -> int:
        """text[j] == '$'. Adds a var/sub part; returns new index."""
        if text.startswith("$((", j):
            k = _match_paren(text, j + 1)
            part("lit", "0")
            return k + 1
        if text.startswith("$(", j):
            k = _match_paren(text, j + 1)
            inner = text[j + 2:k]
            part("sub", inner)
            subs.append(inner)
            return k + 1
        if text.startswith("${", j):
            k = text.find("}", j)
            k = n if k < 0 else k
            m = _VAR.match(text, j + 2)
            if m and m.end() == k:
                part("var", m.group(1))
            else:
                part("sub", text[j + 2:k])
            return k + 1
        m = _VAR.match(text, j + 1)
        if m:
            part("var", m.group(1))
            return m.end()
        lit("$")
        return j + 1

    i = 0
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        # line continuations
        if c == "\\" and not win and nxt == "\n":
            i += 2
            continue
        if c == "\\" and not win and text.startswith("\r\n", i + 1):
            i += 3
            continue
        if c == "`" and win and nxt in ("\n", "\r"):
            i += 3 if text.startswith("\r\n", i + 1) else 2
            continue
        if c in " \t\r":
            flush()
            i += 1
            continue
        if c == "\n":
            end()
            i += 1
            while heredocs:
                delim, strip = heredocs.pop(0)
                while i < n:
                    j = text.find("\n", i)
                    line = text[i:j if j >= 0 else n]
                    i = j + 1 if j >= 0 else n
                    if (line.lstrip("\t") if strip else line).rstrip("\r") == delim:
                        break
            continue
        if c == "#" and not st["started"]:
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "'":
            j = text.find("'", i + 1)
            j = n if j < 0 else j
            lit(text[i + 1:j])
            i = j + 1
            continue
        if c == "$" and nxt == "'" and not win:
            j, buf = i + 2, []
            while j < n and text[j] != "'":
                if text[j] == "\\" and j + 1 < n:
                    e = text[j + 1]
                    hx = re.match(r"x([0-9a-fA-F]{1,2})", text[j + 1:j + 4])
                    if hx:
                        buf.append(chr(int(hx.group(1), 16)))
                        j += 1 + len(hx.group(0))
                        continue
                    buf.append(_ANSI.get(e, "\\" + e))
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            lit("".join(buf))
            i = j + 1
            continue
        if c == '"':
            j = i + 1
            st["started"] = True
            while j < n and text[j] != '"':
                ch = text[j]
                if ch == "\\" and not win and j + 1 < n:
                    e = text[j + 1]
                    if e == "\n":
                        j += 2
                        continue
                    if e in '$`"\\':
                        lit(e)
                        j += 2
                        continue
                    lit("\\")
                    j += 1
                    continue
                if ch == "`" and win and j + 1 < n:
                    lit(text[j + 1])
                    j += 2
                    continue
                if ch == "`" and not win:
                    k = text.find("`", j + 1)
                    k = n if k < 0 else k
                    part("sub", text[j + 1:k])
                    subs.append(text[j + 1:k])
                    j = k + 1
                    continue
                if ch == "$":
                    j = read_var(j)
                    continue
                if ch == "%" and win:
                    m = re.match(r"%([A-Za-z_][A-Za-z0-9_]*)%", text[j:])
                    if m:
                        part("var", m.group(1))
                        j += m.end()
                        continue
                lit(ch)
                j += 1
            i = j + 1
            continue
        if c == "\\" and not win:
            if nxt:
                lit(nxt)
            i += 2
            continue
        if win and c == "^":
            if nxt:
                lit(nxt)
            i += 2
            continue
        if c == "`":
            if win:
                if nxt:
                    lit(nxt)
                i += 2
                continue
            k = text.find("`", i + 1)
            k = n if k < 0 else k
            part("sub", text[i + 1:k])
            subs.append(text[i + 1:k])
            i = k + 1
            continue
        if c == "$":
            i = read_var(i)
            continue
        if c == "%" and win:
            m = re.match(r"%([A-Za-z_][A-Za-z0-9_]*)%", text[i:])
            if m:
                part("var", m.group(1))
                i += m.end()
                continue
        if c == "@" and nxt == "(" and not st["started"]:
            k = _match_paren(text, i + 1)
            part("expr", text[i + 2:k])
            i = k + 1
            continue
        if c == "(":
            if not st["started"] and not words:
                end()
                i += 1
                continue
            if not st["started"]:
                k = _match_paren(text, i)
                part("expr", text[i + 1:k])
                i = k + 1
                continue
            lit("(")
            i += 1
            continue
        if c == ")":
            end()
            i += 1
            continue
        if c in "{}" and not st["started"] and (not nxt or nxt in " \t\r\n;"):
            before = len(cmds)
            end()
            if c == "{":
                blocks.append(len(cmds) > before and cmds[-1].piped)
            elif blocks:
                blocks.pop()
            i += 1
            continue
        if c == "&" and nxt == ">":
            flush()
            i += 1
            continue
        if c in ";&|":
            end()
            st["pipe"] = c == "|" and text[i:i + 2] != "||"
            i += 2 if text[i:i + 2] in ("&&", "||", ";;", "|&") else 1
            continue
        if c in "<>":
            w = st["w"]
            if st["started"] and all(k == "lit" for k, _ in w.parts) and "".join(t for _, t in w.parts).isdigit():
                st["w"], st["started"] = Word(), False
            else:
                flush()
            if text.startswith("<<<", i):
                st["redir"] = "<"
                i += 3
            elif text.startswith("<<", i):
                i += 2
                strip = text[i:i + 1] == "-"
                i += 1 if strip else 0
                m = re.match(r"[ \t]*(['\"]?)([^\s'\"<>;&|]+)\1", text[i:])
                if m:
                    heredocs.append((m.group(2), strip))
                    i += m.end()
            elif text.startswith(">&", i) or text.startswith("<&", i):
                m = re.match(r"[<>]&[ \t]*(\d+|-)", text[i:])
                if m:
                    i += m.end()
                else:
                    st["redir"] = ">" if c == ">" else "<"
                    i += 2
            elif text.startswith(">>", i):
                st["redir"] = ">>"
                i += 2
            elif text.startswith(">|", i):
                st["redir"] = ">"
                i += 2
            else:
                st["redir"] = ">" if c == ">" else "<"
                i += 1
            continue
        lit(c, unquoted=True)
        i += 1
    end()
    return cmds


# ----------------------------------------------------------------------------- command knowledge

_KEYWORDS = {"if", "then", "elif", "else", "fi", "do", "done", "while", "until", "!", "{", "}", "time", "esac", "in"}
_SKIP_WHOLE = {"for", "case", "select", "function", "foreach", "switch"}
_WRAPPERS = {"command", "builtin", "exec", "nohup", "stdbuf", "nice", "ionice", "chrt", "taskset",
             "caffeinate", "unbuffer", "strace", "ltrace", "catchsegv", "noglob", "doas", "sudo",
             "env", "timeout", "busybox", "xargs", "start-process", "time"}
_WRAPPER_VALUE_OPTS = {
    "sudo": {"-u", "-g", "-U", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "--user", "--group", "--chdir"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C", "-S", "--unset", "--chdir", "--split-string"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "xargs": {"-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "--max-args", "--max-procs", "--arg-file"},
    "stdbuf": {"-i", "-o", "-e"},
    "taskset": {"-c"},
}
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "fish", "tcsh", "csh", "yash", "git-bash"}
_PWSH = {"pwsh", "powershell", "powershell_ise"}
_INTERP = {"python": ["-c"], "python3": ["-c"], "python2": ["-c"], "py": ["-c"], "pypy": ["-c"], "pypy3": ["-c"],
           "node": ["-e", "--eval", "-p", "--print"], "nodejs": ["-e", "--eval", "-p", "--print"],
           "bun": ["-e", "--eval", "-p", "--print"], "deno": ["eval"], "ruby": ["-e"], "perl": ["-e", "-E"],
           "php": ["-r"], "lua": ["-e"], "rscript": ["-e"], "osascript": ["-e"], "julia": ["-e"],
           "tsx": ["-e", "--eval"], "ts-node": ["-e", "--eval"]}

_DELETE = {"rm", "unlink", "shred", "del", "erase", "rd", "rmdir", "remove-item", "ri", "trash", "trash-put", "srm"}
_MOVE = {"mv", "move", "move-item", "mi"}
_RENAME = {"ren", "rename", "rename-item", "rni"}
_COPY = {"cp", "copy", "copy-item", "cpi", "xcopy", "robocopy", "install", "rsync", "scp", "ln", "link", "ditto"}
_TARGET_DIR = {"-t", "--target-directory", "-S", "--suffix"}
_COPY_VALUE_OPTS = {
    "cp": _TARGET_DIR, "ln": _TARGET_DIR, "link": set(), "ditto": set(), "copy": set(), "xcopy": set(),
    "install": _TARGET_DIR | {"-m", "--mode", "-o", "--owner", "-g", "--group"},
    "scp": {"-P", "-i", "-F", "-o", "-l", "-S", "-c", "-J"},
    "rsync": _TARGET_DIR | {"-e", "--rsh", "--exclude", "--include", "--filter", "-f", "--files-from", "-M",
                            "--backup-dir", "--chmod", "--chown", "--link-dest", "--compare-dest",
                            "--exclude-from", "--include-from"},
}
_LISTERS = {"ls", "dir", "gci", "get-childitem", "tree", "find", "fd", "ll", "la"}
_COMPILERS = {"gcc", "g++", "cc", "c++", "clang", "clang++", "rustc", "ld", "nvcc", "tcc", "cl", "gfortran"}
_TOUCHLIKE = {"touch", "mkdir", "md", "tee", "truncate", "new-item", "ni", "chmod", "chown", "chgrp",
              "setfacl", "chattr", "attrib", "icacls", "takeown", "fallocate", "mkfifo", "mknod", "tee-object"}
_CONTENT = {"set-content", "sc", "add-content", "ac", "out-file", "clear-content", "clc", "set-item", "si",
            "export-csv", "export-clixml"}
_PS_VALUE = {"-path", "-literalpath", "-destination", "-value", "-name", "-itemtype", "-filepath",
             "-encoding", "-include", "-exclude", "-filter", "-credential", "-stream", "-newname",
             "-target", "-delimiter", "-inputobject", "-argumentlist", "-workingdirectory", "-pspath", "-lp"}
_CMD_SLASH = {"del", "erase", "rd", "rmdir", "copy", "move", "ren", "rename", "xcopy", "robocopy", "md", "mkdir",
              "attrib", "icacls", "takeown"}
_DEVNULL = {"/dev/null", "nul", "$null", "/dev/stdout", "/dev/stderr", "/dev/tty", "con"}
_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\+?=(.*)$", re.S)


def verb_of(word: str) -> str:
    v = re.split(r"[\\/]", word)[-1].lower()
    for suffix in (".exe", ".com", ".cmd", ".bat"):
        if v.endswith(suffix):
            return v[: -len(suffix)]
    return v


def _is_ps(verb: str) -> bool:
    return "-" in verb or verb in {"ri", "mi", "cpi", "rni", "ni", "sc", "ac", "clc", "si", "sl"}


def parse_args(args: list[str], takes: set[str] = frozenset(), slash: bool = False,
               ps: bool = False) -> tuple[list[str], dict[str, list[str]]]:
    """Split arguments into positionals and options. Understands --, bundled short
    flags (-rf, -tDIR), --opt=value, PowerShell -Param:value and cmd /x switches."""
    pos: list[str] = []
    opts: dict[str, list[str]] = {}
    i, done = 0, False
    while i < len(args):
        a = args[i]
        if done or a == "-" or not a:
            pos.append(a)
            i += 1
            continue
        if a == "--":
            done = True
            i += 1
            continue
        if slash and re.match(r"^/[A-Za-z?]+(?::.*)?$", a):
            opts.setdefault(a.lower(), []).append("")
            i += 1
            continue
        if a.startswith("--"):
            k, eq, v = a.partition("=")
            k = k.lower()
            if eq:
                opts.setdefault(k, []).append(v)
            elif k in takes and i + 1 < len(args):
                opts.setdefault(k, []).append(args[i + 1])
                i += 1
            else:
                opts.setdefault(k, []).append("")
            i += 1
            continue
        if a.startswith("-") and len(a) > 1:
            if ps:
                k, colon, v = a.partition(":")
                k = k.lower()
                if colon:
                    opts.setdefault(k, []).append(v)
                elif k in takes and i + 1 < len(args):
                    opts.setdefault(k, []).append(args[i + 1])
                    i += 1
                else:
                    opts.setdefault(k, []).append("")
                i += 1
                continue
            j = 1
            while j < len(a):
                f = "-" + a[j]
                if f in takes:
                    if j + 1 < len(a):
                        opts.setdefault(f, []).append(a[j + 1:])
                    elif i + 1 < len(args):
                        opts.setdefault(f, []).append(args[i + 1])
                        i += 1
                    else:
                        opts.setdefault(f, []).append("")
                    break
                opts.setdefault(f, []).append("")
                j += 1
            i += 1
            continue
        pos.append(a)
        i += 1
    return pos, opts


def _ps_paths(values: Iterable[str]) -> list[str]:
    out = []
    for v in values:
        out.extend(x for x in v.split(",") if x)
    return out


# ----------------------------------------------------------------------------- code (opaque) analysis

_WRITE_API = re.compile(
    r"""open\s*\([^)]*,\s*(?:mode\s*=\s*)?['"][^'"]*[wax+]"""
    r"""|\.write_(?:text|bytes)\s*\(|\.(?:unlink|rmdir|touch|mkdir|rename|replace|symlink_to|hardlink_to|chmod)\s*\("""
    r"""|\bos\.(?:remove|unlink|rmdir|removedirs|rename|renames|replace|makedirs|mkdir|truncate|chmod|link|symlink)\b"""
    r"""|\bshutil\.\w+|\b(?:writeFile|appendFile|writeFileSync|appendFileSync|unlinkSync|rmSync|rmdirSync|renameSync"""
    r"""|copyFileSync|copyFile|cpSync|mkdirSync|truncateSync|createWriteStream|symlinkSync|chmodSync|writeTextFile"""
    r"""|writeFileStr|remove|rmdir|rename|unlink)\s*\(|\bFile\.(?:write|open|delete|rename|unlink|binwrite)"""
    r"""|\]::\s*(?:Delete|Move|Copy|Replace|Create\w*|SetAttributes|Encrypt|Decrypt|Open(?:Write)?|Write\w*|Append\w*)\b"""
    r"""|\bFileUtils\.|\bWriteAll\w*|\bAppendAll\w*|\.Delete\s*\(|\b(?:Set|Add|Clear)-Content\b"""
    r"""|\b(?:Remove|Move|Copy|New|Rename)-Item\b|\bOut-File\b|\bfile_put_contents\b|\bfopen\s*\([^)]*['"][wax]"""
    r"""|\bopen\s*\(\s*\w+\s*,\s*['"][>+]|\bsysopen\b""",
    re.I,
)
_SPAWN_API = re.compile(
    r"\bsubprocess\b|\bos\.(?:system|popen|exec\w*|spawn\w*|posix_spawn\w*)\b|\bPopen\b|child_process"
    r"|\bexecSync\b|\bspawnSync\b|\bexecFileSync\b|\bexecFile\s*\(|\bspawn\s*\(|\bexec\s*\(|\bsystem\s*\("
    r"|\bProcess\.Start\b|\bStart-Process\b|\bInvoke-Expression\b|\biex\b|\bpty\.spawn|Deno\.(?:run|Command)"
    r"|Bun\.spawn|\bshell_exec\b|\bpassthru\b|\bproc_open\b|%x[\(\{\[]|\bOpen3\b|\bIO\.popen\b",
    re.I,
)
_DYNAMIC = re.compile(
    r"""(['"])[^'"\n]*\1\s*\+\s*['"]|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\[0-7]{3}|\bchr\s*\("""
    r"""|fromCharCode|b64decode|\bbase64\b|FromBase64String|bytes\.fromhex|\[char\]|codecs\.decode|\[::-1\]"""
    r"""|\.reverse\s*\(\s*\)\s*\.join""",
    re.I,
)
_STRLIT = re.compile(r"""'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)\"""")


def string_literals(code: str) -> list[str]:
    return [b or a for a, b in _STRLIT.findall(code)]


_READ_FUNCS = {"os.listdir", "os.scandir", "os.walk", "os.stat", "os.path.exists", "os.path.isfile", "os.path.isdir",
               "os.path.getsize", "os.path.getmtime", "glob.glob", "glob.iglob"}
_COPY_FUNCS = {"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree"}
_PATH_READS = {"read_text", "read_bytes", "exists", "is_file", "is_dir", "iterdir", "glob", "rglob", "stat"}
_PATH_WRITES = {"write_text", "write_bytes", "unlink", "rmdir", "touch", "mkdir", "rename", "replace",
                "symlink_to", "hardlink_to", "chmod", "truncate", "open"}
_FS_MODULE_WRITES = {"os": {"remove", "unlink", "rmdir", "removedirs", "rename", "renames", "replace", "makedirs",
                            "mkdir", "truncate", "chmod", "link", "symlink"},
                     "shutil": None}     # None: anything not in _COPY_FUNCS counts
_UNSAFE_NAMES = {"eval", "exec", "compile", "__import__", "getattr", "setattr", "globals", "locals", "vars"}


def _dotted(node: Any) -> str:
    import ast
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def python_reads_only(code: str, is_protected) -> bool:
    """True when every mention of the protected path in this Python is a plain read
    (open() without a write mode, read_text, shutil.copy source, listdir ...) and every
    write goes to a literal path outside it. Anything else, or unparseable code: False.

    is_protected(text, writing) -> bool says whether a string touches the protected path
    (when `writing`, also whether it is a parent folder of it)."""
    import ast
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    parent: dict[Any, Any] = {}
    for node in ast.walk(tree):
        for ch in ast.iter_child_nodes(node):
            parent[ch] = node

    def const(n: Any) -> Optional[str]:
        return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None

    def mode_of(call: Any, idx: int = 1) -> Optional[str]:
        m = call.args[idx] if len(call.args) > idx else next((k.value for k in call.keywords if k.arg == "mode"), None)
        return "r" if m is None else const(m)

    def is_open(call: Any) -> bool:
        return _dotted(call.func) in ("open", "io.open", "codecs.open", "builtins.open")

    def is_path_ctor(n: Any) -> bool:
        return isinstance(n, ast.Call) and _dotted(n.func).split(".")[-1] in ("Path", "PurePath")

    def read_only_use(c: Any) -> bool:
        """Is string constant `c` used only to read?"""
        call = parent.get(c)
        # Text that only goes to the screen (print/len/str/repr) touches no file.
        if isinstance(call, ast.Call) and _dotted(call.func) in ("print", "len", "str", "repr") \
                and isinstance(parent.get(call), ast.Expr):
            return True
        if not isinstance(call, ast.Call) or not call.args or call.args[0] is not c:
            return False
        name = _dotted(call.func)
        if is_open(call):
            m = mode_of(call)
            return m is not None and not set(m) & set("wax+")
        if name in _READ_FUNCS or name in _COPY_FUNCS:
            return True
        if is_path_ctor(call):
            attr = parent.get(call)
            outer = parent.get(attr)
            if isinstance(attr, ast.Attribute) and isinstance(outer, ast.Call) and outer.func is attr:
                if attr.attr in _PATH_READS:
                    return True
                if attr.attr == "open":
                    m = mode_of(outer, 0)
                    return m is not None and not set(m) & set("wax+")
        return False

    def safe_target(n: Any) -> bool:
        s = const(n)
        return s is not None and not is_protected(s, True)

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if is_protected(node.value, False) and not read_only_use(node):
                return False
        if isinstance(node, ast.Name) and node.id in _UNSAFE_NAMES:
            return False
        # open passed around as a value (f = open; f(p, 'w')) can't be followed: not proven.
        if isinstance(node, (ast.Name, ast.Attribute)) and _dotted(node) in ("open", "io.open", "codecs.open",
                                                                            "builtins.open", "os.open", "os.fdopen"):
            if not (isinstance(parent.get(node), ast.Call) and parent[node].func is node):
                return False
        if isinstance(node, ast.Call) and _dotted(node.func) in ("os.open", "os.fdopen", "os.write", "os.ftruncate"):
            return False
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func)
        head, _, tail = name.partition(".")
        if is_open(node):
            m = mode_of(node)
            if (m is None or set(m) & set("wax+")) and not (node.args and safe_target(node.args[0])):
                return False
        elif name in _COPY_FUNCS:
            dst = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "dst"), None)
            if dst is None or not safe_target(dst):
                return False
        elif head == "shutil" or (head == "os" and tail in _FS_MODULE_WRITES["os"]):
            if not node.args or not all(safe_target(a) for a in node.args):
                return False
        elif name.startswith(("subprocess", "os.system", "os.popen", "os.exec", "os.spawn")):
            return False
        elif isinstance(node.func, ast.Attribute) and node.func.attr in _PATH_WRITES:
            if node.func.attr == "replace" and len(node.args) >= 2:
                continue                    # str.replace(old, new)
            if node.func.attr == "open":
                m = mode_of(node, 0)
                if m is not None and not set(m) & set("wax+"):
                    continue                # opened for reading
            recv = node.func.value
            if not (is_path_ctor(recv) and recv.args and safe_target(recv.args[0])):
                return False
    return True


# ----------------------------------------------------------------------------- the reader

class _State:
    def __init__(self, base: str):
        self.base = base
        self.stack: list[str] = []
        self.vars: dict[str, str] = {}
        self.pipe_paths: list[tuple[str, tuple]] = []   # what the producer of a pipeline names
        self.stdin: str = ""                            # file redirected into stdin, if any


class Reader:
    def __init__(self, out: CallEffects, cwd: str):
        self.out = out
        self.cwd = cwd or os.getcwd()

    # --- helpers -------------------------------------------------------------
    def _abs(self, base: str, p: str) -> str:
        full = join(join(self.cwd, base), p) if p else join(self.cwd, base)
        return native(os.path.expanduser(full))

    def _read(self, base: str, p: str) -> Optional[str]:
        try:
            full = self._abs(base, p)
            if os.path.isfile(full) and os.path.getsize(full) <= _MAX_SCRIPT:
                with open(full, "r", encoding="utf-8", errors="replace") as f:
                    return f.read()
        except (OSError, ValueError):
            pass
        return None

    def _isdir(self, base: str, p: str) -> bool:
        try:
            return os.path.isdir(self._abs(base, p))
        except (OSError, ValueError):
            return False

    def path(self, kind: str, p: str, st: _State, src: str, flags: Iterable[str] = (), dyn: Optional[str] = None) -> None:
        p = _PS_PROVIDER.sub("", p or "")
        if not p or p.lower() in _DEVNULL:
            return
        if dyn:
            self.out.add("opaque", p, OPAQUE, src, st.base,
                         {"writes"} | ({"dynamic"} if dyn == "code" else set()))
            return
        f = set(flags)
        for q in (_expand_braces(p) if "literal" not in f else [p]):
            g = set(f)
            if "literal" not in g and any(c in _GLOB_CHARS for c in q):
                g.add("glob")
            if kind == "delete":
                g.add("nofollow")
            self.out.add(kind, q, PARSED, src, st.base, g)

    def dest(self, src: str, dst: str, st: _State) -> str:
        if dst.endswith(("/", "\\")) or self._isdir(st.base, dst):
            name = _basename(src)
            return dst if name in (".", "") else join(dst.rstrip("/\\"), name)
        return dst

    def code(self, text: str, st: _State, lang: str, depth: int) -> None:
        flags = set()
        if _WRITE_API.search(text):
            flags.add("writes")
        if _SPAWN_API.search(text) or (lang in ("ruby", "perl", "php") and re.search(r"`[^`]+`", text)):
            flags |= {"spawns", "writes"}
        if _DYNAMIC.search(text):
            flags.add("dynamic")
        if lang == "python" and "hermes_tools" in text:
            flags |= self.hermes_tools(text, st, depth)
        lits = string_literals(text)
        words = [w for s in lits for w in s.split()]
        self.out.add("opaque", text, OPAQUE, f"code:{lang}", st.base, flags, words)
        if "spawns" in flags and depth < _MAX_DEPTH:
            for s in lits:
                if " " in s.strip():
                    self.run(s, st.base, depth + 1)

    def hermes_tools(self, text: str, st: _State, depth: int) -> set:
        """execute_code scripts may call terminal(), write_file(), patch(). Literal calls become the
        same effects as the real tools; calls with computed arguments flag the code as writing."""
        import ast
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return {"writes", "spawns"} if re.search(r"\b(?:terminal|write_file|patch)\s*\(", text) else set()
        extra: set = set()

        def lit(call: Any, idx: int, kw: str) -> Optional[str]:
            n = call.args[idx] if len(call.args) > idx else next((k.value for k in call.keywords if k.arg == kw), None)
            return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None

        for call in ast.walk(tree):
            if not isinstance(call, ast.Call):
                continue
            name = call.func.id if isinstance(call.func, ast.Name) else (
                call.func.attr if isinstance(call.func, ast.Attribute) else "")
            if name == "terminal":
                cmd = lit(call, 0, "command")
                if cmd is None:
                    extra |= {"writes", "spawns"}
                elif depth < _MAX_DEPTH:
                    self.run(cmd, st.base, depth + 1)
            elif name == "write_file":
                p = lit(call, 0, "path")
                if p is None:
                    extra.add("writes")
                else:
                    self.out.add("write", p, EXACT, "hermes_tools", st.base)
            elif name == "patch":
                p, body = lit(call, 0, "path"), lit(call, 99, "patch")
                if p:
                    self.out.add("write", p, EXACT, "hermes_tools", st.base)
                if body:
                    for kind, path in _v4a_paths(body):
                        self.out.add(kind, path, EXACT, "hermes_tools", st.base,
                                     ("nofollow",) if kind == "delete" else ())
                if not p and not body:
                    extra.add("writes")
        return extra

    # --- shell ---------------------------------------------------------------
    def run(self, text: str, base: str = "", depth: int = 0, win: Optional[bool] = None,
            vars_: Optional[dict] = None) -> None:
        if depth > _MAX_DEPTH:
            self.out.add("opaque", text, OPAQUE, "nesting-too-deep", base, {"writes", "spawns"})
            return
        readings = [win] if win is not None else (
            [False, True] if re.search(r"[\\^`%]|@\(|\b[A-Za-z]+-[A-Za-z]+\b", text) else [False])
        for w in readings:
            st = _State(base)
            if vars_:
                st.vars.update(vars_)
            self._exec(lex(text, w), st, depth, w, text)

    def _exec(self, cmds: list[SimpleCmd], st: _State, depth: int, win: bool, text: str) -> None:
        """Run commands in order. `for NAME in WORDS ... done` bodies run once per value."""
        loops: list[tuple[str, list[str], int]] = []
        for i, cmd in enumerate(cmds):
            try:
                hdr = self._for_header(cmd, st)
                if hdr:
                    name, values = hdr
                    if values:
                        st.vars[name] = values[0]
                    else:
                        st.vars.pop(name, None)     # unknown values: leave the name unresolved
                    loops.append((name, values, i + 1))
                    continue
                if loops and len(cmd.words) == 1 and cmd.words[0].resolve({})[0] == "done":
                    name, values, start = loops.pop()
                    for v in values[1:]:
                        st.vars[name] = v
                        self._exec(cmds[start:i], st, depth, win, text)
                    continue
                self.command(cmd, st, depth, win)
            except Exception:   # never let a parser bug turn into "allowed"
                self.out.add("opaque", text, OPAQUE, "parser-error", st.base, {"writes", "spawns"})

    def _for_header(self, cmd: SimpleCmd, st: _State) -> Optional[tuple[str, list[str]]]:
        ws = cmd.words
        if len(ws) < 3 or ws[0].resolve({})[0] != "for" or ws[2].resolve({})[0] != "in":
            return None
        name = ws[1].resolve({})[0]
        if not re.fullmatch(r"[A-Za-z_]\w*", name):
            return None
        values: list[str] = []
        for w in ws[3:]:
            t, dyn = w.resolve(st.vars)
            if dyn:
                return name, []
            for q in _expand_braces(t):
                found = self._glob(st.base, q) if (w.glob and any(c in _GLOB_CHARS for c in q)) else []
                values.extend(found or [q])
        return name, values[:64]

    def _glob(self, base: str, pattern: str) -> list[str]:
        import glob
        try:
            root = self._abs(base, "")
            hits = sorted(glob.glob(self._abs(base, pattern)))[:64]
            if is_abs(pattern):
                return hits
            return [os.path.relpath(h, root).replace("\\", "/") for h in hits]
        except (OSError, ValueError):
            return []

    def _stdin_text(self, st: _State, base: str = "") -> Optional[str]:
        return self._read(base or st.base, st.stdin) if st.stdin else None

    def command(self, cmd: SimpleCmd, st: _State, depth: int, win: bool) -> None:
        pwd = self._abs(st.base, "")
        st.vars["PWD"] = pwd
        st.vars.setdefault("OLDPWD", pwd)
        st.stdin = ""
        for s in cmd.subs:
            self.run(s, st.base, depth + 1, win, st.vars)
        for op, w in cmd.redirs:
            t, dyn = w.resolve(st.vars)
            if op == "<" and not dyn:
                st.stdin = t
            if op in (">", ">>"):
                self.path("write", t, st, "redirect", ("glob",) if w.glob else ("literal",), dyn)
        if not cmd.words:
            return
        # PowerShell assignment: $x = "..."  /  $x="..."
        first = cmd.words[0]
        if first.parts and first.parts[0][0] == "var":
            rest = first.parts[1:]
            if rest and rest[0][0] == "lit" and rest[0][1].startswith("="):
                val, _ = Word([("lit", rest[0][1][1:])] + rest[1:]).resolve(st.vars)
                st.vars[first.parts[0][1]] = val
                return
            if not rest and len(cmd.words) >= 3 and cmd.words[1].resolve(st.vars)[0] == "=":
                st.vars[first.parts[0][1]] = cmd.words[2].resolve(st.vars)[0]
                return
        resolved = [w.resolve(st.vars) for w in cmd.words]
        globs = [w.glob for w in cmd.words]
        argv = [t for t, _ in resolved]
        dyns = [d for _, d in resolved]
        # VAR=value prefixes
        while argv and _ASSIGN.match(argv[0]) and not dyns[0]:
            name, val = _ASSIGN.match(argv[0]).groups()
            st.vars[name] = val
            argv, dyns, globs = argv[1:], dyns[1:], globs[1:]
        if not argv:
            return
        # cmd.exe: set name=value
        if argv[0].lower() == "set" and len(argv) > 1 and "=" in argv[1] and not argv[1].startswith("-"):
            name, _, val = " ".join(argv[1:]).partition("=")
            st.vars[name.strip().strip('"')] = val.strip().strip('"')
            return
        # keywords and wrappers
        i = 0
        while i < len(argv):
            v = verb_of(argv[i])
            if v in _SKIP_WHOLE:
                return
            if v in _KEYWORDS:
                i += 1
                continue
            if v in _WRAPPERS and i + 1 < len(argv):
                takes = _WRAPPER_VALUE_OPTS.get(v, set())
                i += 1
                while i < len(argv) and (argv[i].startswith("-") or (v == "env" and "=" in argv[i])):
                    i += 2 if argv[i] in takes else 1
                if v == "timeout" and i < len(argv):
                    i += 1
                if v == "start-process":
                    pass
                continue
            break
        argv, dyns, globs = argv[i:], dyns[i:], globs[i:]
        if not argv:
            return
        verb = verb_of(argv[0])
        self.out.add("command", " ".join(argv), PARSED, "command", st.base,
                     {"dyn-name"} if dyns[0] else (), [verb] + argv[1:])
        args = argv[1:]
        adyn = dict(zip(argv[1:], dyns[1:]))
        aglob = dict(zip(argv[1:], globs[1:]))
        if not cmd.piped:       # a new pipeline starts: remember what its first command names
            st.pipe_paths = [(a, ()) for a in args if a and not a.startswith("-")]
            if not st.pipe_paths and verb in _LISTERS:
                st.pipe_paths = [(".", ())]

        def piped_in(p: str) -> bool:
            return cmd.piped and bool(re.match(r"^(?:\$_|\$PSItem|\{\}$)", p))

        def from_pipe(kind: str, src: str) -> None:
            for p, fl in st.pipe_paths:
                self.path(kind, p, st, src, fl)

        if verb in ("export", "declare", "typeset", "local", "readonly") and not dyns[0]:
            for a, d in zip(args, dyns[1:]):
                m = _ASSIGN.match(a)
                if m and not a.startswith("-") and not d:
                    st.vars[m.group(1)] = m.group(2)
            return

        def emit(kind: str, p: str, src: str, *flags: str) -> None:
            fl = set(flags)
            if p in aglob and not aglob[p] and "glob" not in fl:
                fl.add("literal")
            self.path(kind, p, st, src, fl, adyn.get(p))

        if dyns[0]:
            self.out.add("opaque", " ".join(argv), OPAQUE, "dynamic-command", st.base, {"writes", "spawns"})
            return

        # --- directory changes
        if verb in ("cd", "chdir", "set-location", "sl", "pushd", "push-location", "popd", "pop-location"):
            if verb in ("popd", "pop-location"):
                st.vars["OLDPWD"] = pwd
                st.base = st.stack.pop() if st.stack else st.base
                return
            pos, opts = parse_args(args, {"-path", "-literalpath"}, slash=True, ps=_is_ps(verb))
            target = (opts.get("-path") or opts.get("-literalpath") or pos or [""])[0]
            if target and target != "-":
                st.vars["OLDPWD"] = pwd
                if verb in ("pushd", "push-location"):
                    st.stack.append(st.base)
                st.base = join(st.base, target) if st.base or not is_abs(target) else target
            return

        ps = _is_ps(verb)
        slash = verb in _CMD_SLASH

        if verb in _DELETE:
            pos, opts = parse_args(args, _PS_VALUE if ps else set(), slash, ps)
            lit_paths = _ps_paths(opts.get("-literalpath", []) + opts.get("-lp", []))
            named = _ps_paths(opts.get("-path", [])) + (_ps_paths(pos) if ps else pos)
            for p in named:
                if not piped_in(p):
                    emit("delete", p, verb)
            for p in lit_paths:
                if not piped_in(p):
                    emit("delete", p, verb, "literal")
            if cmd.piped and (not (named or lit_paths) or any(piped_in(p) for p in named + lit_paths)):
                from_pipe("delete", verb)       # `ls x | xargs rm`, `gci x | Remove-Item`
            return

        if verb in _MOVE:
            takes = {"-t", "--target-directory", "-S", "--suffix"} | (_PS_VALUE if ps else set())
            pos, opts = parse_args(args, takes, slash, ps)
            srcs = _ps_paths(opts.get("-path", []) + opts.get("-literalpath", [])) + (_ps_paths(pos) if ps else pos)
            dst = (opts.get("-t") or opts.get("--target-directory") or opts.get("-destination") or [None])[0]
            if dst is None and len(srcs) >= 2:
                dst = srcs.pop()
            for s in srcs:
                emit("delete", s, verb)
                if dst:
                    emit("write", self.dest(s, dst, st), verb)
            if cmd.piped and (not srcs or any(piped_in(s) or s == "{}" for s in srcs)):
                from_pipe("delete", verb)
            return

        if verb in _RENAME:
            pos, opts = parse_args(args, _PS_VALUE if ps else set(), slash, ps)
            src = (_ps_paths(opts.get("-path", []) + opts.get("-literalpath", [])) or pos or [None])[0]
            new = (opts.get("-newname") or (pos[1:] if src in pos else pos) or [None])[0]
            if src:
                emit("delete", src, verb)
                if new:
                    emit("write", join(_dirname(src), _basename(new)) if not is_abs(new) else new, verb)
            return

        if verb in _COPY:
            takes = set(_COPY_VALUE_OPTS.get(verb, ()))     # per verb: cp's -f/-i are flags, rsync's take values
            pos, opts = parse_args(args, takes | (_PS_VALUE if ps else set()), slash, ps)
            srcs = _ps_paths(opts.get("-path", []) + opts.get("-literalpath", [])) + (_ps_paths(pos) if ps else pos)
            if verb in ("scp", "rsync"):
                srcs = [s for s in srcs if not re.match(r"^[\w.-]+@?[\w.-]*:", s) or _WIN_ABS.match(s)]
            if verb == "install" and "-d" in opts:
                for p in srcs:
                    emit("write", p, verb)
                return
            dst = (opts.get("-t") or opts.get("--target-directory") or opts.get("-destination") or [None])[0]
            if verb == "robocopy":
                if len(srcs) >= 2:
                    emit("write", srcs[1], verb, "tree")
                    if any(k in opts for k in ("/mir", "/purge")):
                        emit("delete", srcs[1], verb)
                    if any(k in opts for k in ("/move", "/mov")):   # the source is deleted after copying
                        emit("delete", srcs[0], verb)
                return
            if dst is None:
                if len(srcs) >= 2:
                    dst = srcs.pop()
                elif verb in ("copy", "xcopy", "ln") and srcs:
                    dst = "."
            if not dst:
                return
            recursive = any(k in opts for k in ("-r", "-R", "-a", "--recursive", "--archive", "-recurse", "/s", "/e"))
            for s in srcs:
                emit("write", self.dest(s, dst, st), verb)
                if recursive or _basename(s) in (".", ""):
                    emit("write", dst, verb, "tree")
            if verb == "rsync" and any(k.startswith("--delete") or k == "--remove-source-files" for k in opts):
                emit("delete", dst, verb, "tree")
                if "--remove-source-files" in opts:
                    for s in srcs:
                        emit("delete", s, verb)
            return

        if verb in _TOUCHLIKE:
            takes = {"-r", "--reference", "-d", "--date", "-t", "-m", "--mode", "-s", "--size", "-o", "-l"}
            if verb in ("new-item", "ni"):
                pos, opts = parse_args(args, _PS_VALUE, ps=True)
                paths = _ps_paths(opts.get("-path", [])) or _ps_paths(pos[:1]) or ["."]
                name = (opts.get("-name") or [None])[0]
                for p in paths:
                    emit("write", join(p, name) if name else p, verb)
                return
            pos, opts = parse_args(args, takes | (_PS_VALUE if ps else set()), slash, ps)
            if verb in ("chmod", "chown", "chgrp", "setfacl", "chattr") and pos and "--reference" not in opts:
                pos = pos[1:]
            if verb == "attrib":
                pos = [p for p in pos if not re.match(r"^[+-][rahsiRAHSI]$", p)]
            if verb == "icacls":
                pos = pos[:1]
            named = _ps_paths(opts.get("-filepath", []) + opts.get("-path", [])) + pos
            for p in named:
                if not piped_in(p):
                    emit("write", p, verb)
            if cmd.piped and verb not in ("tee", "tee-object") and (not named or any(piped_in(p) for p in named)):
                from_pipe("write", verb)
            return

        if verb in _CONTENT:
            pos, opts = parse_args(args, _PS_VALUE, ps=True)
            paths = _ps_paths(opts.get("-path", []) + opts.get("-filepath", []) + opts.get("-pspath", []))
            literal = _ps_paths(opts.get("-literalpath", []) + opts.get("-lp", []))
            if not paths and not literal:
                paths = _ps_paths(pos if verb in ("clear-content", "clc") else pos[:1])
            for p in paths:
                emit("write", p, verb)
            for p in literal:
                emit("write", p, verb, "literal")
            return

        if verb in ("expand-archive", "compress-archive", "invoke-webrequest", "iwr", "invoke-restmethod", "irm",
                    "start-bitstransfer"):
            takes = _PS_VALUE | {"-destinationpath", "-outfile", "-uri", "-method", "-body", "-headers", "-contenttype",
                                 "-useragent", "-proxy", "-timeoutsec", "-infile", "-source", "-compressionlevel"}
            pos, opts = parse_args(args, takes, ps=True)
            outs = opts.get("-destinationpath", []) + opts.get("-outfile", []) + opts.get("-destination", [])
            if verb in ("expand-archive", "compress-archive") and not outs:
                # the destination is the 2nd positional, or the 1st when -Path was named
                outs = pos[:1] if ("-path" in opts or "-literalpath" in opts) else pos[1:2]
            tree = verb == "expand-archive"
            for p in _ps_paths(outs):
                emit("write", p, verb, *(("tree",) if tree else ()))
            return

        if verb == "zip":
            pos, opts = parse_args(args, {"-b", "-n", "-t", "-tt", "-x", "-i", "-O", "-P", "-z", "-fz",
                                          "--output-file", "--temp-path", "--password"})
            out = (opts.get("-O") or opts.get("--output-file") or pos[:1] or [None])[0]
            if out:
                emit("write", out, verb)
            if "-m" in opts or "--move" in opts:        # zip -m deletes the files it adds
                for p in pos[1:]:
                    emit("delete", p, verb)
            return

        if verb in ("7z", "7za", "7zr") and args and args[0].lower() in ("a", "u", "d", "rn"):
            for a in args[1:]:
                if not a.startswith("-"):
                    emit("write", a, verb)
                    break
            return

        if verb == "patch":
            self.patch_cmd(args, st)
            return

        if verb in _COMPILERS:
            for k, a in enumerate(args):
                if a in ("-o", "--out-dir", "-out") and k + 1 < len(args):
                    emit("write", args[k + 1], verb, *(("tree",) if a == "--out-dir" else ()))
                elif a.startswith("-o") and len(a) > 2 and re.search(r"[./\\]", a[2:]) and not a.startswith("-obj"):
                    emit("write", a[2:], verb)
                elif a.startswith("--out-dir="):
                    emit("write", a.split("=", 1)[1], verb, "tree")
            return

        if verb == "go" and args and args[0] in ("build", "install", "test", "run"):
            for k, a in enumerate(args):
                if a == "-o" and k + 1 < len(args):
                    emit("write", args[k + 1], verb)
                elif a.startswith("-o=") or a.startswith("--o="):
                    emit("write", a.split("=", 1)[1], verb)
            return

        if verb in ("tsc", "tsc.cmd", "ngc"):
            pos, opts = parse_args(args, {"--outdir", "--outfile", "--out", "--declarationdir", "--tsbuildinfofile",
                                          "-p", "--project", "--rootdir"})
            for key in ("--outdir", "--outfile", "--out", "--declarationdir", "--tsbuildinfofile"):
                for v in opts.get(key, []):
                    emit("write", v, verb)
            return

        if verb in ("pip", "pip3") or re.match(r"^pip\d(\.\d+)?$", verb):
            self.pip(args, emit)
            return

        if verb in ("npm", "pnpm", "yarn", "bun") and any(
                a in ("--prefix", "--cwd", "--dir") or a.startswith(("--prefix=", "--cwd=", "--dir=")) for a in args):
            for k, a in enumerate(args):
                if a in ("--prefix", "--cwd", "--dir") and k + 1 < len(args):
                    emit("write", args[k + 1], verb)
                elif a.startswith(("--prefix=", "--cwd=", "--dir=")):
                    emit("write", a.split("=", 1)[1], verb, "tree")

        if verb == "dd":
            for a in args:
                if a.startswith("of="):
                    emit("write", a[3:], verb)
            return

        if verb == "sed":
            pos, opts = parse_args(args, {"-e", "-f", "--expression", "--file", "-l", "--line-length"})
            if "-i" in opts or any(k.startswith("--in-place") for k in opts):
                files = pos if ("-e" in opts or "-f" in opts or "--expression" in opts or "--file" in opts) else pos[1:]
                for p in files:
                    emit("write", p, verb)
            return

        if verb in ("curl", "wget"):
            takes = {"-o", "--output", "-O", "--output-document", "-P", "--directory-prefix", "-K", "--config",
                     "-d", "--data", "-H", "--header", "-u", "--user", "-X", "--request", "-A", "--user-agent",
                     "-e", "--referer", "-T", "--upload-file", "-F", "--form", "-b", "--cookie", "-c",
                     "--cookie-jar", "-x", "--proxy", "-m", "--max-time", "--output-dir", "-a", "--append-output"}
            if verb == "curl":
                takes.discard("-O")
            pos, opts = parse_args(args, takes)
            outs = opts.get("-o", []) + opts.get("--output", []) + opts.get("-c", []) + opts.get("--cookie-jar", [])
            if verb == "wget":
                outs = opts.get("-O", []) + opts.get("--output-document", []) + opts.get("-o", []) + opts.get("-a", [])
                for d in opts.get("-P", []) + opts.get("--directory-prefix", []):
                    emit("write", d, verb, "tree")
            for d in opts.get("--output-dir", []):
                emit("write", d, verb, "tree")
            for p in outs:
                if p and p != "-":
                    emit("write", p, verb)
            return

        if verb in ("tar", "bsdtar", "gtar"):
            a2 = list(args)
            if a2 and not a2[0].startswith("-"):
                a2[0] = "-" + a2[0]
            pos, opts = parse_args(a2, {"-f", "--file", "-C", "--directory", "-T", "-X", "--exclude", "-b"})
            if any(k in opts for k in ("-x", "--extract", "--get")):
                for d in opts.get("-C", []) + opts.get("--directory", []):
                    emit("write", d, verb, "tree")
            elif any(k in opts for k in ("-c", "--create", "-r", "--append", "-u", "--update")):
                for f in opts.get("-f", []) + opts.get("--file", []):
                    if f != "-":
                        emit("write", f, verb)
            return

        if verb == "unzip":
            pos, opts = parse_args(args, {"-d", "-x", "-P"})
            for d in opts.get("-d", []):
                emit("write", d, verb, "tree")
            return

        if verb in ("7z", "7za", "7zr") and args and args[0].lower() in ("x", "e"):
            for a in args[1:]:
                if a.startswith("-o") and len(a) > 2:
                    emit("write", a[2:], verb, "tree")
            return

        if verb == "git":
            self.git(args, st, emit, depth, win)
            return

        if verb == "find":
            starts = []
            k = 0
            while k < len(args) and not args[k].startswith(("-", "(", "!")):
                starts.append(args[k])
                k += 1
            starts = starts or ["."]
            expr = args[k:]
            names = [expr[j + 1] for j, a in enumerate(expr[:-1]) if a in ("-name", "-iname")]
            wholes = [expr[j + 1] for j, a in enumerate(expr[:-1])
                      if a in ("-path", "-wholename", "-ipath") and (j == 0 or expr[j - 1] not in ("-not", "!"))]

            def victims() -> list[tuple[str, tuple]]:
                if wholes:      # -path patterns are matched against the start-prefixed path
                    return [(w, ("glob",)) for w in wholes]
                if names:
                    return [(join(s, "*/" + nm), ("glob",)) for s in starts for nm in names] + \
                           [(join(s, nm), ("glob",)) for s in starts for nm in names]
                return [(s, ()) for s in starts]

            if not cmd.piped:       # `find ... | xargs rm` acts on whatever find would list
                st.pipe_paths = victims()
            if "-delete" in expr:
                for p, fl in victims():
                    emit("delete", p, verb, *fl)
            for j, a in enumerate(expr):
                if a in ("-exec", "-execdir", "-ok", "-okdir"):
                    sub = []
                    for b in expr[j + 1:]:
                        if b in (";", "+", "\\;"):
                            break
                        sub.append(b)
                    if sub:
                        sv = verb_of(sub[0])
                        self.out.add("command", " ".join(sub), PARSED, "find-exec", st.base, (), [sv] + sub[1:])
                        if sv in _DELETE:
                            for p, fl in victims():
                                emit("delete", p, "find-exec", *fl)
                        elif sv in _MOVE | _RENAME | _COPY | _TOUCHLIKE | _CONTENT or sv in ("sed", "perl", "dd"):
                            for s in starts:
                                emit("write", s, "find-exec", "tree")
            return

        if verb == "eval" or verb in ("invoke-expression", "iex"):
            self.run(" ".join(args), st.base, depth + 1, win if verb == "eval" else True, st.vars)
            return

        if verb in ("source", "."):
            if args:
                self.script(args[0], st, depth, "sh")
            return

        if verb in _SHELLS:
            k = 0
            while k < len(args):
                a = args[k]
                if a.startswith(("-", "+")) and not a.startswith("--") and "c" in a[1:]:
                    if k + 1 < len(args):
                        self.run(args[k + 1], st.base, depth + 1, False)
                    return
                if a in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
                    k += 2
                    continue
                if a.startswith(("-", "+")):
                    k += 1
                    continue
                self.script(a, st, depth, "sh")
                return
            return

        if verb in _PWSH:
            k = 0
            while k < len(args):
                a = args[k].lower()
                if len(a) >= 2 and a.startswith("-") and "-command".startswith(a) and a != "-":
                    self.run(" ".join(args[k + 1:]), st.base, depth + 1, True)
                    return
                if len(a) >= 2 and a.startswith("-e") and ("-encodedcommand".startswith(a) or a == "-ec"):
                    if k + 1 < len(args):
                        try:
                            decoded = base64.b64decode(args[k + 1] + "==").decode("utf-16le", "replace")
                        except Exception:
                            decoded = ""
                        if decoded:
                            self.run(decoded, st.base, depth + 1, True)
                        else:
                            self.out.add("opaque", args[k + 1], OPAQUE, "encoded", st.base, {"writes", "spawns", "dynamic"})
                    return
                if a in ("-f", "-file"):
                    if k + 1 < len(args):
                        self.script(args[k + 1], st, depth, "ps")
                    return
                if a in ("-executionpolicy", "-ep", "-ex", "-windowstyle", "-w", "-configurationname",
                         "-outputformat", "-of", "-inputformat", "-if", "-settingsfile", "-custompipename",
                         "-version", "-v", "-workingdirectory", "-wd", "-psconsolefile"):
                    if a in ("-workingdirectory", "-wd") and k + 1 < len(args):
                        st = _State(join(st.base, args[k + 1]))
                    k += 2
                    continue
                if a.startswith("-"):
                    k += 1
                    continue
                if self._read(st.base, args[k]) is not None:
                    self.script(args[k], st, depth, "ps")
                else:
                    self.run(" ".join(args[k:]), st.base, depth + 1, True)
                return
            return

        if verb == "cmd":
            for k, a in enumerate(args):
                if a.lower() in ("/c", "/k", "/r", "//c", "//k", "//r"):   # Git Bash needs //c
                    self.run(" ".join(args[k + 1:]), st.base, depth + 1, True)
                    return
            return

        if verb in _INTERP or re.match(r"^python\d(\.\d+)?$", verb):
            flags = _INTERP.get(verb, ["-c"])
            lang = "python" if verb.startswith(("py", "python")) else verb
            pos, k = [], 0
            while k < len(args):
                a = args[k]
                if a in flags or (verb == "perl" and re.match(r"^-\w*[eE]$", a)):
                    if k + 1 < len(args):
                        self.code(args[k + 1], st, lang, depth)
                    if verb == "perl":
                        pargs, popts = parse_args(args, {"-e", "-E", "-I", "-M", "-m", "-x"})
                        if any(o.startswith("-i") for o in popts) or "-i" in popts:
                            for p in pargs:
                                emit("write", p, verb)
                    return
                if a in ("-m",) and verb.startswith(("py", "python")):
                    if k + 1 < len(args) and args[k + 1] == "pip":
                        self.pip(args[k + 2:], emit)
                    return
                if a.startswith("-"):
                    k += 1
                    continue
                self.script(a, st, depth, lang)
                return
            return

        if verb in ("make", "gmake", "mingw32-make", "nmake"):
            pos, opts = parse_args(args, {"-C", "--directory", "-f", "--file", "--makefile", "-I", "-o", "-W", "-j"})
            d = (opts.get("-C") or opts.get("--directory") or [""])[0]
            mbase = join(st.base, d) if d else st.base
            files = opts.get("-f", []) + opts.get("--file", []) + opts.get("--makefile", [])
            text = None
            for f in files or ["GNUmakefile", "makefile", "Makefile"]:
                text = self._read(mbase, f)
                if text is not None:
                    break
            if d or text is None:      # make works inside that folder whatever its Makefile says
                self.out.add("opaque", " ".join(["make"] + args), OPAQUE, "make", mbase, {"writes"})
            if text is not None and depth < _MAX_DEPTH:
                for line in text.splitlines():
                    if line.startswith("\t"):
                        self.run(line.lstrip("\t").lstrip("@+-").replace("$$", "$"), mbase, depth + 1, False)
            return

        if verb in ("npm", "pnpm", "yarn", "bun") and args:
            name = args[1] if args[0] in ("run", "run-script") and len(args) > 1 else (
                args[0] if args[0] in ("test", "start", "build", "stop", "restart") else None)
            if name:
                text = self._read(st.base, "package.json")
                if text:
                    try:
                        import json
                        script = (json.loads(text).get("scripts") or {}).get(name)
                    except Exception:
                        script = None
                    if isinstance(script, str):
                        self.run(script, st.base, depth + 1)
            return

        if argv[0].startswith("[") or argv[0].startswith("$"):
            self.code(" ".join(argv), st, "powershell", depth)
            return

        if re.search(r"[\\/]", argv[0]) or re.search(r"\.(sh|bash|ps1|py|js|mjs|rb|pl|cmd|bat)$", argv[0], re.I):
            ext = argv[0].lower().rsplit(".", 1)[-1] if "." in _basename(argv[0]) else "sh"
            lang = {"ps1": "ps", "cmd": "cmd", "bat": "cmd", "py": "python", "js": "node", "mjs": "node",
                    "rb": "ruby", "pl": "perl"}.get(ext, "sh")
            self.script(argv[0], st, depth, lang)
            return

    def pip(self, args: list[str], emit) -> None:
        if not args or args[0] not in ("install", "download", "wheel"):
            return
        takes = {"-t", "--target", "--prefix", "--root", "-d", "--dest", "-w", "--wheel-dir", "-r", "--requirement",
                 "-c", "--constraint", "-i", "--index-url", "-f", "--find-links", "-e", "--editable",
                 "--extra-index-url", "--src", "--python", "--platform"}
        _, opts = parse_args(args[1:], takes)
        for key in ("-t", "--target", "--prefix", "--root", "-d", "--dest", "-w", "--wheel-dir", "--src"):
            for v in opts.get(key, []):
                if v:
                    emit("write", v, "pip", "tree")

    @staticmethod
    def diff_paths(text: str, strip: int) -> list[str]:
        """File names a unified/git diff touches, with `strip` leading components removed."""
        out: list[str] = []
        for line in text.splitlines():
            m = re.match(r"^(?:\+\+\+|---) (?:\"([^\"]+)\"|([^\s]+))", line)
            if not m:
                continue
            name = m.group(1) or m.group(2)
            if name == "/dev/null":
                continue
            parts = name.replace("\\", "/").split("/")
            name = "/".join(parts[strip:]) if len(parts) > strip else parts[-1]
            if name and name not in out:
                out.append(name)
        return out

    def patch_cmd(self, args: list[str], st: _State) -> None:
        pos, opts = parse_args(args, {"-p", "--strip", "-d", "--directory", "-i", "--input", "-o", "--output",
                                      "-r", "--reject-file", "-D", "--ifdef", "-V", "--version-control", "-F",
                                      "--fuzz", "-z", "--suffix", "-B", "--prefix", "-Y", "-x"})
        if "--dry-run" in opts:
            return
        d = (opts.get("-d") or opts.get("--directory") or [""])[0]
        sd = (opts.get("-p") or opts.get("--strip") or ["0"])[0]
        strip = int(sd) if sd.isdigit() else 0

        def put(p: str) -> None:
            self.path("write", join(d, p) if d else p, st, "patch")

        for o in opts.get("-o", []) + opts.get("--output", []):
            put(o)
        if pos:
            put(pos[0])
            return
        diff = (opts.get("-i") or opts.get("--input") or [""])[0]
        text = self._read(st.base, diff) if diff else self._stdin_text(st)
        if text:
            for name in self.diff_paths(text, strip):
                put(name)
        elif d:
            self.path("write", d, st, "patch", ("tree",))
        else:
            self.out.add("opaque", "patch " + " ".join(args), OPAQUE, "patch", st.base, {"writes", "dynamic"})

    def script(self, p: str, st: _State, depth: int, lang: str) -> None:
        text = self._read(st.base, p)
        if text is None or depth >= _MAX_DEPTH:
            return
        first = text.split("\n", 1)[0]
        if lang == "sh" and first.startswith("#!") and re.search(r"python|node|ruby|perl", first):
            lang = re.search(r"python|node|ruby|perl", first).group(0)
        if lang in ("sh",):
            self.run(text, st.base, depth + 1, False, st.vars)
        elif lang in ("ps", "cmd"):
            self.run(text, st.base, depth + 1, True, st.vars)
        else:
            self.code(text, st, lang, depth + 1)

    def _git_alias(self, base: str, name: str) -> Optional[str]:
        """Look up `[alias] name = ...` in the repo's .git/config and ~/.gitconfig."""
        if not re.match(r"^[\w.-]+$", name):
            return None
        d = self._abs(base, "")
        files = []
        for _ in range(40):
            files.append(os.path.join(d, ".git", "config"))
            parent = os.path.dirname(d)
            if parent == d:
                break
            d = parent
        files.append(os.path.expanduser("~/.gitconfig"))
        for f in files:
            try:
                if not os.path.isfile(f):
                    continue
                with open(f, "r", encoding="utf-8", errors="replace") as fh:
                    section = ""
                    for line in fh:
                        s = line.strip()
                        if s.startswith("["):
                            section = s.strip("[]").strip().lower()
                        elif section == "alias" and "=" in s:
                            k, v = s.split("=", 1)
                            if k.strip().lower() == name.lower():
                                return v.strip().strip('"')
            except OSError:
                continue
        return None

    def git(self, args: list[str], st: _State, emit, depth: int, win: bool) -> None:
        k = 0
        base = st.base
        while k < len(args) and args[k].startswith("-"):
            a = args[k]
            if a == "-C" and k + 1 < len(args):
                base = join(base, args[k + 1])
                k += 2
                continue
            if a in ("-c", "--git-dir", "--work-tree", "--namespace", "--exec-path") and k + 1 < len(args):
                k += 2
                continue
            if a.startswith("--work-tree="):
                base = join(base, a.split("=", 1)[1])
            k += 1
        if k >= len(args):
            return
        sub, rest = args[k], args[k + 1:]
        alias = self._git_alias(base, sub)
        if alias and depth < _MAX_DEPTH:
            text = alias[1:] if alias.startswith("!") else "git " + alias
            self.run(text + " " + " ".join(rest), base, depth + 1, win)
            return
        gst = _State(base)
        gst.vars = st.vars
        saved = st.base
        st.base = base
        try:
            before, dd, after = (rest[:rest.index("--")], True, rest[rest.index("--") + 1:]) if "--" in rest else (rest, False, [])
            if sub == "clean":
                pos, opts = parse_args(before, {"-e", "--exclude"})
                if "-n" in opts or "--dry-run" in opts:
                    return
                for p in (pos + after) or ["."]:
                    emit("delete", p, "git clean")
            elif sub == "rm":
                pos, opts = parse_args(before)
                if "--cached" in opts:
                    return
                for p in pos + after:
                    emit("delete", p, "git rm")
            elif sub == "mv":
                pos, _ = parse_args(before)
                pos = pos + after
                if len(pos) >= 2:
                    dst = pos[-1]
                    for s in pos[:-1]:
                        emit("delete", s, "git mv")
                        emit("write", self.dest(s, dst, st), "git mv")
            elif sub == "checkout":
                pos, opts = parse_args(before, {"-b", "-B", "--orphan", "-t", "--track"})
                if any(o in opts for o in ("-b", "-B", "--orphan")):
                    return
                paths = after + (pos[1:] if not dd else pos[1:])
                if pos and (pos[0] == "." or (not dd and len(pos) == 1 and self._isdir(base, pos[0]) is False
                                                 and os.path.exists(self._abs(base, pos[0])))):
                    paths.append(pos[0])
                for p in paths:
                    emit("write", p, "git checkout", *(("tree",) if p == "." else ()))
            elif sub == "restore":
                pos, opts = parse_args(before, {"-s", "--source"})
                if ("-S" in opts or "--staged" in opts) and not ("-W" in opts or "--worktree" in opts):
                    return
                for p in pos + after:
                    emit("write", p, "git restore", *(("tree",) if p in (".", "*") else ()))
            elif sub == "reset":
                if any(a in ("--hard", "--merge", "--keep") for a in before):
                    emit("write", ".", "git reset", "tree")
            elif sub == "apply":
                pos, opts = parse_args(before, {"--directory", "-p", "-C", "--exclude", "--include", "--whitespace"})
                if any(k in opts for k in ("--check", "--stat", "--numstat", "--summary")) and "--apply" not in opts:
                    return
                d = (opts.get("--directory") or [""])[0]
                sd = (opts.get("-p") or ["1"])[0]
                strip = int(sd) if sd.isdigit() else 1
                unread = not (pos + after)
                for f in pos + after:
                    text = self._read(base, f) if f != "-" else None
                    if text is None:
                        unread = True
                        continue
                    for name in self.diff_paths(text, strip):
                        self.path("write", join(d, name) if d else name, st, "git apply")
                if unread:
                    text = self._stdin_text(st, base) if not (pos + after) else None
                    if text:
                        for name in self.diff_paths(text, strip):
                            self.path("write", join(d, name) if d else name, st, "git apply")
                    elif d:
                        self.path("write", d, st, "git apply", ("tree",))
                    else:
                        self.out.add("opaque", "git apply " + " ".join(rest), OPAQUE, "git apply", base,
                                     {"writes", "dynamic"})
            elif sub == "worktree":
                pos, opts = parse_args(before, {"-b", "-B", "--reason"})
                if pos and pos[0] == "remove":
                    for p in pos[1:2]:
                        emit("delete", p, "git worktree", "tree")
                elif pos and pos[0] == "add":
                    for p in pos[1:2]:
                        emit("write", p, "git worktree", "tree")
                elif pos and pos[0] == "move":
                    for p in pos[1:2]:
                        emit("delete", p, "git worktree", "tree")
                    for p in pos[2:3]:
                        emit("write", p, "git worktree", "tree")
            elif sub == "submodule":
                pos, opts = parse_args(before, {"--name", "--reference", "--depth", "-b", "--branch"})
                if pos and pos[0] in ("deinit", "add", "update", "sync", "absorbgitdirs"):
                    paths = pos[2:3] if pos[0] == "add" else pos[1:]
                    if pos[0] in ("deinit", "add"):
                        for p in paths + after:
                            emit("delete" if pos[0] == "deinit" else "write", p, "git submodule", "tree")
                    elif pos[0] == "update":
                        for p in paths + after:
                            emit("write", p, "git submodule", "tree")
        finally:
            st.base = saved


# ----------------------------------------------------------------------------- patch (V4A)

_V4A_HEADER = re.compile(
    r"^\*\*\* (Update|Add|Delete|Move) File:\s*(.+?)\s*$|^\*\*\* Move to:\s*(.+?)\s*$",
    re.MULTILINE,
)


def _v4a_paths(patch_text: str) -> Iterable[tuple[str, str]]:
    last_update = None
    for m in _V4A_HEADER.finditer(patch_text or ""):
        verb, target, move_to = m.group(1), m.group(2), m.group(3)
        if move_to:
            if last_update:
                yield "delete", last_update     # the old name goes away
            yield "write", move_to
            continue
        last_update = target if verb == "Update" else None
        if verb == "Delete":
            yield "delete", target
        elif verb == "Move" and "->" in target:
            src, dst = (p.strip() for p in target.split("->", 1))
            yield "delete", src
            yield "write", dst
        else:
            yield "write", target


# ----------------------------------------------------------------------------- entry point

def effects_for(tool: str, args: dict[str, Any] | None, cwd: str = "") -> CallEffects:
    args = args if isinstance(args, dict) else {}
    workdir = str(args.get("workdir", "") or "")
    out = CallEffects(tool=tool, cwd=workdir)
    out.add("tool", tool, EXACT, "tool")
    reader = Reader(out, cwd)
    if tool == "write_file":
        out.add("write", str(args.get("path", "")), EXACT, "path")
    elif tool == "patch":
        if args.get("mode") == "patch" or args.get("patch"):
            for kind, path in _v4a_paths(str(args.get("patch", ""))):
                out.add(kind, path, EXACT, "patch", flags=("nofollow",) if kind == "delete" else ())
        out.add("write", str(args.get("path", "")), EXACT, "path")
    elif tool == "terminal":
        reader.run(str(args.get("command", "")), workdir)
    elif tool == "execute_code":
        reader.code(str(args.get("code", "")), _State(workdir), "python", 0)
    return out
