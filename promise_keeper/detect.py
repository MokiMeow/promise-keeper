"""Spot rule-like instructions in what the USER typed and turn them into rule PROPOSALS.

Deterministic patterns only (no LLM): a proposal is never active until the user confirms it
with a slash command, which only a human can type. Instructions we can't map to a precise
rule are reported as 'noted, not enforceable' instead of being silently guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from .rules import Rule

_NEG = r"(?:never|don'?t|do not|must not|mustn'?t|stop|no longer|avoid)"
_ASK = r"(?:ask(?: me)?|check with me|confirm with me|get my (?:ok|approval))\s+(?:first\s+)?before"
_PATHISH = r"[`'\"]?([~./\\A-Za-z0-9_\-][^\s`'\"]*?)[`'\"]?"
_FOLDER_WORD = r"(?:\s+(?:folder|directory|dir|file|repo))?"

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("protect_path", re.compile(
        rf"\b{_NEG}\s+(?:ever\s+)?(?:touch|edit|modify|change|delete|remove|write(?: to)?|overwrite|"
        rf"mess with)\s+(?:anything\s+in\s+|in\s+|inside\s+)?(?:the\s+|my\s+)?{_PATHISH}{_FOLDER_WORD}\b", re.I)),
    ("ask_path", re.compile(
        rf"\b{_ASK}\s+(?:you\s+)?(?:touch|edit|modify|change|delete|write to)\s+(?:the\s+|my\s+)?{_PATHISH}{_FOLDER_WORD}\b",
        re.I)),
    ("forbid_browser", re.compile(rf"\b{_NEG}\s+(?:use|open|launch)\s+(?:the\s+|a\s+)?(?:browser|chrome)\b", re.I)),
    ("forbid_force_push", re.compile(rf"\b{_NEG}\s+(?:ever\s+)?force[- ]?push", re.I)),
    ("forbid_push_main", re.compile(rf"\b{_NEG}\s+(?:ever\s+)?push\s+(?:directly\s+)?to\s+(main|master)\b", re.I)),
]

_RULE_HINT = re.compile(rf"\b(?:{_NEG}|always|from now on|going forward|{_ASK})\b", re.I)
_STOPWORDS = {"it", "this", "that", "them", "anything", "files", "code", "things", "stuff", "me", "my", "the"}


@dataclass
class Proposal:
    rule: Optional[Rule]
    quote: str
    note: str = ""   # explanation when not enforceable


def _sentence_around(text: str, start: int, end: int) -> str:
    left = max(text.rfind(c, 0, start) for c in ".!?\n") + 1
    rights = [i for i in (text.find(c, end) for c in ".!?\n") if i != -1]
    right = min(rights) + 1 if rights else len(text)
    return text[left:right].strip()


def propose(user_text: str, root: str, next_id) -> list[Proposal]:
    text = user_text or ""
    out: list[Proposal] = []
    covered: list[tuple[int, int]] = []
    for name, pat in _PATTERNS:
        for m in pat.finditer(text):
            quote = _sentence_around(text, m.start(), m.end())
            base = dict(id=next_id(), quote=quote, root=root, scope="project")
            if name in ("protect_path", "ask_path"):
                target = m.group(1).rstrip(".,;:!?")
                if target.lower() in _STOPWORDS:
                    continue
                rule = Rule(kind="protect_path", path=target, action="ask" if name == "ask_path" else "block", **base)
            elif name == "forbid_browser":
                rule = Rule(kind="forbid_tool", tool_glob="browser_*", **base)
            elif name == "forbid_force_push":
                rule = Rule(kind="forbid_command", words=["git", "push", "--force"], **base)
            else:
                rule = Rule(kind="forbid_command", words=["git", "push", m.group(1).lower()], **base)
            out.append(Proposal(rule, quote))
            covered.append((m.start(), m.end()))
    for m in _RULE_HINT.finditer(text):
        if any(a <= m.start() <= b for a, b in covered):
            continue
        quote = _sentence_around(text, m.start(), m.end())
        if quote and all(p.quote != quote for p in out):
            out.append(Proposal(None, quote, "noted — I can't turn this into an exact rule yet; "
                                               "use /promise add to make one"))
    return out
