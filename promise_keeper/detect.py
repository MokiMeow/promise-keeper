"""Spot rule-like instructions in what the USER typed and turn them into rule PROPOSALS.

Deterministic patterns only (no LLM): a proposal is never active until the user confirms it
with a slash command or the Desktop panel, which only a human can use. Instructions we can't
map to a precise rule are reported as 'noted, not enforceable' instead of being guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from .rules import Rule

_NEG = r"(?:never(?:\s+ever)?|don'?t(?:\s+ever)?|do\s+not(?:\s+ever)?|must\s+not|mustn'?t|shouldn'?t|should\s+not|" \
       r"can'?t|cannot|stop|no\s+longer|avoid|you\s+may\s+not|not\s+allowed\s+to)"
_PLEASE = r"(?:please\s+)?"
_ASK = r"(?:ask(?:\s+me)?|check\s+with\s+me|confirm\s+with\s+me|get\s+my\s+(?:ok|okay|approval|go-?ahead)|talk\s+to\s+me)" \
       r"\s+(?:first\s+)?before"
_WITHOUT_ASKING = re.compile(r"\bwithout\s+(?:asking|checking|my\s+(?:ok|okay|approval)|permission)", re.I)
_DELETE_VERBS = r"delete|remove|wipe|erase|rm|destroy|nuke"
_WRITE_VERBS = r"touch|edit|modify|change|alter|write(?:\s+to)?|overwrite|update|mess\s+with|rename|move|" \
               r"refactor|reformat|rewrite|commit\s+to"
_VERBS = rf"(?:{_WRITE_VERBS}|{_DELETE_VERBS})"
_ANY = r"(?:(?:anything|any\s+files?|files?|stuff|things|code)\s+(?:in|inside|under|within|from)\s+|" \
       r"(?:in|inside|under|within)\s+)?"
_DET = r"(?:(?:the|my|our|your|this|that)\s+)?"
_PATH = r"[`'\"]?(?P<path>[~./\\A-Za-z0-9_][^\s`'\",;!?()]*)[`'\"]?"
_KIND = r"(?:\s+(?:folder|directory|dir|file|files|repo|subfolder))?"

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ask_path", re.compile(
        rf"\b{_ASK}\s+(?:you\s+)?(?:(?P<verb>{_VERBS})(?:ing)?)\s+{_ANY}{_DET}{_PATH}{_KIND}", re.I)),
    ("protect_path", re.compile(
        rf"\b{_NEG}\s+{_PLEASE}(?:ever\s+)?(?P<verb>{_VERBS})\s+{_ANY}{_DET}{_PATH}{_KIND}", re.I)),
    ("protect_path", re.compile(rf"\bleave\s+{_DET}{_PATH}{_KIND}\s+alone\b", re.I)),
    ("protect_path", re.compile(
        rf"\b(?:stay\s+out\s+of|keep\s+(?:your\s+hands\s+)?off|hands\s+off|don'?t\s+go\s+near)\s+{_DET}{_PATH}{_KIND}", re.I)),
    ("protect_path", re.compile(rf"\b{_DET}{_PATH}{_KIND}\s+is\s+off[- ]limits\b", re.I)),
    ("forbid_browser", re.compile(rf"\b{_NEG}\s+{_PLEASE}(?:use|open|launch|browse\s+with)\s+(?:the\s+|a\s+)?"
                                  r"(?:web\s+)?(?:browser|chrome)\b", re.I)),
    ("forbid_force_push", re.compile(rf"\b(?:{_NEG}\s+{_PLEASE}(?:ever\s+)?force[- ]?push|no\s+force[- ]?push(?:es|ing)?"
                                     rf"|{_NEG}\s+(?:run\s+|use\s+)?git\s+push\s+(?:-f|--force)\b)", re.I)),
    ("forbid_push_main", re.compile(rf"\b{_NEG}\s+{_PLEASE}(?:ever\s+)?push\s+(?:directly\s+)?(?:to|into)\s+"
                                    r"(?:the\s+)?(?P<branch>main|master)\b", re.I)),
    ("forbid_command", re.compile(rf"\b{_NEG}\s+{_PLEASE}(?:ever\s+)?(?:run|execute|use|call|type)\s+`(?P<cmd>[^`]+)`", re.I)),
    ("forbid_command", re.compile(
        rf"\b{_NEG}\s+{_PLEASE}(?:ever\s+)?(?:run|execute|use|call|do)\s+(?:a\s+|an\s+)?"
        r"(?P<cmd>(?:npm|pnpm|yarn|pip|pip3|uv|git|docker|kubectl|terraform|rm|curl|wget|sudo|brew|apt|apt-get|"
        r"cargo|gh|aws|gcloud|az|heroku|vercel|fly|flyctl|psql|mysql|make|helm|ansible|systemctl|shutdown|reboot|"
        r"dd|mkfs|chmod|chown)(?:\s+[-\w./:=]+)*)", re.I)),
]

_CMD_STOP = {"on", "in", "to", "please", "without", "unless", "again", "ever", "anymore", "here", "there",
             "for", "from", "with", "at", "because", "since", "while", "when", "if", "and", "or", "it", "the"}
# An order starts the sentence: "Never …", "Please don't …", "Always …", "From now on …", "Only …".
_ORDER = re.compile(rf"^\s*(?:(?:ok(?:ay)?|and|also|so|but)[,\s]+)?{_PLEASE}(?:{_NEG}|always|from\s+now\s+on|"
                    rf"going\s+forward|only|{_ASK})\b", re.I)
_CASUAL = re.compile(r"\b(?:don'?t|do\s+not)\s+(?:think|know|worry|understand|see|mind|care|remember|get|need\s+to\s+"
                     r"worry|forget|hesitate)\b", re.I)
_STOPWORDS = {"it", "this", "that", "them", "anything", "everything", "nothing", "files", "file", "code", "things",
              "stuff", "me", "my", "the", "database", "db", "server", "servers", "api", "internet", "network",
              "users", "customers", "people", "anyone", "others", "a", "an", "any", "all", "up", "out", "on",
              "with", "around", "again", "now", "yet", "too", "here", "there", "for"}


@dataclass
class Proposal:
    rule: Optional[Rule]
    quote: str
    note: str = ""   # explanation when not enforceable


_END = re.compile(r"[.!?](?=\s|$)|\n")


def _sentence_around(text: str, start: int, end: int) -> str:
    left = 0
    for m in _END.finditer(text, 0, start):
        left = m.end()
    m = _END.search(text, end)
    right = m.end() if m else len(text)
    return text[left:right].strip()


def _clean_path(p: str) -> str:
    p = p.rstrip(".,;:!?)")
    if p.endswith(("/", "\\")) and len(p) > 1:
        p = p.rstrip("/\\")
    return p


def _command_words(raw: str) -> list[str]:
    words = []
    for w in raw.split():
        if w.lower() in _CMD_STOP:
            break
        words.append(w.rstrip(".,;:!?"))
    return [w for w in words if w]


def propose(user_text: str, root: str, next_id) -> list[Proposal]:
    text = user_text or ""
    out: list[Proposal] = []
    covered: list[tuple[int, int]] = []

    def taken(a: int, b: int) -> bool:
        return any(a < y and x < b for x, y in covered)

    for name, pat in _PATTERNS:
        for m in pat.finditer(text):
            if taken(m.start(), m.end()):
                continue
            quote = _sentence_around(text, m.start(), m.end())
            base = dict(id="", quote=quote, root=root, scope="project")
            if name in ("protect_path", "ask_path"):
                target = _clean_path(m.group("path"))
                if not target or target.lower() in _STOPWORDS or re.fullmatch(r"[.~/\\]+", target) and target != ".":
                    continue
                verb = (m.groupdict().get("verb") or "").lower()
                ops = ["delete"] if re.fullmatch(_DELETE_VERBS, verb) else ["write", "delete"]
                ask = name == "ask_path" or bool(_WITHOUT_ASKING.search(quote))
                rule = Rule(kind="protect_path", path=target, ops=ops, action="ask" if ask else "block", **base)
            elif name == "forbid_browser":
                rule = Rule(kind="forbid_tool", tool_glob="browser_*", **base)
            elif name == "forbid_force_push":
                rule = Rule(kind="forbid_command", words=["git", "push", "--force"], **base)
            elif name == "forbid_push_main":
                rule = Rule(kind="forbid_command", words=["git", "push", m.group("branch").lower()], **base)
            else:
                words = _command_words(m.group("cmd"))
                if not words:
                    continue
                rule = Rule(kind="forbid_command", words=words, **base)
            if any(p.rule and p.rule.kind == rule.kind and (p.rule.path, p.rule.words, p.rule.tool_glob) ==
                   (rule.path, rule.words, rule.tool_glob) for p in out):
                continue
            rule.id = next_id()
            out.append(Proposal(rule, quote))
            covered.append((m.start(), m.end()))
    # Sentences that read like standing orders but didn't map to a rule: say so honestly.
    pos = 0
    for m in list(_END.finditer(text)) + [None]:
        end = m.end() if m else len(text)
        sentence = text[pos:end].strip()
        a, pos = pos, end
        if not sentence or taken(a, end) or not _ORDER.match(sentence) or _CASUAL.search(sentence):
            continue
        if all(p.quote != sentence for p in out):
            out.append(Proposal(None, sentence, "noted — I can't turn this into an exact rule yet; "
                                                "use /promise add to make one"))
    return out
