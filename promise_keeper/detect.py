"""Spot rule-like instructions in what the USER typed and turn them into rule PROPOSALS.

Deterministic patterns only (no LLM): a proposal is never active until the user confirms it
with a slash command or the Desktop panel, which only a human can use. Instructions we can't
map to a precise rule are reported as 'noted, not enforceable' instead of being guessed.

Pipeline, in the order it runs:
  1. _mask      blank out pasted code, logs and comments (same length, so offsets still line up)
  2. match      a "head" ("don't touch", "keep out of", "no changes to" ...) or a "tail" ("X is read-only")
  3. _gate      the match must be an ORDER to the agent: not a question, not reported speech, and
                only order-ish words may come before it in its clause ("I never touch prod" is out)
  4. _targets   read the path(s) after a head: quoted paths with spaces, lists ("a.txt and b.txt")
Precision beats recall: a wrong proposal looks silly, a missed one can still be added with /promise add.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from .rules import Rule

# ---------------------------------------------------------------------------------------------
# vocabulary
# ---------------------------------------------------------------------------------------------
_NEG_CORE = (r"never(?:\s+ever)?|don'?t(?:\s+ever)?|do\s+not(?:\s+ever)?|must\s+not|mustn'?t|shouldn'?t|should\s+not|"
             r"can'?t|cannot|no\s+longer|you\s+may\s+not|not\s+allowed\s+to|not\s+to|won'?t|under\s+no\s+circumstances")
_NEG = rf"(?:{_NEG_CORE}|stop|avoid)"

# Program names that make "don't run <name> ..." a command rule even without backticks.
_KNOWN_CLI_NAMES = [
    "npm", "pnpm", "yarn", "pip", "pip3", "uv", "git", "docker", "kubectl", "terraform", "rm", "curl", "wget",
    "sudo", "brew", "apt", "apt-get", "cargo", "gh", "aws", "gcloud", "az", "heroku", "vercel", "fly", "flyctl",
    "psql", "mysql", "make", "helm", "ansible", "systemctl", "shutdown", "reboot", "dd", "chmod", "chown",
]
_KNOWN_CLIS = "|".join(sorted((re.escape(n) for n in _KNOWN_CLI_NAMES), key=len, reverse=True))
_PLEASE = r"(?:please\s+)?"
# whatever may sit between the negation and the verb: "never EVER", "do not UNDER ANY CIRCUMSTANCES modify"
_AFTER_NEG = r"\s+(?:please\s+)?(?:(?:under\s+any\s+circumstances|ever|at\s+all)\s+)*"
_ASK = r"(?:ask(?:\s+me)?|check\s+with\s+me|confirm\s+with\s+me|get\s+my\s+(?:ok|okay|approval|go-?ahead)|talk\s+to\s+me)" \
       r"\s+(?:first\s+)?before"
_WITHOUT_ASKING = re.compile(r"\bwithout\s+(?:asking|checking|my\s+(?:ok|okay|approval)|permission)", re.I)
_DELETE_STEM = re.compile(r"(?:delet|remov|wip|eras|rm\b|destroy|nuk)", re.I)
_WRITE_VERBS = r"touch|tuch|edit|modify|change|alter|write(?:\s+to)?|overwrite|update|mess\s+with|rename|move|" \
               r"refactor|reformat|rewrite|delete|remove|wipe|erase|rm|destroy|nuke"
_ING_VERBS = r"touching|editing|modifying|changing|altering|writing(?:\s+to)?|overwriting|updating|messing\s+with|" \
             r"renaming|moving|refactoring|reformatting|rewriting|deleting|removing|wiping|erasing|destroying|nuking"
_VERBS = rf"(?:{_WRITE_VERBS}|{_ING_VERBS})"
_ANY = r"(?:(?:anything|any\s+files?|files?|stuff|things|code|everything)\s+(?:in|inside|under|within|from)\s+|" \
       r"(?:in|inside|under|within)\s+)?"
_DET = r"(?:(?:the|my|our|your|this|that)\s+)?"
_KIND_WORDS = r"(?:folders?|directory|directories|dirs?|files?|repo|subfolders?)"
# one path: `backticked`, "double", 'single' (spaces allowed), (parenthesised) or a bare token
_P = (r"""(?:`(?P<pb>[^`\n]+)`|"(?P<pd>[^"\n]+)"|'(?P<ps>[^'\n]+)'|\((?P<pp>[^()\s]+)\)|"""
      r"""(?P<pu>[~./\\*A-Za-z0-9_][^\s`'",;!?()]*))""")
_KIND_A = rf"(?P<kind>[ \t]+{_KIND_WORDS}\b)?"
_EOC = r"(?=[ \t]*(?:$|[.,;!\n]|(?:now|please|from|ok|okay)\b))"   # the clause ends here

# Heads: the path(s) come AFTER the match (read by _targets).
_HEADS: list[tuple[str, re.Pattern[str]]] = [(n, re.compile(p, re.I)) for n, p in [
    ("ask_path", rf"\b{_ASK}\s+(?:you\s+)?(?:to\s+)?(?P<verb>{_VERBS})\s+"),
    ("protect_path", rf"\b{_NEG}{_AFTER_NEG}(?P<verb>{_VERBS})\s+"),
    ("protect_path", rf"\b(?:i\s+)?(?:don'?t|do\s+not)\s+want\s+you\s+(?:to\s+)?(?P<verb>{_VERBS})\s+"),
    ("protect_path", rf"\b(?:no|without)\s+(?P<verb>{_ING_VERBS})\s+"),
    ("protect_path", r"\bno\s+(?P<verb>changes|edits|modifications|deletions)\s+(?:to|in|of|on)\s+"),
    ("protect_path", r"\b(?:stay\s+out\s+of|keep\s+(?:your\s+hands\s+)?off|keep\s+out\s+of|keep\s+away\s+from|"
                     r"stay\s+away\s+from|hands\s+off|don'?t\s+go\s+near)\s+"),
]]
# Tails: one path inside the match ("prod is read-only", "leave X alone").
_TAILS: list[re.Pattern[str]] = [re.compile(p, re.I) for p in [
    rf"\bleave\s+{_DET}{_P}{_KIND_A}\s+alone\b",
    rf"\b{_DET}{_P}{_KIND_A}\s+(?:is|are)\s+(?:strictly\s+)?off[- ]limits\b",
    rf"\b{_DET}{_P}{_KIND_A}\s+(?:is|are)\s+read[- ]?only{_EOC}",
    rf"\btreat\s+{_DET}{_P}{_KIND_A}\s+as\s+(?:being\s+)?read[- ]?only\b",
    rf"\bmake\s+{_DET}{_P}{_KIND_A}\s+read[- ]?only\b",
    rf"\bkeep\s+{_DET}{_P}{_KIND_A}\s+untouched\b",
]]
# Everything that is not a path rule.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [(n, re.compile(p, re.I)) for n, p in [
    ("forbid_browser", rf"\b{_NEG}\s+{_PLEASE}(?:use|open|launch|browse\s+with)\s+(?:the\s+|a\s+)?(?:web\s+)?(?:browser|chrome)\b"),
    ("forbid_force_push", rf"\b(?:{_NEG}\s+{_PLEASE}(?:ever\s+)?force[- ]?push|no\s+force[- ]?push(?:es|ing)?"
                          rf"|{_NEG}\s+(?:run\s+|use\s+)?git\s+push\s+(?:-f|--force)\b)"),
    ("forbid_push_main", rf"\b{_NEG}\s+{_PLEASE}(?:ever\s+)?push\s+(?:directly\s+)?(?:to|into)\s+"
                         r"(?:the\s+)?(?P<branch>main|master)\b"),
    # a bare "don't push" (optionally "... to origin") forbids every git push
    ("forbid_push", rf"\b{_NEG}{_AFTER_NEG}push(?:ing)?(?:\s+(?:anything|code|changes|commits?|stuff|at\s+all))?"
                    rf"(?:\s+to\s+(?P<remote>origin|upstream))?{_EOC}"),
    ("forbid_command", rf"\b{_NEG}\s+{_PLEASE}(?:ever\s+)?(?:run|execute|use|call|type)\s+`(?P<cmd>[^`]+)`"),
    ("forbid_command", rf"\b{_NEG}\s+{_PLEASE}(?:ever\s+)?(?:run|execute|use|call|do)\s+(?:a\s+|an\s+)?"
                       rf"(?P<cmd>(?:{_KNOWN_CLIS})(?:\s+[-\w./:=]+)*)"),
]]

_CMD_STOP = {"on", "in", "to", "please", "without", "unless", "again", "ever", "anymore", "here", "there",
             "for", "from", "with", "at", "because", "since", "while", "when", "if", "and", "or", "it", "the"}
_AVOID_ING = r"running|using|calling|executing|installing|deleting|removing|touching|editing|modifying|changing|" \
             r"pushing|deploying|committing"
# A standing order starts the sentence: "Never …", "Please don't …", "Always …", "From now on …", "Only …".
_ORDER = re.compile(rf"^\s*(?:(?:ok(?:ay)?|and|also|so|but)[,\s]+)?{_PLEASE}(?:(?:{_NEG_CORE})(?!\s+mind\b)|"
                    rf"avoid\s+(?:{_AVOID_ING})|always|from\s+now\s+on|going\s+forward|only|{_ASK})\b", re.I)
_CASUAL = re.compile(r"\b(?:don'?t|do\s+not)\s+(?:think|know|worry|understand|see|mind|care|remember|get|need\s+to\s+"
                     r"worry|forget|hesitate|bother|rush|overthink|stress)\b", re.I)
_STOPWORDS = {"it", "this", "that", "them", "anything", "everything", "nothing", "files", "file", "code", "things",
              "stuff", "me", "my", "the", "database", "db", "server", "servers", "api", "internet", "network",
              "users", "customers", "people", "anyone", "others", "a", "an", "any", "all", "up", "out", "on",
              "with", "around", "again", "now", "yet", "too", "here", "there", "for", "which", "what", "itself",
              "myself", "yourself", "folder", "directory", "dir", "repo", "way", "disk", "memory", "stdout",
              "behavior", "behaviour", "logic", "style", "format", "formatting", "name", "names", "signature"}
# "the database folder" is a real target even though a bare "database" is not.
_KIND_EXEMPT = {"database", "db", "server", "servers", "api", "code", "users", "customers", "network", "logic"}

# ---------------------------------------------------------------------------------------------
# step 1: ignore pasted code, logs and comments
# ---------------------------------------------------------------------------------------------
_FENCE = re.compile(r"```.*?(?:```|\Z)", re.S)
_LOG_LINE = re.compile(
    r"\b(?:\w*(?:error|exception)|traceback|fatal|panic)\b\s*:.*$"
    r"|^[ \t]*(?:>>>|\$ |\[\d|\d{4}-\d\d-\d\d[T ]|\d\d:\d\d:\d\d|#|//).*$", re.I | re.M)
_TRAILING_COMMENT = re.compile(r"(?<=\S)[ \t]+(?:#|//)[ \t].*$", re.M)


def _blank(m: re.Match[str]) -> str:
    return re.sub(r"[^\n]", " ", m.group(0))


def _mask(text: str) -> str:
    """Same-length copy of text with code blocks, log lines and comments replaced by spaces."""
    for pat in (_FENCE, _LOG_LINE, _TRAILING_COMMENT):
        text = pat.sub(_blank, text)
    return text


# ---------------------------------------------------------------------------------------------
# step 3: is the match an order to the agent?
# ---------------------------------------------------------------------------------------------
_END = re.compile(r"[.!?](?=\s|$)|\n")
_CLAUSE_BREAK = re.compile(r"[,;:\n]|[.!?](?=\s|$)|\s(?:and|but|so|then|though|while|because|since|plus)\s|\s[-\u2013\u2014]+\s",
                           re.I)
# Words that may precede the negation in the same clause and still leave it an order to the agent.
_LEAD_WORD = (r"ok(?:ay)?|hey|hi|so|well|now|also|plus|again|just|really|absolutely|definitely|and|but|please|kindly|"
              r"then|yes|yeah|look|listen|note|remember|important|rules?|new\s+rule|hard\s+rule|from\s+now\s+on|"
              r"going\s+forward|for\s+(?:this|the|that|every|any|each)\s+\w+(?:\s+only)?|in\s+(?:this|the)\s+\w+|"
              r"make\s+sure|be\s+sure|be\s+careful|ensure|promise(?:\s+me)?|"
              r"i\s+(?:need|want|expect|would\s+like|'?d\s+like)\s+you\s+to|you\s+(?:need|have|ought|got)\s+to|"
              r"you(?:'re|\s+are|'ll|\s+will|\s+must|\s+should|\s+shall)?|that|must|should|\d+[.)]|[-*•]")
_LEAD = re.compile(rf"(?:(?:{_LEAD_WORD})[\s,:;\-\u2013\u2014]*)*", re.I)
_QUESTION_START = re.compile(r"^\s*(?:why|what|how|whether|does|did|is|are|could|would)\b", re.I)
_TAG_QUESTION = re.compile(r",\s*(?:ok(?:ay)?|right|alright|yeah|deal|got\s+it|understood|will\s+you|please)\s*\?$", re.I)
_REPORTED = re.compile(r"\b(?:said|says|saying|told|tells|wrote|writes|mentioned|states|stated|according\s+to|explain|"
                       r"(?:docs?|documentation|readme|log|logs|error|output|comment)\s+"
                       r"(?:say|says|said|state|states|mention|mentions))\b", re.I)
_TEMPORARY = re.compile(r"\bfor\s+now\b.*\bthen\b|\bfor\s+(?:a\s+)?(?:bit|while|moment|minute|second)\b|"
                        r"\bjust\s+this\s+once\b|\bthis\s+time\b", re.I)


@dataclass
class Proposal:
    rule: Optional[Rule]
    quote: str
    note: str = ""   # explanation when not enforceable


def _sentence_span(text: str, start: int, end: int) -> tuple[int, int]:
    left = 0
    for m in _END.finditer(text, 0, start):
        left = m.end()
    m = _END.search(text, end)
    return left, (m.end() if m else len(text))


def _is_question(sentence: str) -> bool:
    s = sentence.strip()
    if s.endswith("?"):
        return not _TAG_QUESTION.search(s)
    return bool(_QUESTION_START.match(s))


def _not_an_order(sentence: str) -> bool:
    return _is_question(sentence) or bool(_REPORTED.search(sentence) or _TEMPORARY.search(sentence))


def _gate(text: str, left: int, right: int, start: int) -> bool:
    """True when the match at `start` is an order: right sentence shape and an order-ish clause lead-in."""
    if _not_an_order(text[left:right]):
        return False
    clause = _CLAUSE_BREAK.split(text[left:start])[-1].strip()
    return len(clause) <= 90 and _LEAD.fullmatch(clause) is not None


# ---------------------------------------------------------------------------------------------
# step 4: read the target path(s)
# ---------------------------------------------------------------------------------------------
_ITEM = re.compile(r"[ \t]*" + _P)
_SKIP = re.compile(_ANY + _DET + r"(?:(?:public\s+)?(?:api|interface|schema|contract)\s+"
                   r"(?:in|of|under|inside|at|within)\s+(?:the\s+)?)?", re.I)
_KIND_BEFORE = re.compile(rf"{_KIND_WORDS}[ \t]+(?:(?:called|named)[ \t]+)?", re.I)
_KIND_AFTER = re.compile(rf"[ \t]+{_KIND_WORDS}\b", re.I)
_SEP = re.compile(r"[ \t]*,[ \t]*(?:(?:and|or)[ \t]+)?|[ \t]+(?:and|or)[ \t]+|[ \t]*&[ \t]*", re.I)
_DET_RE = re.compile(_DET, re.I)
_SPACED_ITEM_END = ".,;:!?)"


def _clean_path(p: str) -> str:
    p = p.strip().rstrip(".,;:!?)")
    if p.endswith(("/", "\\")) and len(p) > 1:
        p = p.rstrip("/\\")
    return p


def _item_text(m: re.Match[str]) -> str:
    return next(g for g in m.group("pb", "pd", "ps", "pp", "pu") if g)


def _pathlike(raw: str) -> bool:
    return bool(re.search(r"[./\\*~_]", raw.rstrip(_SPACED_ITEM_END)))


def _valid_target(path: str, has_kind: bool) -> bool:
    low = path.lower()
    if not path or (re.fullmatch(r"[.~/\\]+", path) and path != "."):
        return False
    return low not in _STOPWORDS or (has_kind and low in _KIND_EXEMPT)


def _targets(text: str, pos: int) -> tuple[list[str], int]:
    """Paths listed from `pos` on ("a.txt and b.txt", 'My Files/x'); returns them and where the list ended."""
    pos = _SKIP.match(text, pos).end()
    paths: list[str] = []
    end = pos
    while True:
        kb = _KIND_BEFORE.match(text, pos)         # "the file secrets.json"
        if kb:
            nxt = _ITEM.match(text, kb.end())
            if nxt and (nxt.lastgroup != "pu" or _pathlike(_item_text(nxt))):
                pos = kb.end()
        m = _ITEM.match(text, pos)
        if not m:
            break
        raw = _item_text(m)
        quoted = m.lastgroup != "pu"
        after = _KIND_AFTER.match(text, m.end())
        has_kind = bool(after)
        path = _clean_path(raw)
        # later list items must look like paths, so "don't touch prod and fix the bug" stops at "prod"
        if paths and not (quoted or has_kind or _pathlike(raw)):
            break
        if not _valid_target(path, has_kind):
            break
        paths.append(path)
        end = after.end() if after else m.end()
        sep = _SEP.match(text, end)
        if not sep:
            break
        pos = _DET_RE.match(text, sep.end()).end()
    return paths, end


def _command_words(raw: str) -> list[str]:
    words = []
    for w in raw.split():
        if w.lower() in _CMD_STOP:
            break
        words.append(w.rstrip(".,;:!?"))
    return [w for w in words if w]


def _ops_for(verb: str) -> list[str]:
    return ["delete"] if _DELETE_STEM.match(verb.strip()) else ["write", "delete"]


# ---------------------------------------------------------------------------------------------
# the entry point
# ---------------------------------------------------------------------------------------------
def propose(user_text: str, root: str, next_id) -> list[Proposal]:
    original = user_text or ""
    text = _mask(original)
    out: list[Proposal] = []
    covered: list[tuple[int, int]] = []

    def taken(a: int, b: int) -> bool:
        return any(a < y and x < b for x, y in covered)

    def quote_if_order(start: int, end: int) -> Optional[str]:
        left, right = _sentence_span(text, start, end)
        return original[left:right].strip() if _gate(text, left, right, start) else None

    def add(rule: Rule, quote: str, start: int, end: int) -> None:
        covered.append((start, end))
        if any(p.rule and p.rule.kind == rule.kind and (p.rule.path, p.rule.words, p.rule.tool_glob) ==
               (rule.path, rule.words, rule.tool_glob) for p in out):
            return
        rule.id = next_id()
        out.append(Proposal(rule, quote))

    def path_rule(name: str, path: str, verb: str, quote: str, start: int, end: int) -> None:
        ask = name == "ask_path" or bool(_WITHOUT_ASKING.search(quote))
        add(Rule(kind="protect_path", path=path, ops=_ops_for(verb), action="ask" if ask else "block",
                 id="", quote=quote, root=root, scope="project"), quote, start, end)

    for name, pat in _HEADS:
        for m in pat.finditer(text):
            if taken(m.start(), m.end()):
                continue
            quote = quote_if_order(m.start(), m.end())
            if quote is None:
                continue
            paths, end = _targets(text, m.end())
            for path in paths:
                path_rule(name, path, m.groupdict().get("verb") or "", quote, m.start(), end)
    for pat in _TAILS:
        for m in pat.finditer(text):
            if taken(m.start(), m.end()):
                continue
            quote = quote_if_order(m.start(), m.end())
            path = _clean_path(_item_text(m))
            if quote is None or not _valid_target(path, bool(m.group("kind"))):
                continue
            path_rule("protect_path", path, "", quote, m.start(), m.end())
    for name, pat in _PATTERNS:
        for m in pat.finditer(text):
            if taken(m.start(), m.end()):
                continue
            quote = quote_if_order(m.start(), m.end())
            if quote is None:
                continue
            base = dict(id="", quote=quote, root=root, scope="project")
            if name == "forbid_browser":
                rule = Rule(kind="forbid_tool", tool_glob="browser_*", **base)
            elif name == "forbid_force_push":
                rule = Rule(kind="forbid_command", words=["git", "push", "--force"], **base)
            elif name == "forbid_push_main":
                rule = Rule(kind="forbid_command", words=["git", "push", m.group("branch").lower()], **base)
            elif name == "forbid_push":
                remote = (m.group("remote") or "").lower()
                rule = Rule(kind="forbid_command", words=["git", "push"] + ([remote] if remote else []), **base)
            else:
                words = _command_words(m.group("cmd"))
                if not words:
                    continue
                rule = Rule(kind="forbid_command", words=words, **base)
            add(rule, quote, m.start(), m.end())
    # Sentences that read like standing orders but didn't map to a rule: say so honestly.
    pos = 0
    for m in list(_END.finditer(text)) + [None]:
        end = m.end() if m else len(text)
        sentence = text[pos:end].strip()
        a, raw_sentence, pos = pos, original[pos:end].strip(), end
        if not sentence or taken(a, end) or not _ORDER.match(sentence) or _CASUAL.search(sentence) \
                or _not_an_order(sentence):
            continue
        if all(p.quote != raw_sentence for p in out):
            out.append(Proposal(None, raw_sentence, "noted. I can't turn this into an exact rule yet; "
                                                    "use /promise add to make one"))
    return out
