"""Turn a markdown document into clean, bounded chunks for the knowledge base.

Cleaning rules (the knowledge base describes weaknesses; it must not carry attack strings):
- fenced code blocks, HTML comments, images and raw HTML tags are removed;
- links keep their text and lose their address;
- any line that looks like an exploit payload (kb.PAYLOAD_RE) is dropped;
- any line that names a lab target (Juice Shop, DVWA) is dropped, so a general source stays general;
- "References", "Tools" and similar link-list sections are skipped.

Chunks are packed from whole paragraphs to between MIN_WORDS and MAX_WORDS words, which is about
300 to 500 tokens for English prose. Every chunk keeps the heading of the section it came from.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from triage import kb

MIN_WORDS = 200
MAX_WORDS = 380
MAX_CHARS = 3800  # stays under kb.MAX_FIELD
SKIP_SECTIONS = re.compile(r"^(references?|tools?|further reading|related (articles|cheat ?sheets)|authors?"
                           r"|contributors?|acknowledg|table of contents|whitepapers?|online resources)\b", re.I)

_FENCE = re.compile(r"^\s*(```|~~~)")
_HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_COMMENT = re.compile(r"<!--.*?-->", re.S)
_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_REFLINK = re.compile(r"^\s*\[[^\]]+\]:\s*\S+.*$", re.M)
_TAG = re.compile(r"</?[a-zA-Z][^>]{0,200}>")
_TABLE_RULE = re.compile(r"^\s*\|?\s*:?-{3,}")


@dataclass
class Cleaned:
    sections: list[tuple[str, str]]  # (heading, text)
    dropped_payload_lines: int = 0
    dropped_lab_lines: int = 0
    dropped_code_blocks: int = 0
    skipped_sections: list[str] = field(default_factory=list)


def clean(md: str) -> Cleaned:
    md = _COMMENT.sub("", md.replace("\r\n", "\n"))
    out = Cleaned(sections=[])
    heading, buf, in_code, skipping = "", [], False, False

    def flush():
        text = "\n".join(buf).strip()
        if text and not skipping:
            out.sections.append((heading, text))
        buf.clear()

    for line in md.split("\n"):
        if _FENCE.match(line):
            if not in_code:
                out.dropped_code_blocks += 1
            in_code = not in_code
            continue
        if in_code:
            continue
        m = _HEADING.match(line)
        if m:
            flush()
            heading = _LINK.sub(r"\1", m.group(2)).strip("`* ")
            skipping = bool(SKIP_SECTIONS.match(heading))
            if skipping:
                out.skipped_sections.append(heading)
            continue
        if skipping or _TABLE_RULE.match(line):
            continue
        line = _IMAGE.sub("", line)
        line = _LINK.sub(r"\1", line)
        if kb.PAYLOAD_RE.search(line):
            out.dropped_payload_lines += 1
            continue
        if kb.lab_mentions(line):
            out.dropped_lab_lines += 1
            continue
        line = _TAG.sub("", line)
        line = line.replace("`", "").replace("**", "").strip()
        if line.startswith("|"):
            line = " ; ".join(c.strip() for c in line.strip("|").split("|") if c.strip())
        buf.append(line)
    flush()
    out.sections = [(h, _REFLINK.sub("", t).strip()) for h, t in out.sections]
    out.sections = [(h, t) for h, t in out.sections if t]
    return out


def _paragraphs(text: str) -> list[str]:
    paras = [re.sub(r"\s+", " ", p).strip() for p in re.split(r"\n\s*\n", text)]
    result = []
    for p in paras:
        if not p:
            continue
        words = p.split(" ")
        while len(words) > MAX_WORDS:  # a single huge paragraph: cut on sentence ends where possible
            head = " ".join(words[:MAX_WORDS])
            cut = max(head.rfind(". "), head.rfind("? "), head.rfind("! "))
            if cut < len(head) // 2:
                cut = len(head)
            else:
                cut += 1
            result.append(head[:cut].strip())
            words = (head[cut:] + " " + " ".join(words[MAX_WORDS:])).split()
        result.append(" ".join(words))
    return result


def chunks(sections: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Pack paragraphs into chunks of MIN_WORDS..MAX_WORDS words; returns (first heading, text)."""
    result: list[tuple[str, str]] = []
    cur_head, cur, n = "", [], 0

    def emit():
        nonlocal cur, n
        if cur:
            text = "\n\n".join(cur)
            while len(text) > MAX_CHARS:
                cut = text.rfind(" ", 0, MAX_CHARS)
                result.append((cur_head, text[:cut].strip()))
                text = text[cut:].strip()
            result.append((cur_head, text))
        cur, n = [], 0

    for heading, text in sections:
        for p in _paragraphs(text):
            w = len(p.split())
            if cur and n + w > MAX_WORDS:
                emit()
            if not cur:
                cur_head = heading
            labelled = f"{heading}. {p}" if heading and not cur else p
            cur.append(labelled)
            n += w
        if n >= MIN_WORDS:
            emit()
    emit()
    # A small tail is merged into the chunk before it when that stays within bounds.
    if len(result) >= 2 and len(result[-1][1].split()) < MIN_WORDS // 2:
        merged = result[-2][1] + "\n\n" + result[-1][1]
        if len(merged.split()) <= MAX_WORDS + MIN_WORDS // 2 and len(merged) <= MAX_CHARS:
            result[-2:] = [(result[-2][0], merged)]
    return result
