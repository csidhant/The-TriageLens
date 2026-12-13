"""A small PDF writer for the reports: headings, wrapped text, tables, bars, page numbers. No dependencies.

It uses the PDF standard fonts (Helvetica, Helvetica-Bold, Courier), so nothing is embedded and the output
is plain PDF 1.4 that every viewer opens. Text is encoded as Windows-1252; characters outside it become "?".
Everything is laid out top-down on A4 pages; a table row that does not fit starts a new page and the table
header is repeated.
"""

from __future__ import annotations

import zlib
from datetime import datetime, timezone

PAGE_W, PAGE_H = 595.0, 842.0           # A4 in points
MARGIN = 50.0
CONTENT_W = PAGE_W - 2 * MARGIN
TOP = PAGE_H - MARGIN - 14              # below the running header
BOTTOM = MARGIN + 18                    # above the footer

_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + \
    [278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
     667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556,
     278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334,
     260, 334, 584]
_HELVB = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + \
    [333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
     667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556,
     333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389,
     280, 389, 584]
FONTS = {"F1": "Helvetica", "F2": "Helvetica-Bold", "F3": "Courier"}

SEVERITY_COLOURS = {"Critical": (0.55, 0.0, 0.15), "High": (0.80, 0.15, 0.15), "Medium": (0.90, 0.55, 0.10),
                    "Low": (0.20, 0.45, 0.75), "Info": (0.50, 0.50, 0.50), "Informational": (0.50, 0.50, 0.50)}
ACCENT = (0.10, 0.30, 0.55)
GREY = (0.40, 0.40, 0.40)


def _clean(text) -> str:
    s = str(text if text is not None else "")
    s = s.replace("\t", "    ").replace("\r", "")
    return "".join(c if (c == "\n" or ord(c) >= 32) else " " for c in s)


def text_width(text: str, size: float, font: str = "F1") -> float:
    if font == "F3":
        return 0.6 * size * len(text)
    table = _HELVB if font == "F2" else _HELV
    total = 0
    for ch in text:
        o = ord(ch)
        total += table[o - 32] if 32 <= o <= 126 else 556
    return total * size / 1000.0


def wrap(text: str, width: float, size: float, font: str = "F1") -> list[str]:
    """Lines no wider than `width`; long words are broken."""
    out = []
    for para in _clean(text).split("\n"):
        words, line = para.split(" "), ""
        for w in words:
            cand = (line + " " + w) if line else w
            if text_width(cand, size, font) <= width:
                line = cand
                continue
            if line:
                out.append(line)
            while text_width(w, size, font) > width and len(w) > 1:   # break a word that is too long on its own
                cut = len(w)
                while cut > 1 and text_width(w[:cut], size, font) > width:
                    cut -= 1
                out.append(w[:cut])
                w = w[cut:]
            line = w
        out.append(line)
    return out


def _esc(s: str) -> bytes:
    b = s.encode("cp1252", "replace")
    return b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


class PdfDoc:
    def __init__(self, title: str, subtitle: str = "", author: str = "TriageLens"):
        self.title, self.subtitle, self.author = title, subtitle, author
        self.pages: list[list[bytes]] = []
        self.has_cover = False
        self.y = 0.0
        self._new_page()

    # ---- low level --------------------------------------------------------------------------

    def _new_page(self) -> None:
        self.pages.append([])
        self.y = TOP

    def _op(self, s: str | bytes) -> None:
        self.pages[-1].append(s.encode("latin-1") if isinstance(s, str) else s)

    def _text(self, x: float, y: float, s: str, size: float = 10, font: str = "F1", colour=(0, 0, 0)) -> None:
        r, g, b = colour
        self._op(f"BT {r:.3f} {g:.3f} {b:.3f} rg /{font} {size:.1f} Tf {x:.2f} {y:.2f} Td (".encode() + _esc(s) + b") Tj ET")

    def _rect(self, x, y, w, h, fill=None, stroke=None) -> None:
        ops = []
        if fill:
            ops.append(f"{fill[0]:.3f} {fill[1]:.3f} {fill[2]:.3f} rg")
        if stroke:
            ops.append(f"{stroke[0]:.3f} {stroke[1]:.3f} {stroke[2]:.3f} RG 0.5 w")
        ops.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re " + ("B" if fill and stroke else "f" if fill else "S"))
        self._op(" ".join(ops))

    def need(self, h: float) -> None:
        if self.y - h < BOTTOM:
            self._new_page()

    # ---- flow content -----------------------------------------------------------------------

    def space(self, h: float = 6) -> None:
        self.y -= h

    def page_break(self) -> None:
        self._new_page()

    def heading(self, text: str, level: int = 1) -> None:
        size = {1: 18, 2: 14, 3: 11.5}.get(level, 11)
        lines = wrap(text, CONTENT_W, size, "F2")
        self.need(size * 1.3 * len(lines) + 14)
        self.space(6 if level > 1 else 2)
        for ln in lines:
            self.y -= size * 1.25
            self._text(MARGIN, self.y, ln, size, "F2", ACCENT if level < 3 else (0, 0, 0))
        if level == 1:
            self._rect(MARGIN, self.y - 5, CONTENT_W, 1.2, fill=ACCENT)
            self.y -= 6
        self.space(4)

    def para(self, text: str, size: float = 9.5, font: str = "F1", colour=(0, 0, 0), indent: float = 0) -> None:
        lead = size * 1.35
        for ln in wrap(text, CONTENT_W - indent, size, font):
            self.need(lead)
            self.y -= lead
            self._text(MARGIN + indent, self.y, ln, size, font, colour)
        self.space(4)

    def small(self, text: str) -> None:
        self.para(text, 8, colour=GREY)

    def code(self, text: str, max_lines: int = 14) -> None:
        lines = wrap(text, CONTENT_W - 12, 7.5, "F3")
        if len(lines) > max_lines:
            lines = lines[:max_lines] + [f"... ({len(lines) - max_lines} more lines in the JSON export)"]
        lead = 9.5
        for ln in lines:
            self.need(lead)
            self._rect(MARGIN, self.y - lead - 1, CONTENT_W, lead + 1, fill=(0.95, 0.95, 0.95))
            self.y -= lead
            self._text(MARGIN + 6, self.y + 1.5, ln, 7.5, "F3", (0.15, 0.15, 0.15))
        self.space(5)

    def bullets(self, items: list[str], size: float = 9.5) -> None:
        lead = size * 1.35
        for it in items:
            lines = wrap(it, CONTENT_W - 14, size)
            for i, ln in enumerate(lines):
                self.need(lead)
                self.y -= lead
                if i == 0:
                    self._text(MARGIN + 3, self.y, "\u2022", size, "F1", ACCENT)
                self._text(MARGIN + 14, self.y, ln, size)
        self.space(4)

    def key_values(self, pairs: list[tuple[str, str]], key_w: float = 130) -> None:
        for k, v in pairs:
            lines = wrap(v, CONTENT_W - key_w, 9.5)
            self.need(12.8 * len(lines))
            for i, ln in enumerate(lines):
                self.y -= 12.8
                if i == 0:
                    self._text(MARGIN, self.y, k, 9.5, "F2", GREY)
                self._text(MARGIN + key_w, self.y, ln, 9.5)
        self.space(6)

    def stat_tiles(self, tiles: list[tuple[str, str, tuple]]) -> None:
        """A row of boxes: (big number, label, colour)."""
        n = max(1, len(tiles))
        gap = 8
        w = (CONTENT_W - gap * (n - 1)) / n
        h = 46
        self.need(h + 8)
        top = self.y - h
        for i, (num, label, colour) in enumerate(tiles):
            x = MARGIN + i * (w + gap)
            self._rect(x, top, w, h, fill=(0.97, 0.97, 0.97), stroke=(0.85, 0.85, 0.85))
            self._rect(x, top, 3, h, fill=colour)
            self._text(x + 10, top + 22, str(num), 18, "F2", colour)
            self._text(x + 10, top + 8, label[:28], 8, "F1", GREY)
        self.y = top - 10

    def bars(self, counts: list[tuple[str, int]], colours: dict | None = None, label_w: float = 110) -> None:
        top_n = max([c for _, c in counts] + [1])
        bar_w = CONTENT_W - label_w - 40
        for name, c in counts:
            self.need(16)
            self.y -= 16
            col = (colours or SEVERITY_COLOURS).get(name, ACCENT)
            self._text(MARGIN, self.y + 3, name, 9)
            if c:
                self._rect(MARGIN + label_w, self.y + 1, max(1.5, bar_w * c / top_n), 11, fill=col)
            self._text(MARGIN + label_w + bar_w * c / top_n + 5, self.y + 3, str(c), 9, "F2")
        self.space(8)

    def table(self, headers: list[str], rows: list[list], widths: list[float] | None = None, size: float = 8.5,
              row_colour=None) -> None:
        """A table with wrapped cells. `widths` are fractions of the content width. `row_colour(row)` may return a
        fill colour for a row's first cell (a severity marker)."""
        n = len(headers)
        widths = widths or [1 / n] * n
        cols = [CONTENT_W * w / sum(widths) for w in widths]
        lead, pad = size * 1.3, 3.5

        def draw_header():
            hl = [wrap(h, c - 2 * pad, size, "F2") for h, c in zip(headers, cols)]
            hh = max(len(x) for x in hl) * lead + 2 * pad
            self.need(hh + lead + 2 * pad)
            self._rect(MARGIN, self.y - hh, CONTENT_W, hh, fill=ACCENT)
            x = MARGIN
            for lines, c in zip(hl, cols):
                for i, ln in enumerate(lines):
                    self._text(x + pad, self.y - pad - (i + 1) * lead + 2.5, ln, size, "F2", (1, 1, 1))
                x += c
            self.y -= hh

        draw_header()
        for ri, row in enumerate(rows):
            cells = [wrap("" if v is None else str(v), c - 2 * pad, size) for v, c in zip(row, cols)]
            cells = [c[:30] + (["..."] if len(c) > 30 else []) for c in cells]
            rh = max(len(c) for c in cells) * lead + 2 * pad
            if self.y - rh < BOTTOM:
                self._new_page()
                draw_header()
            if ri % 2:
                self._rect(MARGIN, self.y - rh, CONTENT_W, rh, fill=(0.96, 0.97, 0.99))
            marker = row_colour(row) if row_colour else None
            if marker:
                self._rect(MARGIN, self.y - rh, 2.5, rh, fill=marker)
            x = MARGIN
            for lines, c in zip(cells, cols):
                for i, ln in enumerate(lines):
                    self._text(x + pad, self.y - pad - (i + 1) * lead + 2.5, ln, size)
                x += c
            self.y -= rh
        self._rect(MARGIN, self.y, CONTENT_W, 0.5, fill=(0.8, 0.8, 0.8))
        self.space(10)

    def cover(self, kicker: str, lines: list[str]) -> None:
        """A title block at the top of the first page; its height follows the title and subtitle lengths."""
        self.has_cover = True
        size = 22 if text_width(self.title, 22, "F2") <= CONTENT_W * 2 else 17
        title = wrap(self.title, CONTENT_W, size, "F2")[:3]
        subs = []
        for ln in lines[:3]:
            w = wrap(ln, CONTENT_W, 9.5)
            subs.append(w[0] + (" ..." if len(w) > 1 else ""))
        height = 62 + len(title) * (size + 5) + len(subs) * 13 + 14
        self._rect(0, PAGE_H - height, PAGE_W, height, fill=ACCENT)
        self._text(MARGIN, PAGE_H - 52, kicker.upper(), 9, "F2", (0.80, 0.88, 1.0))
        y = PAGE_H - 62 - size
        for ln in title:
            self._text(MARGIN, y, ln, size, "F2", (1, 1, 1))
            y -= size + 5
        y -= 4
        for ln in subs:
            self._text(MARGIN, y, ln, 9.5, "F1", (0.90, 0.94, 1.0))
            y -= 13
        self.y = PAGE_H - height - 20

    # ---- output -----------------------------------------------------------------------------

    def to_bytes(self, created: datetime | None = None) -> bytes:
        created = created or datetime.now(timezone.utc)
        total = len(self.pages)
        objs: list[bytes] = []

        def add(body: bytes) -> int:
            objs.append(body)
            return len(objs)

        font_ids = {k: add(f"<< /Type /Font /Subtype /Type1 /BaseFont /{v} /Encoding /WinAnsiEncoding >>".encode())
                    for k, v in FONTS.items()}
        fonts = " ".join(f"/{k} {i} 0 R" for k, i in font_ids.items())
        pages_id = add(b"")                         # filled in below
        page_ids = []
        for n, ops in enumerate(self.pages, 1):
            head = []
            if n > 1 or not self.has_cover:
                head.append(b"BT 0.400 0.400 0.400 rg /F1 7.5 Tf %.2f %.2f Td (" % (MARGIN, PAGE_H - MARGIN + 6)
                            + _esc(self.title[:90]) + b") Tj ET")
            foot = (f"TriageLens report, generated {created.strftime('%Y-%m-%d %H:%M')} UTC").encode()
            head.append(b"BT 0.400 0.400 0.400 rg /F1 7.5 Tf %.2f %.2f Td (" % (MARGIN, MARGIN - 4) + foot + b") Tj ET")
            pg = f"Page {n} of {total}".encode()
            head.append(b"BT 0.400 0.400 0.400 rg /F1 7.5 Tf %.2f %.2f Td (" % (PAGE_W - MARGIN - text_width(pg.decode(), 7.5), MARGIN - 4)
                        + pg + b") Tj ET")
            data = zlib.compress(b"\n".join(ops + head))
            content = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(data) + data + b"\nendstream")
            page_ids.append(add(f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {PAGE_W:.0f} {PAGE_H:.0f}] "
                                f"/Resources << /Font << {fonts} >> >> /Contents {content} 0 R >>".encode()))
        objs[pages_id - 1] = f"<< /Type /Pages /Kids [{' '.join(f'{i} 0 R' for i in page_ids)}] /Count {total} >>".encode()
        stamp = created.strftime("D:%Y%m%d%H%M%SZ")
        info = add(b"<< /Title (" + _esc(self.title[:200]) + b") /Author (" + _esc(self.author) + b") /Producer (TriageLens) "
                   + f"/CreationDate ({stamp}) >>".encode())
        catalog = add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode())
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, body in enumerate(objs, 1):
            offsets.append(len(out))
            out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
        for off in offsets:
            out += f"{off:010d} 00000 n \n".encode()
        out += f"trailer\n<< /Size {len(objs) + 1} /Root {catalog} 0 R /Info {info} 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
        return bytes(out)
