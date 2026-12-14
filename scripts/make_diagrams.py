#!/usr/bin/env python3
"""Draw the architecture diagrams in docs/img/ as plain SVG files (no dependencies).

They are files, not Mermaid blocks, so they show wherever an image shows. Change the text here, then run:
    python scripts/make_diagrams.py
"""
from html import escape
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "docs" / "img"
FONT = "-apple-system,Segoe UI,Helvetica,Arial,sans-serif"
INK, MUTED, LINE = "#1f2937", "#4b5563", "#64748b"
BLUE, GREEN, AMBER, VIOLET, GREY = (("#eff6ff", "#3b82f6"), ("#ecfdf5", "#10b981"), ("#fffbeb", "#f59e0b"),
                                    ("#f5f3ff", "#8b5cf6"), ("#f8fafc", "#94a3b8"))


class Svg:
    def __init__(self, w: int, h: int, title: str):
        self.parts = [f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {w} {h}' width='{w}' height='{h}' "
                      f"font-family='{FONT}' role='img'><title>{escape(title)}</title>",
                      f"<rect x='.5' y='.5' width='{w - 1}' height='{h - 1}' rx='10' fill='#ffffff' stroke='#e5e7eb'/>"]
        self.name = title

    def text(self, x, y, s, size=12, fill=MUTED, weight="normal", anchor="middle"):
        self.parts.append(f"<text x='{x}' y='{y}' font-size='{size}' fill='{fill}' font-weight='{weight}' "
                          f"text-anchor='{anchor}'>{escape(s)}</text>")

    def band(self, x, y, w, h, title, colour):
        self.parts.append(f"<rect x='{x}' y='{y}' width='{w}' height='{h}' rx='10' fill='{colour[0]}' stroke='{colour[1]}' "
                          "stroke-opacity='.45'/>")
        self.text(x + 18, y + 21, title, 13, INK, "bold", "start")

    def box(self, x, y, w, h, title, lines=(), colour=GREY):
        for s, size in [(title, 14), *((t, 12) for t in lines)]:
            if len(s) * size * .55 > w - 8:
                raise SystemExit(f"{self.name}: text too wide for its box: {s!r}")
        self.parts.append(f"<rect x='{x}' y='{y}' width='{w}' height='{h}' rx='7' fill='#ffffff' stroke='{colour[1]}' "
                          "stroke-width='1.5'/>")
        top = y + (h - 16 * len(lines)) / 2 + 5
        self.text(x + w / 2, top, title, 14, INK, "bold")
        for i, s in enumerate(lines, 1):
            self.text(x + w / 2, top + 16 * i + 1, s)

    def arrow(self, *pts, label="", at=None, anchor="start", dashed=False):
        self.parts.append(f"<polyline points='{' '.join(f'{x},{y}' for x, y in pts)}' fill='none' stroke='{LINE}' "
                          f"stroke-width='1.6'{' stroke-dasharray=' + chr(39) + '5 4' + chr(39) if dashed else ''}/>")
        (px, py), (x, y) = pts[-2:]
        dx, dy = (x > px) - (x < px), (y > py) - (y < py)
        a, b = (x - 8 * dx - 5 * dy, y - 8 * dy - 5 * dx), (x - 8 * dx + 5 * dy, y - 8 * dy + 5 * dx)
        self.parts.append(f"<polygon points='{x},{y} {a[0]},{a[1]} {b[0]},{b[1]}' fill='{LINE}'/>")
        if label:
            self.text(*at, label, 11.5, MUTED, anchor=anchor)

    def save(self, name):
        (OUT / name).write_text("".join(self.parts) + "</svg>\n", encoding="utf-8")


def flow():
    s = Svg(1000, 992, "How TriageLens works: from a scan or a report to a decision")
    s.band(60, 20, 920, 108, "1  Inputs", GREY)
    s.box(80, 52, 430, 62, "Web applications", ["the local lab, and sites an administrator authorised"])
    s.box(530, 52, 205, 62, "Scanner reports", ["ZAP and Burp files"])
    s.box(755, 52, 205, 62, "Public references", ["OWASP, MITRE, NVD"])
    s.band(60, 164, 920, 108, "2  Guards", AMBER)
    s.box(80, 196, 430, 62, "Scan guard", ["allowed address? permission? pinned DNS, limits"], AMBER)
    s.box(530, 196, 205, 62, "Upload parser", ["size caps, unsafe XML refused"], AMBER)
    s.box(755, 196, 205, 62, "Pinned importers", ["screened and hashed"], AMBER)
    s.band(60, 308, 470, 108, "3  Scan engines", BLUE)
    s.box(76, 340, 136, 62, "OWASP ZAP", ["crawl and test"], BLUE)
    s.box(227, 340, 136, 62, "Own checks", ["headers, TLS"], BLUE)
    s.box(378, 340, 136, 62, "AI advisor", ["admin approves"], BLUE)
    s.band(60, 452, 920, 108, "4  Findings and knowledge", GREEN)
    s.box(80, 484, 655, 62, "Unified findings", ["one format, duplicates merged, 23 categories, each with its evidence"], GREEN)
    s.box(755, 484, 205, 62, "Knowledge base", ["876 records, frozen"], GREEN)
    s.band(60, 610, 920, 108, "5  AI analysis, on your own machine", VIOLET)
    for x, t, l in ((80, "Retrieval", "finds references"), (303, "Local AI model", "must quote the evidence"),
                    (527, "Evidence checker", "quotes and IDs must match"), (750, "Class rules", "fixed code, not AI wording")):
        s.box(x, 642, 190, 62, t, [l], VIOLET)
    s.band(60, 754, 920, 108, "6  Decision", AMBER)
    s.box(80, 786, 230, 62, "Automatic verifier", ["re-tests with one request"], AMBER)
    s.box(385, 786, 270, 62, "Final class", ["only a person or the verifier confirms"], AMBER)
    s.box(730, 786, 230, 62, "A person", ["decides, with a note"], AMBER)
    for i, (t, l) in enumerate((("Dashboard", "scans and issues"), ("Reports", "PDF, HTML, CSV..."), ("Compare scans", "uses step 4 directly"),
                                ("Accuracy", "OWASP Benchmark"), ("Research study", "frozen, read-only"))):
        s.box(60 + i * 186, 898, 176, 62, t, [l])
    for x in (295, 632, 857):
        s.arrow((x, 114), (x, 196))
    s.arrow((295, 258), (295, 308), label="scan", at=(303, 294))
    s.arrow((632, 258), (632, 484), label="imported findings", at=(640, 370))
    s.arrow((857, 258), (857, 484), label="records", at=(865, 370))
    s.arrow((295, 416), (295, 484), label="alerts and evidence", at=(303, 440))
    s.arrow((150, 546), (150, 610), label="evidence", at=(142, 590), anchor="end")
    s.arrow((857, 546), (857, 585), (220, 585), (220, 610), label="references", at=(540, 579))
    for a, b in ((270, 303), (493, 527), (717, 750)):
        s.arrow((a, 673), (b, 673))
    s.arrow((845, 704), (845, 736), (520, 736), (520, 786), label="suggestion: Likely, Potential, False Positive or Needs Manual Verification",
            at=(505, 740), anchor="end")
    s.arrow((80, 515), (32, 515), (32, 817), (80, 817))
    s.arrow((310, 817), (385, 817))
    s.arrow((730, 817), (655, 817))
    s.arrow((520, 848), (520, 880), (148, 880), (148, 898))
    s.arrow((520, 880), (334, 880), (334, 898))
    s.save("architecture-flow.svg")


def deployment():
    s = Svg(1000, 560, "Where each part runs")
    s.band(20, 130, 210, 130, "Windows PC", VIOLET)
    s.box(36, 164, 178, 78, "AI model server", ["llama-server on the GPU", "qwen3.5-9b, port 8080"], VIOLET)
    s.band(390, 20, 590, 430, "Kali Linux virtual machine", GREY)
    s.box(410, 54, 200, 62, "Your browser", ["http://127.0.0.1:8000"])
    s.box(690, 54, 270, 62, "triage command line", ["setup, health check, study tools"])
    s.box(410, 164, 200, 78, "Dashboard", ["Flask, this machine only"], BLUE)
    s.box(690, 164, 270, 78, "Local files", ["SQLite databases in data/", "secrets file, outside the project"], GREEN)
    s.band(410, 290, 550, 146, "Docker lab, reachable from this machine only", AMBER)
    s.box(426, 324, 170, 94, "ZAP scanner", ["port 8090", "needs its API key"], BLUE)
    for i, t in enumerate(("OWASP Juice Shop  :3000", "DVWA  :4280", "OWASP Benchmark  :8443")):
        s.box(710, 322 + i * 35, 234, 28, t, (), AMBER)
        s.arrow((596, 371), (655, 371), (655, 336 + i * 35), (710, 336 + i * 35))
    s.box(410, 486, 550, 54, "Authorised sites outside the lab", ["only addresses an administrator added, with written permission"], AMBER)
    s.arrow((510, 116), (510, 164))
    s.arrow((825, 116), (825, 164))
    s.arrow((610, 203), (690, 203))
    s.arrow((410, 203), (214, 203), label="private host-only", at=(310, 180), anchor="middle")
    s.text(310, 195, "network", 11.5)
    s.arrow((510, 242), (510, 290), label="starts scans", at=(518, 270))
    s.arrow((510, 418), (510, 486), label="only if in scope", at=(518, 468), dashed=True)
    s.save("architecture-deployment.svg")


def ai_analysis():
    s = Svg(1000, 366, "How one scan finding is analysed and decided")
    x = (20, 270, 520, 770)
    s.box(x[0], 24, 210, 78, "Scan finding", ["from scan_findings"], GREEN)
    s.box(x[1], 24, 210, 78, "Build evidence", ["E1 request, E2 response,", "E3 matched text"], GREEN)
    s.box(x[2], 24, 210, 78, "Retrieve knowledge", ["references K1..Kn"], GREEN)
    s.box(x[3], 24, 210, 78, "Local AI model", ["prompt rag-2.0 (frozen)", "analysis.py"], VIOLET)
    s.box(x[3], 144, 210, 78, "Evidence checker", ["IDs exist, quotes exact"], VIOLET)
    s.box(x[2], 144, 210, 78, "analysis.classify", ["class set by code"], VIOLET)
    s.box(x[1], 144, 210, 78, "finding_analyses", ["AI answer, never Confirmed", "(database constraint)"], VIOLET)
    s.box(x[0], 264, 210, 78, "Verifier or person", ["one pinned GET in scope,", "or a decision with a note"], AMBER)
    s.box(x[1], 264, 210, 78, "finding_verifications", ["who, when, note"], AMBER)
    s.box(x[2], 264, 210, 78, "levels.decide", ["final class: computed,", "never stored"], AMBER)
    s.box(x[3], 264, 210, 78, "Reports", ["summary and technical", "scanreport.py"])
    for i in range(3):
        s.arrow((x[i] + 210, 63), (x[i + 1], 63))
        s.arrow((x[i] + 210, 303), (x[i + 1], 303))
    s.arrow((875, 102), (875, 144))
    s.arrow((x[3], 183), (x[2] + 210, 183))
    s.arrow((x[2], 183), (x[1] + 210, 183))
    s.arrow((125, 102), (125, 264))
    s.arrow((375, 222), (375, 243), (625, 243), (625, 264))
    s.save("architecture-ai-analysis.svg")


def detection():
    s = Svg(1000, 366, "How detection accuracy is measured")
    x = (20, 270, 520, 770)
    s.box(x[0], 24, 210, 78, "OWASP Benchmark 1.2", ["pinned image"], AMBER)
    s.box(x[1], 24, 210, 78, "OWASP's own answers", ["expectedresults-1.2.csv"], GREEN)
    s.box(x[2], 24, 210, 78, "Stratified subset", ["200 items, sha256"], GREEN)
    s.box(x[3], 24, 210, 78, "Frozen ground truth", ["gt_sets, gt_items", "locked by triggers"], GREEN)
    s.box(x[3], 144, 210, 78, "Hash check", ["file = database = spec;", "a mismatch stops the run"], AMBER)
    s.box(x[3], 264, 210, 78, "Registered rules", ["prereg.Spec, written", "before the run"], AMBER)
    s.box(x[2], 144, 210, 78, "Detection run", ["ZAP active scan", "and built-in GET checks"], BLUE)
    s.box(x[1], 144, 210, 78, "eval_findings", ["everything reported"], GREEN)
    s.box(x[0], 144, 210, 78, "AI analysis", ["per category, endpoint", "and parameter"], VIOLET)
    s.box(x[0], 264, 210, 78, "match.score", ["ZAP, framework,", "framework with AI"], BLUE)
    s.box(x[1], 264, 210, 78, "Stored results", ["eval_runs, eval_results", "insert-only"], GREEN)
    s.box(x[2], 264, 210, 78, "Detection accuracy", ["metrics on the page;", "n/a when undefined"])
    for i in range(3):
        s.arrow((x[i] + 210, 63), (x[i + 1], 63))
        s.arrow((x[i + 1], 183), (x[i] + 210, 183))
    for i in range(2):
        s.arrow((x[i] + 210, 303), (x[i + 1], 303))
    s.arrow((875, 102), (875, 144))
    s.arrow((875, 264), (875, 222))
    s.arrow((100, 222), (100, 264))
    s.arrow((375, 222), (375, 243), (170, 243), (170, 264))
    s.save("architecture-detection.svg")


if __name__ == "__main__":
    for draw in (flow, deployment, ai_analysis, detection):
        draw()
    print(f"4 diagrams written to {OUT}")
