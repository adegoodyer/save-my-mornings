#!/usr/bin/env python3
"""Draw the diagrams in the README and docs.

    python3 docs/images/src/diagrams.py docs/images

They follow the reader's light or dark theme and use system fonts only.
"""
import html
import pathlib
import sys

STYLE = """
  .bg{fill:#ffffff;stroke:#d0d7de} .card{fill:#f6f8fa;stroke:#d0d7de} .box{fill:#ffffff;stroke:#d0d7de} .hi{fill:#ddf4ff;stroke:#54aeff}
  .t{fill:#1f2328} .m{fill:#59636e} .ln{stroke:#8c959f;fill:none} .ah{fill:#8c959f}
  .ok{fill:#1a7f37} .warn{fill:#9a6700} .bad{fill:#cf222e} .acc{fill:#0969da} .neu{fill:#59636e}
  .okb{fill:#dafbe1} .warnb{fill:#fff8c5} .badb{fill:#ffebe9} .neub{fill:#eaeef2} .accb{fill:#ddf4ff}
  @media (prefers-color-scheme: dark){
    .bg{fill:#0d1117;stroke:#30363d} .card{fill:#161b22;stroke:#30363d} .box{fill:#0d1117;stroke:#30363d} .hi{fill:#0c2d4b;stroke:#1f6feb}
    .t{fill:#e6edf3} .m{fill:#9198a1} .ln{stroke:#6e7681} .ah{fill:#6e7681}
    .ok{fill:#3fb950} .warn{fill:#d29922} .bad{fill:#ff7b72} .acc{fill:#58a6ff} .neu{fill:#9198a1}
    .okb{fill:#12261e} .warnb{fill:#2b2111} .badb{fill:#2d1517} .neub{fill:#21262d} .accb{fill:#0c2d4b}
  }
  text{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans",Helvetica,Arial,sans-serif;font-size:14px}
  .mono{font-family:ui-monospace,"SF Mono","Cascadia Mono",Menlo,Consolas,"DejaVu Sans Mono",monospace;font-size:13px}
  .h{font-weight:600} .s{font-size:12.5px} .xl{font-size:16px;font-weight:600}
"""


class SVG:
    def __init__(self, w, h, title):
        self.w, self.h, self.title, self.o = w, h, title, []

    def rect(self, x, y, w, h, cls="card", r=8):
        self.o.append(f'<rect class="{cls}" x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}"/>')

    def text(self, x, y, s, cls="t", anchor="start"):
        self.o.append(f'<text class="{cls}" x="{x}" y="{y}" text-anchor="{anchor}">{html.escape(s)}</text>')

    def line(self, *pts):
        d = "M" + " L".join(f"{x} {y}" for x, y in pts)
        self.o.append(f'<path class="ln" d="{d}" stroke-width="1.5"/>')

    def arrow(self, *pts):
        self.line(*pts)
        (x1, y1), (x2, y2) = pts[-2], pts[-1]
        if x1 == x2:
            s = 1 if y2 > y1 else -1
            tri = f"{x2},{y2} {x2 - 5},{y2 - 8 * s} {x2 + 5},{y2 - 8 * s}"
        else:
            s = 1 if x2 > x1 else -1
            tri = f"{x2},{y2} {x2 - 8 * s},{y2 - 5} {x2 - 8 * s},{y2 + 5}"
        self.o.append(f'<polygon class="ah" points="{tri}"/>')

    def pill(self, x, y, w, label, tone, h=26):
        self.rect(x, y, w, h, tone + "b", h // 2)
        self.text(x + w / 2, y + h / 2 + 4.5, label, f"{tone} h s", "middle")

    def write(self, path):
        title = html.escape(self.title)
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" '
                f'viewBox="0 0 {self.w} {self.h}" role="img" aria-label="{title}">'
                f"<title>{title}</title><style>{STYLE}</style>"
                f'<rect class="bg" x="0.5" y="0.5" width="{self.w - 1}" height="{self.h - 1}" rx="10"/>')
        path.write_text(head + "\n" + "\n".join(self.o) + "\n</svg>\n", encoding="utf-8")


def how_it_works():
    s = SVG(880, 372, "smm scan records what you run; smm watch matches new exploits against it, "
                      "asks Claude, checks the answer and tells you only when you need to act")
    s.rect(24, 24, 220, 324)
    s.text(40, 54, "smm scan", "t xl")
    s.text(40, 75, "where you have access", "m s")
    for i, (kind, what) in enumerate((("Repos", "lockfiles, Dockerfiles"), ("Images", "installed packages"),
                                      ("Linux hosts", "kernel, modules"), ("Clusters", "images, what's public"))):
        y = 94 + i * 61
        s.rect(40, y, 188, 51, "box", 6)
        s.text(52, y + 21, kind, "t h")
        s.text(52, y + 39, what, "m s")

    s.arrow((244, 173), (304, 173))
    s.text(274, 163, "inventory", "m s", "middle")

    s.rect(304, 24, 552, 324)
    s.text(320, 54, "smm watch", "t xl")
    s.text(320, 75, "every hour, with no access to your systems", "m s")
    steps = (("Sources", "new CVEs,", "exploits, fixes", "code"), ("Match", "drop what you", "don't run", "code"),
             ("Judge", "from evidence,", "with no tools", "Claude"), ("Check", "every claim has", "a real quote", "code"))
    for i, (name, a, b, who) in enumerate(steps):
        x = 320 + i * 135
        claude = who == "Claude"
        s.rect(x, 110, 115, 126, "hi" if claude else "box", 6)
        s.text(x + 57.5, 135, name, "t h", "middle")
        s.text(x + 57.5, 158, a, "m s", "middle")
        s.text(x + 57.5, 175, b, "m s", "middle")
        s.pill(x + 25, 196, 65, who, "acc" if claude else "neu", 24)
        if i:
            s.arrow((x - 20, 173), (x, 173))
    s.line((782.5, 236), (782.5, 254), (447.5, 254))
    s.arrow((447.5, 254), (447.5, 276))
    s.arrow((717.5, 254), (717.5, 276))
    for x, name, what in ((320, "Slack", "only when you need to act"),
                          (590, "smm report", "everything, with the evidence")):
        s.rect(x, 276, 250, 56, "box", 6)
        s.text(x + 125, 299, name, "t h", "middle")
        s.text(x + 125, 318, what, "m s", "middle")
    return s


def claude_call():
    s = SVG(880, 270, "Evidence goes to Claude, which has no tools. Code checks the quotes in its answer, "
                      "and the verdict is affected, not affected or unknown")
    s.rect(24, 24, 214, 222)
    s.text(40, 52, "Evidence", "t xl")
    for i, e in enumerate(("advisory", "exploit status", "installed version", "config", "who can reach it")):
        s.text(40, 85 + i * 32, f"E{i + 1}", "acc mono")
        s.text(72, 85 + i * 32, e)
    s.arrow((238, 135), (274, 135))

    s.rect(274, 60, 176, 150, "hi")
    s.text(362, 92, "Claude", "t xl", "middle")
    for i, l in enumerate(("no shell, files or web", "answers four questions,", "with a quote for each")):
        s.text(362, 124 + i * 22, l, "m s", "middle")
    s.arrow((450, 135), (486, 135))

    s.rect(486, 60, 176, 150)
    s.text(574, 92, "Code checks", "t xl", "middle")
    for i, l in enumerate(("is the quote real?", "right kind of evidence?", "trusted source?")):
        s.text(574, 124 + i * 22, l, "m s", "middle")

    s.line((662, 135), (684, 135))
    s.line((684, 69), (684, 201))
    for y, label, tone in ((54, "affected", "bad"), (120, "not affected", "ok"), (186, "unknown", "warn")):
        s.arrow((684, y + 15), (706, y + 15))
        s.pill(706, y, 150, label, tone, 30)
    s.text(781, 234, "also if a check fails", "m s", "middle")
    return s


def walkthrough():
    s = SVG(880, 452, "Timeline: an nginx exploit is announced at 02:10, found at 03:00, judged and checked by 03:02, "
                      "one Slack message is sent, you settle and fix it in the morning, and nothing more is sent when attacks begin")
    rows = (("02:10", "Announced", "QuicSand: remote code execution in nginx's HTTP/3", "internet", "bad"),
            ("03:00", "Found", "9 new CVEs: 8 dropped, the nginx one kept", "code", "neu"),
            ("03:01", "Judged", "the shop, the wiki and the monitoring server", "Claude", "acc"),
            ("03:01", "Checked", "the wiki becomes \"unknown\": a blog can't prove it's safe", "code", "neu"),
            ("03:02", "One Slack message", "shop affected, wiki unknown", "code", "neu"),
            ("07:30", "Settled", "you ask in chat: the wiki has HTTP/3 off", "you + Claude", "acc"),
            ("08:15", "Fixed", "the shop runs nginx 1.30.2, confirmed by smm verify", "you", "ok"),
            ("2 days on", "Attacks begin", "nothing is at risk, so no alert", "code", "neu"))
    s.rect(16, 16, 848, 262, "card")
    s.text(848, 40, "you're asleep", "m s", "end")
    s.line((118, 54), (118, 418))
    for i, (time, title, what, who, tone) in enumerate(rows):
        y = 54 + i * 50 + (14 if i > 4 else 0)
        s.text(100, y + 5, time, "m mono", "end")
        s.o.append(f'<circle class="{tone}" cx="118" cy="{y}" r="6"/>')
        s.text(142, y + 5, title, "t h")
        s.text(298, y + 5, what, "m")
        if i:
            s.pill(748, y - 12, 100, who, tone, 24)
    return s


def explain():
    s = SVG(880, 280, "smm explain CVE-2026-109618: an image is affected, a repo is unknown, a host is not affected, "
                      "and a command is shown that would settle the unknown one")
    s.text(28, 40, "$", "m mono")
    s.text(46, 40, "smm explain CVE-2026-109618", "t mono h")
    s.text(28, 70, "PHP2Shell - remote code execution in PHP. Public exploit, used in attacks", "t mono")
    for x, h in ((58, "TARGET"), (218, "VERDICT"), (358, "WHY")):
        s.text(x, 106, h, "m mono")
    for i, (glyph, target, verdict, why, tone) in enumerate((
            ("✗", "acme/shop:2.4", "affected", "php7.3-fpm 7.3.33-34 installed, fixed in 7.3.33-35", "bad"),
            ("?", "~/work/shop", "unknown", "the Dockerfile doesn't pin a PHP version", "warn"),
            ("✓", "monitor", "not affected", "PHP isn't installed", "ok"))):
        y = 132 + i * 26
        s.text(28, y, glyph, f"{tone} mono h")
        s.text(58, y, target, "t mono")
        s.text(218, y, verdict, f"{tone} mono h")
        s.text(358, y, why, "t mono")
    s.text(28, 224, "To settle ~/work/shop, run this in the built image and pass the output to smm settle:", "m mono")
    s.text(46, 254, "dpkg-query -W php7.3-fpm", "acc mono")
    return s


if __name__ == "__main__":
    out = pathlib.Path(sys.argv[1])
    for name, draw in (("how-it-works", how_it_works), ("claude-call", claude_call),
                       ("walkthrough", walkthrough), ("explain", explain)):
        draw().write(out / f"{name}.svg")
