#!/usr/bin/env python3
"""Draw the diagrams in the README and docs.

    python3 docs/images/src/diagrams.py docs/images

Each one is drawn twice, for a light and a dark page, with system fonts only.
"""
import html
import pathlib
import sys

# GitHub picks the file for the theme that it's showing. A single file that asks the browser gets
# the system's theme, which may be the other one.
COLOURS = {
    "light": """
  .bg{fill:#eef2f6;stroke:#c4cdd6} .card{fill:#ffffff;stroke:#afb8c1} .box{fill:#f3f6f9;stroke:#d0d7de} .hi{fill:#d3ecff;stroke:#2f81d6}
  .t{fill:#1f2328} .m{fill:#4a535d} .ln{stroke:#6e7781;fill:none} .ah{fill:#6e7781}
  .ok{fill:#116329} .warn{fill:#7d4e00} .bad{fill:#b3141f} .acc{fill:#0757ba} .neu{fill:#4a535d}
  .okb{fill:#c5f2d0} .warnb{fill:#ffeba3} .badb{fill:#ffd5d2} .neub{fill:#e0e6ec} .accb{fill:#ffffff}""",
    "dark": """
  .bg{fill:#151b23;stroke:#3d444d} .card{fill:#232a33;stroke:#4b545f} .box{fill:#171d25;stroke:#3d444d} .hi{fill:#123a66;stroke:#4493f8}
  .t{fill:#f0f6fc} .m{fill:#b1bac4} .ln{stroke:#8b949e;fill:none} .ah{fill:#8b949e}
  .ok{fill:#56d364} .warn{fill:#e3b341} .bad{fill:#ff8e86} .acc{fill:#79c0ff} .neu{fill:#b1bac4}
  .okb{fill:#16381f} .warnb{fill:#3d2e0a} .badb{fill:#4a1c1f} .neub{fill:#343d48} .accb{fill:#0b2748}""",
}
STYLE = """
  text{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans",Helvetica,Arial,sans-serif;font-size:14px}
  .mono{font-family:ui-monospace,"SF Mono","Cascadia Mono",Menlo,Consolas,"DejaVu Sans Mono",monospace;font-size:13px}
  .h{font-weight:600} .s{font-size:12.5px} .xl{font-size:16px;font-weight:600}
"""


class SVG:
    def __init__(self, w, h, title, heading="", key=()):
        self.w, self.h, self.title, self.o = w, h, title, []
        self.heading, self.key = heading, key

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

    def frame(self):
        """Put the heading above the drawing and the key, pairs of colour and meaning, below it."""
        drawing, top = self.o, 34 if self.heading else 0
        self.o = []
        if self.heading:
            self.text(24, 36, self.heading, "t xl")
        self.o += [f'<g transform="translate(0 {top})">', *drawing, "</g>"]
        self.h += top
        x = 24
        for cls, meaning in self.key:
            self.rect(x, self.h + 1, 14, 14, cls, 4)
            self.text(x + 22, self.h + 12.5, meaning, "m s")
            x += 22 + 6.6 * len(meaning) + 26
        self.h += 34 if self.key else 0

    def write(self, folder, name):
        if self.heading or self.key:
            self.frame()
        title = html.escape(self.title)
        for theme, colours in COLOURS.items():
            head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" '
                    f'viewBox="0 0 {self.w} {self.h}" role="img" aria-label="{title}">'
                    f"<title>{title}</title><style>{colours}{STYLE}</style>"
                    f'<rect class="bg" x="0.5" y="0.5" width="{self.w - 1}" height="{self.h - 1}" rx="10"/>')
            path = folder / f"{name}-{theme}.svg"
            path.write_text(head + "\n" + "\n".join(self.o) + "\n</svg>\n", encoding="utf-8")


def how_it_works():
    s = SVG(880, 178, "Six steps: collect what you run, match new CVEs by name, investigate, assess, "
                      "check the answer, tell you",
            "How smm reaches a verdict", (("card", "ordinary code"), ("hi", "uses Claude")))
    steps = (("Collect", "what you run", "", "code"), ("Match", "new CVEs to what", "you run, by name", "code"),
             ("Investigate", "exploits, fixes,", "conditions", "code + Claude"), ("Assess", "from evidence,", "with no tools", "Claude"),
             ("Check", "every claim has", "a real quote", "code"), ("Tell", "in the terminal", "or Slack", "code"))
    for i, (name, a, b, who) in enumerate(steps):
        x = 24 + i * 142
        claude = "Claude" in who
        s.rect(x, 24, 122, 130, "hi" if claude else "card")
        s.text(x + 61, 51, name, "t xl", "middle")
        s.text(x + 61, 76, a, "m s", "middle")
        s.text(x + 61, 93, b, "m s", "middle")
        w = 108 if "+" in who else 66
        s.pill(x + 61 - w / 2, 114, w, who, "acc" if claude else "neu", 24)
        if i:
            s.arrow((x - 20, 89), (x, 89))
    return s


def architecture():
    s = SVG(880, 412, "Collectors report facts to the server. The investigator builds case files from public sources. "
                      "The assessor compares the two. The server alerts Slack and answers the CLI",
            "How the parts of smm fit together", (("card", "ordinary code and other services"), ("hi", "uses Claude")))
    s.rect(24, 24, 226, 268)
    s.text(40, 54, "Collectors", "t xl")
    s.text(40, 75, "report what you run", "m s")
    for i, (kind, what) in enumerate((("Servers and VMs", "packages, kernel, modules"),
                                      ("Clusters", "images, what's public"), ("Cluster nodes", "kernel, modules, CPU"))):
        y = 94 + i * 62
        s.rect(40, y, 194, 52, "box", 6)
        s.text(52, y + 21, kind, "t h")
        s.text(52, y + 40, what, "m s")
    s.rect(24, 324, 226, 64)
    s.text(40, 351, "Package lists", "t h")
    s.text(40, 371, "for systems with no collector", "m s")

    s.arrow((250, 112), (322, 112))
    s.text(286, 102, "facts", "m s", "middle")
    s.arrow((322, 192), (250, 192))
    s.text(286, 182, "check this", "m s", "middle")
    s.arrow((250, 356), (286, 356), (286, 262), (322, 262))

    s.rect(322, 24, 226, 268)
    s.text(338, 54, "Server", "t xl")
    s.text(338, 75, "connects everything", "m s")
    for i, (kind, what) in enumerate((("Matches", "new CVEs to what you run"), ("Checks", "what Claude says"),
                                      ("Alerts", "when you need to act"))):
        y = 94 + i * 62
        s.rect(338, y, 194, 52, "box", 6)
        s.text(350, y + 21, kind, "t h")
        s.text(350, y + 40, what, "m s")

    s.rect(322, 324, 226, 64, "hi")
    s.text(435, 351, "Assessor", "t h", "middle")
    s.text(435, 371, "Claude, gives the verdict", "m s", "middle")
    s.arrow((417, 292), (417, 324))
    s.arrow((453, 324), (453, 292))

    s.rect(632, 24, 224, 80, "hi")
    s.text(744, 56, "Investigator", "t h", "middle")
    s.text(744, 77, "code and Claude", "m s", "middle")
    s.arrow((548, 52), (632, 52))
    s.text(590, 43, "CVE", "m s", "middle")
    s.arrow((632, 84), (548, 84))
    s.text(590, 101, "case file", "m s", "middle")
    s.rect(632, 136, 224, 56)
    s.text(744, 160, "Public sources", "t h", "middle")
    s.text(744, 179, "vendors, CISA, GitHub, research", "m s", "middle")
    s.arrow((744, 136), (744, 104))

    for y, name, what in ((226, "Slack", "only when you need to act"), (324, "CLI on your machine", "shows why. Works alone too")):
        s.rect(632, y, 224, 64)
        s.text(744, y + 27, name, "t h", "middle")
        s.text(744, y + 47, what, "m s", "middle")
    s.arrow((548, 258), (632, 258))
    s.line((548, 278), (590, 278), (590, 356))
    s.arrow((590, 356), (632, 356))
    s.arrow((590, 300), (590, 278), (548, 278))
    return s


def claude_call():
    s = SVG(880, 270, "Evidence goes to the assessor: Claude, with no tools. Code checks the quotes in its answer. "
                      "The verdict is affected, not affected or inconclusive",
            "How Claude's answers are checked", (("card", "ordinary code and data"), ("hi", "uses Claude")))
    s.rect(24, 24, 214, 222)
    s.text(40, 52, "Evidence", "t xl")
    for i, e in enumerate(("CVE record", "vendor's advisory", "installed version", "settings", "who can reach it")):
        s.text(40, 85 + i * 32, f"E{i + 1}", "acc mono")
        s.text(72, 85 + i * 32, e)
    s.arrow((238, 135), (274, 135))

    s.rect(274, 60, 176, 150, "hi")
    s.text(362, 92, "Assessor", "t xl", "middle")
    for i, l in enumerate(("Claude, with no tools,", "answers four questions,", "with a quote for each")):
        s.text(362, 124 + i * 22, l, "m s", "middle")
    s.arrow((450, 135), (486, 135))

    s.rect(486, 60, 176, 150)
    s.text(574, 92, "Code checks", "t xl", "middle")
    for i, l in enumerate(("is the quote real?", "right kind of evidence?", "trusted source?")):
        s.text(574, 124 + i * 22, l, "m s", "middle")

    s.line((662, 135), (684, 135))
    s.line((684, 69), (684, 201))
    for y, label, tone in ((54, "affected", "bad"), (120, "not affected", "ok"), (186, "inconclusive", "warn")):
        s.arrow((684, y + 15), (706, y + 15))
        s.pill(706, y, 150, label, tone, 30)
    s.text(781, 234, "also if a check fails", "m s", "middle")
    return s


def walkthrough():
    s = SVG(880, 606, "Timeline of the example. Overnight the vulnerability is published at 02:10 and matched, researched and "
                      "assessed from 03:00, with an alert sent at 03:02. Later that morning the wiki is checked at 07:30 "
                      "and the shop is upgraded at 08:15. Two days later attacks begin but nothing is affected any more",
            "QuicSand from publication to fix",
            (("bad", "outside event"), ("neu", "smm, using code"), ("acc", "smm, using Claude"), ("ok", "you")))
    groups = (("Overnight", "found, assessed and reported in 52 minutes", (
                  ("02:10", "Vulnerability published", "QuicSand is made public, with the number CVE-2099-10432", "bad"),
                  ("03:00", "Match found", "Three of the four systems run nginx: shop, wiki and monitor", "neu"),
                  ("03:00", "Case file built", "It only affects nginx with HTTP/3 enabled. An exploit is claimed", "acc"),
                  ("03:01", "Monitor ruled out", "Debian's version of nginx already has the fix", "neu"),
                  ("03:01", "HTTP/3 setting checked", "It's enabled on the shop but the wiki's setting can't be read", "neu"),
                  ("03:02", "Shop and wiki assessed", "The shop is affected. There isn't enough evidence for the wiki", "acc"),
                  ("03:02", "Alert sent", "One urgent Slack message covers both systems", "neu"))),
              ("Later that morning", "the alert is dealt with", (
                  ("07:30", "Wiki checked", "HTTP/3 turns out to be off, so the wiki isn't affected", "ok"),
                  ("08:15", "Shop upgraded", "It now runs nginx 1.30.2, which has the fix", "ok"))),
              ("Two days later", "the vulnerability is used in real attacks", (
                  ("", "Attacks confirmed", "No alert is sent because nothing is affected any more", "bad"),)))
    y = 18
    for name, about, rows in groups:
        height = 46 + 36 * len(rows)
        s.rect(16, y, 848, height)
        s.text(32, y + 27, name, "t h")
        s.text(330, y + 27, about, "m s")
        first = y + 56
        if len(rows) > 1:
            s.line((100, first), (100, first + 36 * (len(rows) - 1)))
        for i, (time, title, what, tone) in enumerate(rows):
            at = first + 36 * i
            s.text(80, at + 5, time, "m mono", "end")
            s.o.append(f'<circle class="{tone}" cx="100" cy="{at}" r="6"/>')
            s.text(122, at + 5, title, "t h")
            s.text(330, at + 5, what, "m")
        y += height + 12
    s.h = y + 4
    return s


def explain():
    s = SVG(880, 360, "smm explain CVE-2026-109618: the shop is affected and urgent, with the fix. The blog is inconclusive, as its PHP "
                      "version isn't known. The monitor doesn't have PHP. It offers to look inside the blog's image",
            "Checking one vulnerability on three systems")
    s.rect(16, 18, 848, 326)
    s.text(36, 50, "$", "m mono")
    s.text(54, 50, "smm explain CVE-2026-109618", "t mono h")
    s.text(36, 82, "CVE-2026-109618: RCE via OOM corruption", "t mono h")
    s.text(36, 102, "Published 2026-10-21. Exploit confirmed", "t mono")
    y = 138
    for glyph, target, verdict, tone, lines in (
            ("✗", "shop", "affected, urgent", "bad", ("PHP 7.3.33-34 is installed. The fix is in 7.3.33-35.",
                                                      "Fix: upgrade php7.3-fpm to 7.3.33-35, then rebuild the image.")),
            ("?", "blog", "inconclusive", "warn", ("Its Dockerfile doesn't say which PHP version gets installed.",)),
            ("✓", "monitor", "not installed", "ok", ())):
        s.text(36, y, glyph, f"{tone} mono h")
        s.text(60, y, target, "t mono")
        s.text(80 + 8.2 * len(target), y, verdict, f"{tone} mono h")
        for text in lines:
            y += 20
            s.text(60, y, text, "m mono")
        y += 26
    s.text(36, y + 10, "Checked 3 of 3 systems", "m mono")
    s.text(36, y + 46, "Which image is built from blog? smm can look inside it. [name:tag or Enter to skip]", "acc mono")
    return s


def triage():
    s = SVG(880, 206, "By hand, each vulnerability means reading the advisory, finding where it runs, checking versions "
                      "and settings, deciding, then fixing. With smm the first four are automated",
            "Dealing with a new vulnerability", (("card", "done by you"), ("hi", "done by smm")))
    s.text(24, 66, "By hand", "t h")
    s.text(24, 84, "for each one", "m s")
    s.text(24, 150, "With smm", "t h")
    s.text(24, 168, "for each one", "m s")
    for i, (name, what) in enumerate((("Read", "the advisory"), ("Find", "where it runs"), ("Check", "version, settings"),
                                      ("Decide", "is it exposed?"), ("Fix", "patch or mitigate"))):
        x = 130 + i * 149
        s.rect(x, 38, 130, 56)
        s.text(x + 65, 62, name, "t h", "middle")
        s.text(x + 65, 81, what, "m s", "middle")
        if i:
            s.arrow((x - 19, 66), (x, 66))
    s.rect(130, 122, 577, 56, "hi")
    s.text(418.5, 146, "Automated", "t h", "middle")
    s.text(418.5, 165, "a verdict for every system, with the evidence and the fix", "m s", "middle")
    s.arrow((707, 150), (726, 150))
    s.rect(726, 122, 130, 56)
    s.text(791, 146, "Fix", "t h", "middle")
    s.text(791, 165, "patch or mitigate", "m s", "middle")
    return s


def workflows():
    s = SVG(880, 436, "Five workflows: a daily check with smm check and smm status, confirming a fix with smm explain, "
                      "hiding something with no fix yet with smm mute, looking up one CVE with smm explain "
                      "and a server that checks every hour and sends Slack alerts, read with smm status -p server",
            "Ways to use smm", (("hi", "a command you run"), ("card", "what happens or what you do")))
    lanes = (("Daily check", "every morning", (("smm check", "finds what's new"), ("smm status", "what needs you"),
                                               ("smm explain CVE", "shows the evidence"), ("Fix", "patch or mitigate"))),
             ("After a fix", "confirm it worked", (("Fix", "patch or mitigate"), ("smm explain CVE", "confirms the fix"),
                                                   ("smm check", "updates the list"), ("smm status", "it's gone"))),
             ("No fix yet", "hide it for now", (("smm status", "no fix available"), ("Lower the risk", "if you can"),
                                                ("smm mute CVE", "hides it"), ("It comes back", "when there's a fix"))),
             ("One CVE", "from the news", (("smm explain CVE", "any published CVE"), ("Inconclusive?", "smm offers to look"),
                                           ("Verdict", "evidence and fix"), ("Fix", "patch or mitigate"))),
             ("With a server", "every hour", (("Collector", "reports a machine"), ("Server", "checks every hour"),
                                              ("Slack alert", "urgent, or each morning"), ("smm status", "with -p server"))))
    for r, (name, where, steps) in enumerate(lanes):
        y = 24 + r * 80
        s.text(24, y + 31, name, "t h")
        s.text(24, y + 50, where, "m s")
        for i, (title, what) in enumerate(steps):
            x = 150 + i * 181
            cmd = title.startswith("smm")
            s.rect(x, y, 163, 68, "hi" if cmd else "card")
            s.text(x + 81.5, y + 31, title, "t mono h" if cmd else "t h", "middle")
            s.text(x + 81.5, y + 50, what, "m s", "middle")
            if i:
                s.arrow((x - 18, y + 34), (x, y + 34))
    return s


if __name__ == "__main__":
    out = pathlib.Path(sys.argv[1])
    for name, draw in (("architecture", architecture), ("how-it-works", how_it_works), ("claude-call", claude_call),
                       ("walkthrough", walkthrough), ("explain", explain), ("triage", triage), ("workflows", workflows)):
        draw().write(out, name)
