#!/usr/bin/env python3
"""Draws the charts of docs/comparison.md, one SVG for light and one for dark.

Use the comparison report for accuracy and throughput, and the Loghub run
for public line counts. Regenerate with python3 docs/img/charts.py.
"""
import pathlib

# Secrets hidden in the other projects' tests (%), lines changed of 32,000 in
# public logs, harmless test cases changed (%).
ACCURACY = [
    ("redact", 91, 0, 2.1),
    ("PII-Shield", 89, 12833, 45),
    ("flare-redact", 59, 57, 10),
    ("Gitleaks", 41, 0, 1.0),
    ("portcullis", 31, 238, 2.6),
    ("detect-secrets", 28, 1, 6.2),
    ("betterleaks", 27, 0, 0.7),
    ("mask-go", 23, 0, 1.2),
    ("goredact", 17, 5, 1.4),
]
LINES = 32000

# MiB of logs per second, in pieces of 64 KiB.
SPEED = [
    ("redact", 906),
    ("goredact", 335),
    ("mask-go", 91.4),
    ("PII-Shield", 20.2),
    ("portcullis", 9.1),
    ("betterleaks", 3.71),
    ("Gitleaks", 1.46),
    ("detect-secrets", 0.378),
    ("flare-redact", 0.211),
]

THEMES = {
    "light": dict(ink="#191919", dim="#59636e", track="#eef0f2", bar="#9aa2ab", accent="#257de0"),
    "dark": dict(ink="#efefef", dim="#9198a1", track="#1f252d", bar="#69717b", accent="#338ced"),
}
ROW, BAR, NAME, GAP = 30, 14, 116, 34


def percent(n, of):
    p = 100 * n / of
    return "0" if n == 0 else "<0.1%" if p < 0.1 else f"{p:.1f}%" if p < 10 else f"{p:.0f}%"


def text(x, y, s, color, weight=400, size=14):
    s = s.replace("<", "&lt;")
    return f'<text x="{x:.1f}" y="{y:.1f}" fill="{color}" font-size="{size}" font-weight="{weight}">{s}</text>'


def bar(x, y, width, share, color, track):
    """A bar on a track of the full width, square at its start, round at its end."""
    out = f'<rect x="{x:.1f}" y="{y}" width="{width:.1f}" height="{BAR}" fill="{track}"/>' if track else ""
    w = width * share
    if not w:
        return out
    w = max(w, 1.5)
    r = min(4, w / 2)
    return out + (f'<path d="M{x:.1f} {y}h{w - r:.1f}q{r} 0 {r} {r}v{BAR - 2 * r}q0 {r} -{r} {r}h-{w - r:.1f}z" fill="{color}"/>')


def chart(title, names, panels, theme, width=860):
    """panels: (heading, note, shares from 0 to 1, labels, with a track or not)"""
    c, top = THEMES[theme], 52
    each = (width - NAME - GAP * (len(panels) - 1)) / len(panels)
    height = top + ROW * len(names) + 4
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
           f'font-family="-apple-system,BlinkMacSystemFont,\'Segoe UI\',\'Noto Sans\',Helvetica,Arial,sans-serif"><title>{title}</title>']
    for i, name in enumerate(names):
        y = top + i * ROW
        out.append(text(0, y + 12, name, c["ink"], 700 if name == "redact" else 400))
    for p, (heading, note, shares, labels, track) in enumerate(panels):
        x = NAME + p * (each + GAP)
        out.append(text(x, 14, heading, c["ink"], 600))
        out.append(text(x, 33, note, c["dim"], size=13))
        for i, (name, share, label) in enumerate(zip(names, shares, labels)):
            y, me = top + i * ROW, name == "redact"
            full = each - (62 if track else 92)
            out.append(bar(x, y, full, share, c["accent"] if me else c["bar"], c["track"] if track else None))
            at = x + full + 8 if track else x + max(full * share, 1.5) + 8
            out.append(text(at, y + 12, label, c["ink"], 700 if me else 400))
    return "\n".join(out + ["</svg>", ""])


def main():
    here = pathlib.Path(__file__).parent
    names = [a[0] for a in ACCURACY]
    for theme in THEMES:
        (here / f"accuracy-{theme}.svg").write_text(chart("Secrets hidden and harmless text changed, by tool", names, [
            ("Secrets hidden", "more is better", [a[1] / 100 for a in ACCURACY], [f"{a[1]}%" for a in ACCURACY], True),
            ("Public log lines changed", "false positives, less is better", [a[2] / LINES for a in ACCURACY], [percent(a[2], LINES) for a in ACCURACY], True),
            ("Harmless test cases changed", "false positives, less is better", [a[3] / 100 for a in ACCURACY], [f"{a[3]}%" for a in ACCURACY], True),
        ], theme), encoding="utf-8")
        fastest = SPEED[0][1]
        (here / f"speed-{theme}.svg").write_text(chart("Logs per second, by tool", [s[0] for s in SPEED], [
            ("Logs per second on one core", "more is better", [s[1] / fastest for s in SPEED], [f"{s[1]} MiB/s" for s in SPEED], False),
        ], theme), encoding="utf-8")


if __name__ == "__main__":
    main()
