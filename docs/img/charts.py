#!/usr/bin/env python3
"""Build charts and a summary alongside a complete make comparison-report run."""
import json
import os
import pathlib
import sys

LINES = 32000
TOOLS = ["redact", "pii-shield", "betterleaks", "flare-redact", "goredact",
         "mask-go", "portcullis", "detect-secrets", "gitleaks"]
PROFILES = {"goredact": "goredact-deep", "flare-redact": "flare-redact-mask"}
LABELS = {"pii-shield": "PII-Shield", "gitleaks": "Gitleaks"}


def measurements(results, logs):
    sets = {s["name"]: s for s in results["sets"]}
    expected = set(TOOLS) - {"redact", "gitleaks", "detect-secrets"}
    if (set(sets) != expected | {"ours"} or results.get("skippedTools")
            or any(s["skipped"] or not s["imported"] for s in sets.values())):
        raise ValueError("comparison skipped tools or suites")
    speed = {row["tool"]: row for row in results["speed"]}
    rows = []
    for tool in TOOLS:
        profile = PROFILES.get(tool, tool)
        tests = [next(r for r in sets[name]["textRows"] if r["tool"] == profile)
                 for name in expected - {tool}]
        log, bench = logs[profile], speed[tool]
        if (log["lines"] != LINES or log["errors"] or bench["errors"]
                or bench["chunkMBPerSec"] <= 0
                or any(r["errors"] or r["notGraded"] for r in tests)):
            raise ValueError(f"incomplete results for {tool}")
        hidden, total, changed, plain = (sum(r[k] for r in tests)
                                        for k in ("hidden", "secrets", "changedPlain", "plainCases"))
        rows.append((LABELS.get(tool, tool), hidden, total, log["changed"], changed, plain,
                     bench["chunkMBPerSec"]))
    return sorted(rows, key=lambda r: r[1] / r[2], reverse=True)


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
    here = pathlib.Path(sys.argv[1])
    results = json.loads((here / "results.json").read_text())
    rows = measurements(results, json.loads((here / "logs.json").read_text()))
    machine = results["machine"]
    origin = "CI runner" if os.environ.get("GITHUB_ACTIONS") else "local run"
    where = f'{origin}, {machine["goos"]}/{machine["goarch"]}, {machine["goVersion"]}'
    summary = [
        f'## Comparison for `{results["commit"]}`', "",
        f"Throughput measured on this {where}. Compare speeds within this run only.", "",
        "| Tool | Secrets hidden | Public lines changed | Harmless examples changed | MiB/s |",
        "|---|---:|---:|---:|---:|",
    ]
    for name, hidden, total, lines, changed, plain, rate in rows:
        summary.append(f"| {name} | {hidden:,}/{total:,} ({hidden/total:.2%}) | {lines:,}/{LINES:,} "
                       f"| {changed:,}/{plain:,} ({changed/plain:.2%}) | {rate:.3g} |")
    summary += ["", "Excludes our suite and each tool’s own tests. Accuracy uses goredact deep "
                "and flare-redact fixed mask. Speed uses balanced and default respectively. "
                "Loghub lines have no ground-truth labels."]
    (here / "SUMMARY.md").write_text("\n".join(summary) + "\n")
    accuracy = [(name, h / t, lines, c / p) for name, h, t, lines, c, p, _ in rows]
    speed = sorted([(row[0], row[-1]) for row in rows], key=lambda r: r[1], reverse=True)
    names = [a[0] for a in accuracy]
    for theme in THEMES:
        (here / f"accuracy-{theme}.svg").write_text(chart("Secrets hidden and harmless text changed, by tool", names, [
            ("Secrets hidden", "more is better", [a[1] for a in accuracy], [percent(a[1], 1) for a in accuracy], True),
            ("Public log lines changed", "fewer is better", [a[2] / LINES for a in accuracy], [percent(a[2], LINES) for a in accuracy], True),
            ("Harmless examples changed", "fewer is better", [a[3] for a in accuracy], [percent(a[3], 1) for a in accuracy], True),
        ], theme), encoding="utf-8")
        fastest = speed[0][1]
        (here / f"speed-{theme}.svg").write_text(chart("Log throughput in MiB/s, by tool", [s[0] for s in speed], [
            ("Log throughput on one core", "MiB/s, more is better", [s[1] / fastest for s in speed], [f"{s[1]:.3g} MiB/s" for s in speed], False),
        ], theme), encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: charts.py <comparison-report directory>")
    main()
