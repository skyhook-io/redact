"""Plot full coverage and lookalikes touched on the CredDetX v0.2 test split."""
import json
from pathlib import Path
import sys

from charts import THEMES

# Published filename, display name and label offset at the v0.2 test points.
TOOLS = [
    ("bag-of-words", "TF-IDF (research baseline)", -15, 5),
    ("redact", "redact", 16, 6),
    ("gitleaks", "Gitleaks", -13, 6),
    ("detect-secrets", "detect-secrets", -14, 6),
    ("trufflehog", "TruffleHog", 14, 5),
    ("gliner-pii", "GLiNER PII", 10, 5),
]


def load(path):
    with path.open() as f:
        rows = [json.loads(line) for line in f]
    data = {row["id"]: row for row in rows}
    if len(rows) != len(data) or len(rows) != 4511:
        raise ValueError(f"Expected 4,511 unique texts in {path}")
    return data


def measure(gold, predictions):
    if gold.keys() != predictions.keys():
        raise ValueError("Prediction IDs differ from the test split")
    hidden = touched = 0
    for key, row in gold.items():
        spans = sorted((s["start"], s["end"]) for s in predictions[key]["spans"])
        for label in row["spans"]:
            covered = label["start"]
            for start, end in spans:
                if start > covered:
                    break
                covered = max(covered, end)
            hidden += covered >= label["end"]
        for label in row["negatives"]:
            touched += any(a < label["end"] and b > label["start"] for a, b in spans)
    return hidden, touched


def plot(points, theme):
    colors = THEMES[theme]
    ink, dim, accent = colors["ink"], colors["dim"], colors["accent"]
    grid = "#dbe2ea" if theme == "light" else "#344150"
    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 860 430" width="860" height="430" '
           'role="img" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif">',
           '<title>CredDetX v0.2 test · Secret coverage and labeled lookalikes touched</title>']

    def label(x, y, text, color=dim, anchor="start", size=16, weight=400):
        out.append(f'<text x="{x:g}" y="{y:g}" font-size="{size}" text-anchor="{anchor}" '
                   f'fill="{color}" font-weight="{weight}">{text}</text>')

    label(62, 23, "Secrets fully covered ↑", ink, size=18, weight=600)
    label(832, 23, "Higher and further left is better", anchor="end", size=15)
    for pct in range(0, 81, 20):
        y = 372 - 4 * pct
        out.append(f'<line x1="62" y1="{y}" x2="832" y2="{y}" stroke="{grid}"/>')
        label(49, y + 5, f"{pct}%", anchor="end")
    for pct in range(0, 21, 5):
        x = 62 + 38.5 * pct
        out.append(f'<line x1="{x}" y1="52" x2="{x}" y2="372" stroke="{grid}"/>')
        label(x, 397, f"{pct}%", anchor="middle")
    label(447, 422, "Labeled lookalikes touched →", ink, "middle", 18, 600)
    for name, title, dx, dy in TOOLS:
        coverage, touched = points[name]
        if not (0 <= coverage <= 80 and 0 <= touched <= 20):
            raise ValueError("Update the chart axes to fit the new results")
        x, y = round(62 + 38.5 * touched, 1), round(372 - 4 * coverage, 1)
        ours = name == "redact"
        out.append(f'<g><title>{title}: {coverage:.2f}% covered, {touched:.2f}% touched</title>')
        if ours:
            out.append(f'<circle cx="{x}" cy="{y}" r="14" fill="{accent}" opacity=".15"/>')
        out.append(f'<circle cx="{x}" cy="{y}" r="{8 if ours else 6}" fill="{accent if ours else dim}"/>')
        label(x + dx, y + dy, title, accent if ours else ink, "start" if dx > 0 else "end",
              20 if ours else 16, 700 if ours else 500)
        out.append("</g>")
    return "\n".join(out + ["</svg>", ""])


def main(directory):
    gold = load(directory / "test.jsonl")
    secrets = sum(len(row["spans"]) for row in gold.values())
    negatives = sum(len(row["negatives"]) for row in gold.values())
    points = {}
    for name, title, _, _ in TOOLS:
        hits, touched = measure(gold, load(directory / "preds" / f"{name}.jsonl"))
        print(f"{title}: {hits}/{secrets} covered, {touched}/{negatives} lookalikes touched")
        points[name] = (100 * hits / secrets, 100 * touched / negatives)
    for theme in THEMES:
        (directory / f"creddetx-{theme}.svg").write_text(plot(points, theme))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
