"""Run from the repository root via make evaluate or make comparison-report."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

GO = os.environ.get("GO", "go")
CACHE = Path(".work/evaluate")
LOCK = Path("compare/datasets.lock")


def cached(sha, url):
    dest = CACHE / sha
    if not dest.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=CACHE) as f:
            subprocess.run(["curl", "-fsSL", "--proto", "=https", "--retry", "2",
                            "--max-time", "180", url], stdout=f, check=True)
            f.seek(0)
            if hashlib.file_digest(f, "sha256").hexdigest() != sha:
                raise ValueError(f"checksum mismatch for {url}")
            # Link atomically. The temporary name is removed on close.
            try:
                os.link(f.name, dest)
            except FileExistsError:
                pass
    with dest.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != sha:
            raise ValueError(f"corrupt cache, remove {dest} and retry")
    return dest


def prepare(root, release):
    (root / "loghub").mkdir()
    for row in LOCK.read_text().splitlines():
        name, sha, url = row.split()
        if name == "detect-secrets.tgz" and not release:
            continue
        src = cached(sha, url)
        if name.endswith(".log"):
            shutil.copyfile(src, root / "loghub" / name)
        elif name.endswith(".tgz"):
            # Only regular files, no repository checkout or archive links.
            with tarfile.open(src) as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    rel = Path(member.name.split("/", 1)[1])
                    if rel.is_absolute() or ".." in rel.parts:
                        raise ValueError("unsafe archive path")
                    if name == "redact-secret-benchmarks.tgz" and rel.name != "corpus.json":
                        continue
                    if name == "fluent-bit.tgz" and rel.suffix != ".log":
                        continue
                    target = root / Path(name).stem / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("wb") as dst:
                        shutil.copyfileobj(tar.extractfile(member), dst)
        else:
            shutil.copyfile(src, root / name)


def comparison(root, out):
    exe = root / "compare"
    subprocess.run([GO, "build", "-o", exe, "./cmd/compare"], cwd="compare", check=True)
    args = [exe, "-src", f"flare-redact={root}/flare-redact",
            "-src", f"detect-secrets={root}/detect-secrets", "-python", sys.executable]
    subprocess.run([*args, "-out", out], cwd="compare", check=True)
    subprocess.run([*args, "-logs", root / "loghub", "-logs-json", out / "logs.json"],
                   cwd="compare", check=True)
    subprocess.run([sys.executable, "docs/img/charts.py", out], check=True)


def evaluate(root, commit=None):
    exe = root / ("base" if commit else "head")
    args = [GO, "build", "-o", exe]
    if commit:
        # Compile today's grader twice, changing only the library under test.
        # An incompatible base must fail the build, never score zero.
        archive = root / "source.zip"
        subprocess.run(["git", "archive", "-o", archive, commit, "--", ".", ":(exclude)compare"], check=True)
        with zipfile.ZipFile(archive) as z:
            z.extractall(root / "lib")
        mod = root / "base.mod"
        shutil.copyfile("compare/go.mod", mod)
        shutil.copyfile("compare/go.sum", mod.with_suffix(".sum"))
        subprocess.run([GO, "mod", "edit", f"-modfile={mod}",
                        f"-replace=github.com/skyhook-io/redact={root}/lib"], cwd="compare", check=True)
        args.append(f"-modfile={mod}")
    subprocess.run([*args, "./cmd/evaluate"], cwd="compare", check=True)
    return json.loads(subprocess.check_output([exe, root], cwd="compare"))


def report(head, base, commit):
    if not head or head.keys() != base.keys():
        raise ValueError("dataset mismatch")
    lines = ["## Redact evaluation", ""]
    if commit:
        if head == base:
            lines += ["No observations changed.", ""]
        else:
            lines += ["On coverage rows, **Gone** means newly missed secrets. "
                      "On lookalike rows, **New** means new false positives.", ""]
        lines += [f"| Measure | Cases | Base {commit[:8]} | Current | New | Gone |",
                  "|---|---:|---:|---:|---:|---:|"]
    else:
        lines += ["| Measure | Cases | Current |", "|---|---:|---:|"]
    changes = {}
    # Surface changes first, including swaps that leave the total unchanged.
    for name in sorted(head, key=lambda k: head[k] == base[k]):
        now = head[name]
        before = base[name]
        if not now or len(now) != len(before):
            raise ValueError(f"invalid number of cases for {name}")
        added = [i for i, (a, b) in enumerate(zip(before, now), 1) if b and not a]
        removed = [i for i, (a, b) in enumerate(zip(before, now), 1) if a and not b]
        label = f"**{name}**" if added or removed else name
        row = f"| {label} | {len(now):,} |"
        if commit:
            row += f" {sum(before):,} |"
        row += f" {sum(now):,} ({sum(now)/len(now):.2%}) |"
        if commit:
            row += f" {len(added):,} | {len(removed):,} |"
        lines.append(row)
        if added or removed:
            changes[name] = {"added": added, "removed": removed}
    lines += ["", "TF-IDF uses CredDetX’s published bag-of-words predictions. "
              "These datasets inform development. Loghub, Censgate and Fluent Bit are unlabeled."]
    if changes:
        lines += ["", "Changed observations (first 10 per direction, numbered from 1 within each row)", ""]
        for name, diff in changes.items():
            for direction, ids in diff.items():
                if ids:
                    lines.append(f"- {name}, {direction} " + ", ".join(map(str, ids[:10])))
    return "\n".join(lines) + "\n", changes


def main():
    release = sys.argv[1:] == ["--release"]
    out = Path(os.environ.get("OUT", "compare/results")).resolve()
    if release:
        out /= "release"
    out.mkdir(exist_ok=True, parents=True)
    ref = os.environ.get("BASE")
    commit = None
    if ref:
        commit = subprocess.check_output(["git", "rev-parse", "--verify", "--end-of-options",
                                          ref + "^{commit}"], text=True).strip()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        prepare(root, release)
        head = evaluate(root)
        shutil.copyfile(LOCK, out / LOCK.name)
        if commit:
            (out / "head.md").write_text(report(head, head, None)[0])
        base = evaluate(root, commit) if commit else head
        summary, changes = report(head, base, commit)
        print(summary, flush=True)
        (out / "evaluation.md").write_text(summary)
        (out / "changes.json").write_text(json.dumps(dict(base=commit, changes=changes), indent=2))
        if release:
            comparison(root, out)


if __name__ == "__main__":
    main()
