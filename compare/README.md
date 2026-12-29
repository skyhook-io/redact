# compare

This harness compares how well tools mask secrets in plain text. See [which tool fits each task](../docs/comparison.md#best-for) and the [published results](../docs/comparison.md#at-a-glance).

## Tools and profiles

- `redact` (`github.com/skyhook-io/redact`)
- `goredact` (`github.com/baum-ai/goredact`, balanced profile)
- `goredact-deep` (`github.com/baum-ai/goredact`, deep profile)
- `mask-go` (`github.com/koki-develop/mask-go`, all built-in patterns)
- `betterleaks` (`github.com/betterleaks/betterleaks/v2/redact`)
- `gitleaks` ([Gitleaks](https://github.com/gitleaks/gitleaks), Go detector with default rules)
- `portcullis` (`github.com/docker/portcullis`)
- `flare-redact` (`github.com/flare-collection/flare-redact/sdk/go`, text and object; email, obfuscated email, credit card, and IBAN detectors disabled)
- `flare-redact-mask` (the same with a fixed `[REDACTED]` mask, which hides the start of tokens too, and more of the text around them)
- `pii-shield` (`github.com/pii-shield/pii-shield/v3/pkg/scanner`, default settings with a fixed salt)
- `detect-secrets` ([Yelp/detect-secrets](https://github.com/Yelp/detect-secrets), Python, default plugins; optional, see below)

This directory is its own Go module so the main `redact` library stays standard-library-only.

## Evaluate a detector change

From the repository root, use Go 1.27.4+, Python 3.11+, Git and curl.

```sh
make evaluate                  # current working tree, including local edits
make evaluate BASE=main        # same grader and data against both versions
make compare                   # run other tools too, with the options below
```

The first evaluation fetches about 104 MiB plus Go modules. [datasets.lock](datasets.lock) pins each input by URL and SHA-256. Downloads live in `.work/evaluate/` and are verified even on cache hits. When updating a pin, review its license, schema, scoring and case count before changing the digest. The library itself has no external dependencies.

PRs compare the tested merge commit with its first parent. Read the Actions summary or open `compare/results/evaluation.md` locally. On coverage rows, New counts newly covered secrets and Gone counts newly missed secrets. On lookalike rows, New counts new false positives and Gone counts fixes. The two columns expose regressions even if the total stays the same. `changes.json` lists all changed observations by one-based position within each row, without the input text. Scores are informational. A failed download, checksum, build or evaluation fails the job.

| Data | What we count |
|---|---|
| Six other tools’ test suites | The same text grader as `make compare`. Secrets hidden, cases expected to stay unchanged, and the plain subset of those cases. |
| [CredDetX](https://huggingface.co/datasets/CobuildX-AI/CredDetX) dev and test | Full coverage of each labeled secret by the union of findings. Any overlap counts against a labeled lookalike. TF-IDF uses the published bag-of-words predictions on the test split with the same scoring. |
| [CrossVault](https://github.com/crossvault/redact-transcripts) | Positive, encoded and split vectors pass when output changes and all listed fragments disappear. Controls should stay intact. Uses text, decoded JSON objects and streaming writes. Includes privacy rules beyond API credentials. |
| [redact-secret](https://github.com/redact-secret/redact-secret-benchmarks) | Draft static accuracy, real-world shapes and token contexts with explicit must-redact or must-not-flag labels. Excludes policy decisions and generated cases. |
| [Loghub](https://github.com/logpai/loghub), [Fluent Bit](https://github.com/fluent/fluent-bit), [Censgate](https://github.com/censgate/redact) | Lines changed across 16 Loghub samples, whole files changed in Fluent Bit log fixtures and Censgate’s source slice. These inputs have no false-positive labels. |

We use these sets to develop the detectors. Treat the results as regression measurements. A full-span hit can still hide surrounding text. The six-suite grader separately checks the rendered output for surviving secret fragments.

### CredDetX scoring

`make evaluate` runs Redact and scores the [saved TF-IDF predictions](../docs/comparison.md#what-is-the-tf-idf-classifier) on the test split. To reproduce the [six-tool chart](../docs/comparison.md#creddetx) and table, use the pinned [CredDetX v0.2 files](https://huggingface.co/datasets/CobuildX-AI/CredDetX/tree/9e2e4e14c25e98395b0a7c1dff1c6e2390e98b69) and the authors’ [scorer](https://huggingface.co/datasets/CobuildX-AI/CredDetX/blob/9e2e4e14c25e98395b0a7c1dff1c6e2390e98b69/score.py). Run from the repository root. The commands use the v0.4.2 library with the comparison harness from the current commit. You’ll also need the v0.4.2 tag locally, `shasum`, `mktemp` and `tar`. Review the downloaded scorer before running the second block.

```sh
(
  set -e
  base=https://huggingface.co/datasets/CobuildX-AI/CredDetX/resolve/9e2e4e14c25e98395b0a7c1dff1c6e2390e98b69
  mkdir -p .work/creddetx/data/preds
  cd .work/creddetx
  for file in checksums.sha256 score.py data/test.jsonl; do
    curl -fsSL "$base/$file" -o "$file"
  done
  for tool in bag-of-words gitleaks detect-secrets trufflehog gliner-pii; do
    curl -fsSL "$base/data/preds/$tool.jsonl" -o "data/preds/$tool.jsonl"
  done
  echo "b6263acb41b08e667299021891e3f0198f3b2b3897c8166f8fffefa65f9e969b  score.py" | shasum -a 256 -c -
  grep -E '  data/(test|preds/[^/]+)\.jsonl$' checksums.sha256 | shasum -a 256 -c -
)
```

```sh
(
  set -e
  data=.work/creddetx/data
  src=$(mktemp -d .work/creddetx/source.XXXXXXXX)
  git archive -o "$src/lib.tar" v0.4.2 -- . ':(exclude)compare'
  git archive -o "$src/compare.tar" HEAD compare
  tar -xf "$src/lib.tar" -C "$src"
  tar -xf "$src/compare.tar" -C "$src"
  (cd "$src/compare" && go run ./cmd/evaluate -creddetx) < "$data/test.jsonl" > "$src/redact.jsonl"
  mv "$src/redact.jsonl" "$data/preds/redact.jsonl"
  python3 -B docs/img/creddetx.py "$data"
  for tool in redact bag-of-words gitleaks detect-secrets trufflehog gliner-pii; do
    python3 .work/creddetx/score.py --gold "$data/test.jsonl" \
      --pred "$data/preds/$tool.jsonl" --policy strict --boot 0 --out "$data/$tool.json"
  done
)
```

- **Chart.** The script writes both SVGs to `.work/creddetx/data/`. It counts a secret if the union of findings covers the entire label and a lookalike if any finding overlaps it. The denominators are 4,996 secrets and 13,613 lookalikes.
- **Precision, recall and F1.** Use the JSON reports’ `overlap` section (`precision_capped`, `recall`, `f1_capped`). Each tool supplies individual findings in Unicode code points. We leave adjacent and overlapping matches separate for every tool. CredDetX pairs findings with labels one-to-one and caps false positives at five per text.
- **TF-IDF.** The authors’ `bag-of-words.jsonl` contains one run (split 0). Their dataset card also reports an average across 20 runs. The [manifest](https://huggingface.co/datasets/CobuildX-AI/CredDetX/blob/9e2e4e14c25e98395b0a7c1dff1c6e2390e98b69/data/preds/manifest.json) describes word unigrams and bigrams in 40 characters of context and character n-grams of length 1–3 in the candidate. They trained logistic regression on 80% of the development data and chose the threshold on the remaining 20%. Scoring the saved predictions gives no information about inference speed.


### Local MAISecrets holdout

```sh
make evaluate-private < /private/path/holdout.jsonl
```

Use an authorized local export of [ghissues.load](https://github.com/Mcpgate-de/maisecrets/blob/261acad5d0898ebe24b1f34892dce0363e4c9cf2/bench/ghissues.py) for the holdout split. Keep it outside the repository. Each JSON line needs `text`, `spans` and `negatives`. Offsets are half-open Unicode code-point ranges. Neutral positives are ignored. A positive must cover the entire `core` when supplied.

Run the public evaluation first to cache Go dependencies. This separate target reads stdin with Go module downloads disabled, prints only aggregate counts and writes no report. CI never requests this data.

### Release comparison

```sh
# In a virtual environment, for detect-secrets
python3 -m pip install requests==2.34.2 PyYAML==6.0.5
make comparison-report
```

Each tag runs this in an independent read-only job. The Actions artifact mirrors `compare/results/release/` with the evaluation, detailed results, Loghub counts, summary table and light/dark SVGs. Review the tables and rerun on a consistent host before updating the published speed charts. A failed comparison does not stop the release. To redraw from existing measurements run `python3 docs/img/charts.py compare/results/release`.

## Running the harness

From `compare/`:

```sh
go run ./cmd/compare
```

By default it writes `results.json` and `RESULTS.md` to `compare/results/` (gitignored).

### Flags

| Flag | Purpose |
|---|---|
| `-out <dir>` | Directory for `results.json` and `RESULTS.md` (default `compare/results`). |
| `-sets <list>` | Comma-separated case sets to run (`ours,betterleaks,goredact,mask-go,portcullis,flare-redact,pii-shield`). |
| `-tools <list>` | Comma-separated tools to run (`redact,goredact,goredact-deep,mask-go,betterleaks,gitleaks,portcullis,flare-redact,flare-redact-mask,pii-shield,detect-secrets`). |
| `-src <name=dir>` | Repeatable override for a source checkout directory. Needed for `flare-redact` because the `sdk/go` module zip omits the parent repo's `spec/conformance/` fixtures; without it that set is skipped and noted in the report. When set, the checkout's short commit (or `unknown`) is recorded beside the SDK version in `results.json` and `RESULTS.md`. `detect-secrets` also needs a checkout; without it the tool is skipped and the report says so. |
| `-python <program>` | The Python that runs `detect-secrets` (default `python3`). It needs the packages `requests` and `PyYAML`. |
| `-misses <tool>` | Print every case that `<tool>` failed (`id`, `source`, `location`, `reason`, `output`). |
| `-logs-json <file>` | With `-logs`, also write per-tool aggregate counts as JSON. |
| `-logs <dir>` | Run each selected tool line by line over files in `<dir>` and print only aggregate line/change/error counts per tool, never log content or rule IDs. |

Examples:

```sh
# Include the conformance suite for the pinned flare-redact SDK
git clone --depth 1 --branch sdk/go/v1.15.2 https://github.com/flare-collection/flare-redact /path/to/flare-redact
go run ./cmd/compare -src flare-redact=/path/to/flare-redact

# Compare the two Go libraries on all six external sets plus our own
go run ./cmd/compare -tools redact,gitleaks -src flare-redact=/path/to/flare-redact

# Include detect-secrets
git clone --depth 1 --branch v1.5.0 https://github.com/Yelp/detect-secrets /path/to/detect-secrets
go run ./cmd/compare -src detect-secrets=/path/to/detect-secrets -python /path/to/python3

# Inspect every miss for one tool on one set
go run ./cmd/compare -sets goredact -misses redact

# Measure false-alarm rate on private logs without printing content
go run ./cmd/compare -logs /path/to/private/logs

# The same on public logs, as in docs/comparison.md
mkdir /path/to/loghub && cd /path/to/loghub
for s in Android Apache BGL HDFS HPC Hadoop HealthApp Linux Mac OpenSSH OpenStack Proxifier Spark Thunderbird Windows Zookeeper; do
  curl -fsSO https://raw.githubusercontent.com/logpai/loghub/dd61d0952749ee7963bde24220d1be5ede023033/$s/${s}_2k.log
done
cd - && go run ./cmd/compare -logs /path/to/loghub
```

### Try the examples

To check the [example table and repeated password](../docs/comparison.md#what-the-tools-mask), save this as `examples.go` outside the repository. From `compare/`, run `go run /path/to/examples.go`. Each line shows one tool's output for one input. No extra checkouts are needed.

```go
package main

import (
    "fmt"
    "strings"

    "github.com/skyhook-io/redact/compare"
)

func main() {
    inputs := []string{
        "using ghp_" + strings.Repeat("A", 30) + "0uCPlr to connect",
        "DB_PASSWORD=hunter2-prod",
        "env:\n  - name: DB_PASSWORD\n    value: hunter2-prod\n  - name: LOG_LEVEL\n    value: debug",
        "apiVersion: v1\nkind: Secret\nstringData:\n  color: bluebird",
        "password=${DB_PASSWORD}",
        "retrying with hunter2-prod\nDB_PASSWORD=hunter2-prod",
    }
    for _, name := range []string{"redact", "betterleaks", "flare-redact-mask", "goredact", "mask-go", "pii-shield", "portcullis"} {
        tool, err := compare.SetupOne(name, compare.Options{})
        if err != nil {
            panic(err)
        }
        for _, input := range inputs {
            output, err := tool.Text(input)
            if err != nil {
                panic(err)
            }
            fmt.Printf("%s  %q\n", name, output)
        }
    }
}
```

### Tests

```sh
go vet ./...
go test ./...
```

Set `FLARE_REDACT_DIR=/path/to/flare-redact` to also run the `flare-redact` conformance importer test against a local checkout; when empty, that test is skipped. `DETECT_SECRETS_DIR` and `DETECT_SECRETS_PYTHON` do the same for the test that runs `detect-secrets`.

## How grading works

- **Marked secrets (`hidden` / `partly` / `shown`):** Each marked occurrence is located in a tool's output by aligning the output to the input through the unmarked text around the secret. If that text is gone, a secret that is still anywhere in the output counts as shown.
  - **shown:** the full secret value appears verbatim in its aligned replacement slice.
  - **partly:** not shown verbatim, but after removing fixed markers (`[REDACTED]`, `***`, etc.), a contiguous piece of at least 4 characters (or at least a quarter of a secret shorter than 16 characters, `ceil(n/4)`) survives.
    PII-Shield's marker ends in a hash, `[HIDDEN:3fa9c1]`; it counts as a fixed marker, so that a hash which happens to share characters with the secret is not taken for a piece of it.
  - **hidden:** neither shown nor partly.
- **Errors (`Not graded`):** Corpus secret and harmless counts are computed once so every tool shares the same totals. When a tool errors on a case, that case's secrets are counted in **Not graded** rather than dropped from the denominator.
- **Name beside the secret:** When the unmarked text immediately before a secret ends with a key, header, or CLI flag name (`password=`, `"api_key":`, `Authorization: Bearer`, `--password`), the grader records whether that name survived in the aligned prefix.
- **Surrounding text (`text lost`):** Share of all unmarked bytes across non-keep cases that did not survive in order. Tools that return empty output or mask the whole line get 100% text lost.
- **Harmless cases (`keep` cases):** Inputs with no secrets are graded strictly as unchanged or changed. The report counts them twice:
  - **Harmless cases / Changed:** all of them. Many look like a secret, such as a key with a character missing or `API_KEY=short`. Other projects use those to test that only valid keys are reported, and a redactor may well hide them.
  - **Plain cases / Changed:** those with nothing in them like a credential, where a change is a mistake. [corpus/labels.txt](corpus/labels.txt) says which they are. Two AI models from different companies, GPT-6.3 and Gemini 4, labelled each distinct text in random order, without its project, its rule or any tool's output. They gave the same label to 3,299 of 3,474 texts, and where they differed the case is `unclear` and not plain. The file holds hashes and not the texts. After an update of a module, `TestLabels` lists the cases that need a label.
  - A tool changes next to none of its own harmless cases, as the importers only take those that the source tool itself leaves alone. Leave a tool's own set out when you add up its numbers.
- **Objects:** Graded by JSON path against the expected output. Values that differ between input and expected output must be hidden; all other values must remain equal, container kinds and list lengths must match, and no extra map keys are allowed. Missing secret elements or keys are counted as **Lost** (not hidden) and fail the case; a secret appearing in an extra element or key counts as **Shown**; harmless text removed from a partly-secret string is charged in **Text lost**. Tools without an object API get the object as indented JSON text, which is what their users would do.
- **Speed and worst cases:** Corpora run in parallel across available cores; timing runs alone afterwards on a single goroutine on a seeded 2,000-line log sample (klog, logfmt, JSON, HTTP access logs, stack traces; 1 in 200 with a made-up secret), both line by line and in successive 64 KB pieces across the whole sample (cut at line ends, reported per 64 KB), followed by adversarial worst cases (64 KB of `pass`, of `eyJ…`, of `key=`, of passwords, and one 1 MB JSON line). Each worst case runs in a child process that measures inside itself (excluding process start and setup) and is killed at the 5 s limit so a timed-out tool does not disturb later measurements.

## Tools in another language

The harness runs `detect_secrets_worker.py` in a separate process and sends it one JSON value per line.

1. The worker loads its tool and then writes `{"ready": true, "version": "1.5.0"}`.
2. For each line on stdin, a text as a JSON string, it writes one line: `{"out": "the text, redacted", "ns": 12345}`, or `{"err": "what went wrong", "ns": 12345}`.
3. It ends when stdin ends.

`ns` is the time of the tool's own call, measured by the worker. The speed tables use it, so neither the start nor the pipe counts. Memory use is not measured (`n/a`). In the worst cases the worker is killed at the time limit.

`startWorker` in `worker.go` implements the Go side of the protocol.

## What is fair and what is not

- **Same input, documented settings, no overall score.** Every tool sees the exact same inputs, versions come from `runtime/debug` build info, and settings are recorded in `tools.go` and printed in `RESULTS.md`. Results are never collapsed into a single ranking.
- **Home-ground bias is real.** Our own `testdata/` cases favor our design choices (keeping secret names, Kubernetes objects, ordinary `password=` assignments). Each peer tool's imported cases favor that tool's rule catalog and conventions (for example, vendor-specific tokens, checksum rules, or multi-language keywords). Treat each table as evidence on that corpus, not an absolute score.
- **Benchmark scope.** The external suites and [Loghub samples](../docs/comparison.md#harmless-text-changed) are tuning data for `redact`. Results measure coverage on these inputs and may differ on unseen logs.
- **Self-marked spans for `goredact` and `portcullis`.** Their upstream examples do not record exact secret spans, so the marked secrets come from running that tool itself (`goredact` in its deep profile, `portcullis.Find`) on its own examples. Each tool's score on its own set is therefore partly agreement with itself, and any example where the tool found nothing is left out rather than counted as a miss (0 examples left out for `goredact` `v0.5.0` and 0 for `portcullis` `v1.1.7`; the count is printed next to each set in `RESULTS.md`).
- **Personal data excluded.** This library targets credentials, not personal data. Non-credential rules (email, phone, payment card, IBAN, SSN, national IDs, names, addresses) are excluded by each source's own rule ID (lists live in `compare/corpus/*.go`), and every exclusion is counted and reported. Note that `portcullis` has no option to turn off its card/IBAN/SSN rules, which is noted in its settings.
- **PII-Shield** runs with its documented defaults. The salt is fixed, so that results repeat; in real use it should be secret.
  - It also hides personal data (email, phone, payment card, ID numbers, dates of birth) and has no setting that turns this off. Where it does so here, it counts as a changed harmless case or as lost text, although it is what the tool is for.
  - Its main idea is to hide whatever looks random, names or no names. The harmless cases hold many trace IDs, digests and hashes, which a log reader may want to keep; a user who prefers to hide them too will see this column differently.
  - On its own set it passes nearly everything by selection: what its tests expect counts only where PII-Shield does the same with its default settings. The report gives the number of cases left out for that.
  - Its largest test file is not in the set: 2,186 generated tokens, labelled `secret`, `safe` or `ambiguous`, which its test puts into `event … done`. There they can only be told by their looks, so the file measures the one thing that PII-Shield does and tools that go by names and formats don't. Of the 1,381 secrets in it PII-Shield hides 1,167 and `redact` none. After `password=`, `redact` hides all of them. Leaving the file out favors `redact`.
  - Its tests count some values as secrets that others would not (`key=value`, `password=secret.txt`), and some lines as harmless that others would not (`the password is 12345`). They are taken as they are.
- **Gitleaks** reports findings. Its `--redact` flag masks the report. It does not produce a cleaned copy of the input.
  - We use `detect.NewDetectorDefaultConfig` and `DetectString` with no file path or Git history. The harness replaces each reported secret with `[REDACTED]` inside the reported match only, then grades the result like any other tool. Timing includes that replacement.
  - The comparison uses six external suites. Gitleaks and betterleaks share many rules, so we keep the betterleaks row visible and give a separate result without it in [the comparison](../docs/comparison.md#secrets-hidden).
- **detect-secrets** is made to find secrets in source code before a commit, not to clean logs.
  - It reports values and changes no text. The worker replaces every place where a reported value stands with `[REDACTED]`. That step is ours, and a user would have to write it.
  - It runs `scan_file`, as for a file, with its default plugins and filters. Four filters are off, because they only look at a file's name: `common.is_invalid_file`, `heuristic.is_non_text_file`, `heuristic.is_lock_file` and `heuristic.is_swagger_file`. No key is checked with its provider, which is also the default.
  - There is no file name, so it treats the text as a file of unknown type, as it would a `.log` file. Its keyword plugin then wants quotes around a value; in a `.yaml` or `.py` file it would find more.
  - Its private key plugin reports the `BEGIN` line only, so the key itself stays in the text.
  - Text that is not valid UTF-8 comes back unchanged: it passes over such files.
  - It is written in Python. Its times say what its users wait for, not how good its method is. Each call is the scan of a whole file, which weighs most on single lines.
  - It has no set of its own here. Most of its tests say whether a line is reported, but not which part of the line is the secret. Those of the keyword plugin do say it, but for source code of a given file type.
- **Single-rule negatives.** Some upstream test suites include a real secret for rule B inside rule A's `nomatch` list to test disambiguation. Importers for `betterleaks`, `goredact`, and `mask-go` check `nomatch` entries against that tool's own full rule set and exclude cross-rule negatives (counted in the report) so keep tables only hold text the source tool itself considers clean.
- **What is still left out.** Importers read upstream Go files statically instead of running them, and skip cases that need context a plain text redactor does not have. Every skipped item is counted by reason in `RESULTS.md` and `results.json`:
  - `betterleaks`: `SkipReport` component rules (helper matches that never report on their own), file-path scoped rules such as `kubernetes-secret-yaml` (text input has no file path), rules or test rows built by loops or custom test helpers (`githubLegacyOAuthTests`, `discordWebhookMatch`, `dropboxPair`, `upstashVectorTest`), and examples whose expected secret occurs more than once in the input. Functions never registered with `rulebuilder.Add` are not part of its default rules and are not loaded.
  - `flare-redact`: conformance cases that set custom options or use the reversible vault, and non-credential detectors. Without `-src flare-redact=<dir>`, the set is skipped because the Go module zip omits `spec/conformance/`.
  - `mask-go`: table rows whose expressions cannot be evaluated statically from the AST, rows without a `want` field, duplicate inputs within a rule, and positive rows with no derivable span.
  - `pii-shield`: tests of its personal data detectors, tests that are not a loop over a table of lines, checks that do not name the secret, checks that need other settings, and two cases that record a known gap. Many of the regression cases differ by only a few characters.
  - `goredact` and `portcullis`: non-credential PII tests, empty or duplicate keep inputs, and cross-rule negatives.
- **Imported cases are never committed.** Upstream cases are read directly from the pinned Go module cache (or `-src` clone) at run time.

## TruffleHog

The [TruffleHog v3.101.0](https://github.com/trufflesecurity/trufflehog/releases/tag/v3.101.0) comparison [counts inputs with findings](../docs/comparison.md#which-inputs-trigger-a-finding). The regular harness grades individual secret spans. A TruffleHog finding can identify a credential pair without giving us a span for each part.

Load the six external suites with `corpus.Load`, including flare-redact. Write each text case with a marked secret and each `LabelPlain` case to its own numbered `.txt` file in `fixtures/`. Preserve the original bytes. Disable deduplication so identical inputs in different files count separately.

```sh
trufflehog filesystem fixtures --no-verification --no-update \
  --deduplication-cache-size=0 --fail-on-scan-errors --json |
  jq -r '.SourceMetadata.Data.Filesystem.file' | sort -u
```

Each distinct file in the output counts once. For Gitleaks and `redact`, count inputs changed by the text adapters. Give each tool only the text, without the case name or source path.

## Tools that are not here

We focus on secret detection and skip tools designed primarily for personal data such as [Presidio](https://github.com/data-privacy-stack/presidio). For log pipelines such as the [OpenTelemetry Collector](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/processor/redactionprocessor), [Vector](https://github.com/vectordotdev/vector) and [Fluent Bit](https://github.com/fluent/fluent-bit), the result depends on the redaction rules the operator configures. We don’t supply a custom ruleset for them.

## Adding a tool

1. Pin the module in `compare/go.mod`. For a tool in another language, write a worker (see above) and take the checkout from `-src`.
2. Add its `Tool` entry in `compare/tools.go` (`SetupOne` and `ToolPackage`) with documented settings, docs link, `Text`, and optional `Object`. Initialize it once inside `SetupOne` so setup cost is kept out of scan timings.
3. Add a corpus importer under `compare/corpus/` that reads the tool's own rules, fixtures, or tests at run time from the module cache (or `-src name=dir` if the module zip omits them), excludes non-credential rule IDs explicitly, counts every skipped item with its reason, and registers in `corpus.Load` and `AllSetNames`.
4. Run `go vet ./...`, `go test ./...`, and `go run ./cmd/compare`.
