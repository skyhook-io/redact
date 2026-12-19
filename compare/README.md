# compare

A repeatable, fair comparison harness for `github.com/skyhook-io/redact` and peer Go secret-redaction libraries:

- `redact` (`github.com/skyhook-io/redact`)
- `goredact` (`github.com/baum-ai/goredact`, balanced profile)
- `goredact-deep` (`github.com/baum-ai/goredact`, deep profile)
- `mask-go` (`github.com/koki-develop/mask-go`, all built-in patterns)
- `betterleaks` (`github.com/betterleaks/betterleaks/v2/redact`)
- `portcullis` (`github.com/docker/portcullis`)
- `flare-redact` (`github.com/flare-collection/flare-redact/sdk/go`, text and object; email, obfuscated email, credit card, and IBAN detectors disabled)
- `flare-redact-mask` (the same with a fixed `[REDACTED]` mask, which hides the start of tokens too, and more of the text around them)

This directory is its own Go module so the main `redact` library stays standard-library-only.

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
| `-sets <list>` | Comma-separated case sets to run (`ours,betterleaks,goredact,mask-go,portcullis,flare-redact`). |
| `-tools <list>` | Comma-separated tools to run (`redact,goredact,goredact-deep,mask-go,betterleaks,portcullis,flare-redact,flare-redact-mask`). |
| `-src <name=dir>` | Repeatable override for a source checkout directory. Needed for `flare-redact` because the `sdk/go` module zip omits the parent repo's `spec/conformance/` fixtures; without it that set is skipped and noted in the report. When set, the checkout's short commit (or `unknown`) is recorded beside the SDK version in `results.json` and `RESULTS.md`. |
| `-misses <tool>` | Print every case that `<tool>` failed (`id`, `source`, `location`, `reason`, `output`). |
| `-logs <dir>` | Run each selected tool line by line over files in `<dir>` and print only aggregate line/change/error counts per tool, never log content or rule IDs. |

Examples:

```sh
# Include flare-redact's conformance suite from a local clone
go run ./cmd/compare -src flare-redact=/path/to/flare-redact

# Inspect every miss for one tool on one set
go run ./cmd/compare -sets goredact -misses redact

# Measure false-alarm rate on private logs without printing content
go run ./cmd/compare -logs /path/to/private/logs
```

### Tests

```sh
go vet ./...
go test ./...
```

Set `FLARE_REDACT_DIR=/path/to/flare-redact` to also run the `flare-redact` conformance importer test against a local checkout; when empty, that test is skipped.

## How grading works

- **Marked secrets (`hidden` / `partly` / `shown`):** Each marked occurrence is located in a tool's output by aligning the output to the input through the unmarked text around the secret. If that text is gone, a secret that is still anywhere in the output counts as shown.
  - **shown:** the full secret value appears verbatim in its aligned replacement slice.
  - **partly:** not shown verbatim, but after removing fixed markers (`[REDACTED]`, `***`, etc.), a contiguous piece of at least 4 characters (or at least a quarter of a secret shorter than 16 characters, `ceil(n/4)`) survives.
  - **hidden:** neither shown nor partly.
- **Errors (`Not graded`):** Corpus secret and harmless counts are computed once so every tool shares the same totals. When a tool errors on a case, that case's secrets are counted in **Not graded** rather than dropped from the denominator.
- **Name beside the secret:** When the unmarked text immediately before a secret ends with a key, header, or CLI flag name (`password=`, `"api_key":`, `Authorization: Bearer`, `--password`), the grader records whether that name survived in the aligned prefix.
- **Surrounding text (`text lost`):** Share of all unmarked bytes across non-keep cases that did not survive in order. Tools that return empty output or mask the whole line get 100% text lost.
- **Harmless cases (`keep` cases):** Inputs with no secrets are graded strictly as unchanged or changed, split into three columns:
  - **Changed:** all changed harmless cases (the sum of the next two columns).
  - **of these: value under a secret's name:** changed harmless cases that have a value under a secret-like name (such as `API_KEY=` with a character missing). Other projects use them to test that only valid keys are reported, and a redactor hides them either way. One plain expression decides which cases those are, the same for every tool.
  - **of these: other:** all other changed harmless cases.
- **Objects:** Graded by JSON path against the expected output. Values that differ between input and expected output must be hidden; all other values must remain equal, container kinds and list lengths must match, and no extra map keys are allowed. Missing secret elements or keys are counted as **Lost** (not hidden) and fail the case; a secret appearing in an extra element or key counts as **Shown**; harmless text removed from a partly-secret string is charged in **Text lost**. Tools without an object API get the object as indented JSON text, which is what their users would do.
- **Speed and worst cases:** Corpora run in parallel across available cores; timing runs alone afterwards on a single goroutine on a seeded 2,000-line log sample (klog, logfmt, JSON, HTTP access logs, stack traces; 1 in 200 with a made-up secret), both line by line and in successive 64 KB pieces across the whole sample (cut at line ends, reported per 64 KB), followed by adversarial worst cases (64 KB of `pass`, of `eyJ…`, of `key=`, of passwords, and one 1 MB JSON line). Each worst case runs in a child process that measures inside itself (excluding process start and setup) and is killed at the 5 s limit so a timed-out tool does not disturb later measurements.

## What is fair and what is not

- **Same input, documented settings, no overall score.** Every tool sees the exact same inputs, versions come from `runtime/debug` build info, and settings are recorded in `tools.go` and printed in `RESULTS.md`. Results are never collapsed into a single ranking.
- **Home-ground bias is real.** Our own `testdata/` cases favor our design choices (keeping secret names, Kubernetes objects, ordinary `password=` assignments). Each peer tool's imported cases favor that tool's rule catalog and conventions (for example, vendor-specific tokens, checksum rules, or multi-language keywords). Treat each table as evidence on that corpus, not an absolute score.
- **Not a blind test.** We read what `redact` missed in the other tools' cases while we wrote it, and added the formats and names that made sense. The other tools had no such look at ours.
- **Self-marked spans for `goredact` and `portcullis`.** Their upstream examples do not record exact secret spans, so the marked secrets come from running that tool itself (`goredact` in its deep profile, `portcullis.Find`) on its own examples. Each tool's score on its own set is therefore partly agreement with itself, and any example where the tool found nothing is left out rather than counted as a miss (0 examples left out for `goredact` `v0.5.0` and 0 for `portcullis` `v1.1.7`; the count is printed next to each set in `RESULTS.md`).
- **Personal data excluded.** This library targets credentials, not personal data. Non-credential rules (email, phone, payment card, IBAN, SSN, national IDs, names, addresses) are excluded by each source's own rule ID (lists live in `compare/corpus/*.go`), and every exclusion is counted and reported. Note that `portcullis` has no option to turn off its card/IBAN/SSN rules, which is noted in its settings.
- **Single-rule negatives.** Some upstream test suites include a real secret for rule B inside rule A's `nomatch` list to test disambiguation. Importers for `betterleaks`, `goredact`, and `mask-go` check `nomatch` entries against that tool's own full rule set and exclude cross-rule negatives (counted in the report) so keep tables only hold text the source tool itself considers clean.
- **What is still left out.** Importers read upstream Go files statically instead of running them, and skip cases that need context a plain text redactor does not have. Every skipped item is counted by reason in `RESULTS.md` and `results.json`:
  - `betterleaks`: `SkipReport` component rules (helper matches that never report on their own), file-path scoped rules such as `kubernetes-secret-yaml` (text input has no file path), rules or test rows built by loops or custom test helpers (`githubLegacyOAuthTests`, `discordWebhookMatch`, `dropboxPair`, `upstashVectorTest`), and examples whose expected secret occurs more than once in the input. Functions never registered with `rulebuilder.Add` are not part of its default rules and are not loaded.
  - `flare-redact`: conformance cases that set custom options or use the reversible vault, and non-credential detectors. Without `-src flare-redact=<dir>`, the set is skipped because the Go module zip omits `spec/conformance/`.
  - `mask-go`: table rows whose expressions cannot be evaluated statically from the AST, rows without a `want` field, duplicate inputs within a rule, and positive rows with no derivable span.
  - `goredact` and `portcullis`: non-credential PII tests, empty or duplicate keep inputs, and cross-rule negatives.
- **Imported cases are never committed.** Upstream cases are read directly from the pinned Go module cache (or `-src` clone) at run time.

## Adding a tool

1. Pin the module in `compare/go.mod`.
2. Add its `Tool` entry in `compare/tools.go` (`SetupOne` and `ToolPackage`) with documented settings, docs link, `Text`, and optional `Object`. Initialize it once inside `SetupOne` so setup cost is kept out of scan timings.
3. Add a corpus importer under `compare/corpus/` that reads the tool's own rules, fixtures, or tests at run time from the module cache (or `-src name=dir` if the module zip omits them), excludes non-credential rule IDs explicitly, counts every skipped item with its reason, and registers in `corpus.Load` and `AllSetNames`.
4. Run `go vet ./...`, `go test ./...`, and `go run ./cmd/compare`.
