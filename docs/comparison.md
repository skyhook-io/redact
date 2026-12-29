# Comparing secret redaction tools for logs and Kubernetes

We gave seven Go libraries the same [Kubernetes YAML](#what-the-tools-mask). Only `redact` masked the password under `name: DB_PASSWORD`. When we [printed a password twice](#when-the-same-password-appears-twice) and labelled only the second copy, only betterleaks hid both.

All seven libraries return masked text. The [benchmarks](#at-a-glance) also include findings from Gitleaks and detect-secrets. We ran [TruffleHog separately](#which-inputs-trigger-a-finding).

[Features](#feature-comparison) · [Example inputs](#what-the-tools-mask) · [Accuracy](#secrets-hidden) · [False positives](#harmless-text-changed) · [CredDetX](#creddetx) · [Other data](#other-public-datasets) · [Speed](#speed) · [Dependencies](#dependencies-and-size) · [Reproduce the results](#reproduce-the-results)

## Feature comparison

We compared the Go API in `redact` v0.4.2 with six other libraries. [See the exact versions](../compare/go.mod).

| Go library | Known values | Go objects | Custom rules | Replacements |
|---|:---:|:---:|---|---|
| **[redact](../README.md#custom-rules)** | ✅ | ✅ | Fields and regexes with a fixed prefix | Fixed marker or per-run IDs |
| [PII-Shield](https://github.com/pii-shield/pii-shield/blob/v3.0.0/pkg/scanner/scanner.go) | – | – | Key patterns and regexes | Keyed hashes with optional type labels |
| [betterleaks](https://github.com/betterleaks/betterleaks/blob/v2.0.3/redact/redact.go) | – | – | Rule config | Custom text or numbered markers |
| [flare-redact](https://github.com/flare-collection/flare-redact/blob/sdk/go/v1.15.2/sdk/go/engine.go#L53-L93) | ✅ | ✅ | Replace key names or detector pack | Masks, labels, hashes, pseudonyms, surrogates or a custom function |
| [goredact](https://github.com/baum-ai/goredact/blob/v0.5.0/api.go) | – | – | Triggers and a Go validator | Fixed, length or format preserving |
| [mask-go](https://github.com/koki-develop/mask-go/blob/v0.7.0/README.md) | – | – | Regexes or Go functions | Fixed, length preserving or custom function |
| [portcullis](https://github.com/docker/portcullis/blob/v1.1.7/portcullis.go) | – | – | – | Fixed marker |

<sub>✅ Supported &nbsp;&nbsp;&nbsp; – No dedicated option in the Go API</sub>

- **Known values** let you mask a specific string without writing a rule. `redact` matches exact substrings with [`WithSecrets`](recipes.md#how-do-i-hide-a-known-value). flare-redact matches whole words with `Terms`.
- **Go objects** means the library can return a redacted copy of a map or slice.

In `redact`, the [agent hooks](agents.md) use the same [custom rules](recipes.md#how-do-i-add-my-own-rules) as the CLI. [IDs](recipes.md#how-do-i-tell-if-two-redacted-values-are-the-same) last one CLI run, hook call or Go redactor. `--secret-env` applies only to the command that names the variable.

## What the tools mask

We passed [six examples](../compare/README.md#try-the-examples) to each library as plain text, one at a time, without a filename.

| Tool | GitHub token | Password | Pod env | K8s Secret | Kept reference | Hid both copies |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **redact** | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| PII-Shield | ✅ | ✅ | – | – | – | – |
| betterleaks | – | ✅ | – | – | ✅ | ✅ |
| flare-redact | ✅ | ✅ | – | – | – | – |
| goredact | ✅ | – | – | – | ✅ | – |
| mask-go | ✅ | – | – | – | ✅ | – |
| portcullis | ✅ | – | – | – | ✅ | – |

<sub>✅ Passed &nbsp;&nbsp;&nbsp; – Failed on this input</sub>

- **Password** tests a plain assignment, `DB_PASSWORD=hunter2-prod`.
- **Kept reference** checks that `password=${DB_PASSWORD}` stays readable.
- **Hid both copies** checks whether the tool also caught the password [printed before the assignment](#when-the-same-password-appears-twice).

The GitHub token comes from [portcullis's tests](https://github.com/docker/portcullis/blob/v1.1.7/portcullis_test.go#L27). Its body is 30 identical letters. The result for that synthetic value says little about how often a tool catches real GitHub tokens.

The Pod example has a password and a log level. Both fields are called `value`. Only `redact` hid `hunter2-prod` here. It kept `debug`.

```yaml
env:
  - name: DB_PASSWORD
    value: hunter2-prod
  - name: LOG_LEVEL
    value: debug
```

In the Secret, the key `color` gives no clue. The rule comes from `kind: Secret`.

```yaml
apiVersion: v1
kind: Secret
stringData:
  color: bluebird
```

We used the [benchmark adapters](../compare/tools.go) with goredact's balanced profile, all built-in mask-go patterns, and a fixed mask with email, card and IBAN checks disabled for flare-redact. A filename, a different key or different rules can change these results.

### When the same password appears twice

```text
retrying with hunter2-prod
DB_PASSWORD=hunter2-prod
```

Only betterleaks hid **both** copies in this example. It [looks for repeats](https://github.com/betterleaks/betterleaks/blob/v2.0.3/redact/repeat.go) within a fragment, even before the match that identified the password. By default, `redact` hid only the second copy. If your CI job already has that password in its environment, `redact --secret-env DB_PASSWORD build.log` hides both, even when they arrive on separate lines of a live stream.

## At a glance

With its built-in rules, [`redact` v0.4.2](https://github.com/skyhook-io/redact/releases/tag/v0.4.2) hid **3,121 of 3,457 secrets** across six other projects’ tests. It changed **24 of 1,197 [harmless examples](#harmless-text-changed)** that two AI models agreed contained nothing resembling a credential. We use these tests and public logs to develop the rules.

[CredDetX](#creddetx) tests a different mix of inputs including source code, tickets and chat. There we also check whether the tool covered every character of a secret.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/accuracy-dark.svg">
  <img src="img/accuracy-light.svg" alt="Redact hid 90% of the marked secrets, left all 32,000 Loghub lines unchanged and changed 2.0% of harmless examples. PII-Shield hid 89% and changed 45% of harmless examples.">
</picture>

[Gitleaks](https://github.com/gitleaks/gitleaks) and [detect-secrets](https://github.com/Yelp/detect-secrets) report findings. Our harness replaces the values they report before grading the text. `gitleaks --redact` masks its own reports. We gave the tools plain text without a file path or Git history.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/speed-dark.svg">
  <img src="img/speed-light.svg" alt="Single-core log throughput in MiB/s. Redact 817, goredact 334, mask-go 92.7, PII-Shield 19.8, portcullis 9.19, betterleaks 3.74, Gitleaks 1.47, detect-secrets 0.427, flare-redact 0.208.">
</picture>

Throughput is the best of three runs on one Apple M1 Pro core, using the same generated logs in 64 KiB chunks. Timing excludes setup and CLI startup.

### Results by tool

| Tool | Secrets hidden | Harmless examples changed | Public lines changed | MiB/s |
|---|---:|---:|---:|---:|
| **redact** | **3,121/3,457 (90.3%)** | 24/1,197 (2.0%) | 0 | **817** |
| PII-Shield | 2,788/3,116 (89.5%) | 362/798 (45.4%) | 12,833 | 19.8 |
| flare-redact | 1,956/3,295 (59.4%) | 120/1,188 (10.1%) | 57 | 0.208 |
| Gitleaks | 1,430/3,457 (41.4%) | 12/1,197 (1.0%) | 0 | 1.47 |
| portcullis | 1,005/3,246 (31.0%) | 29/1,122 (2.6%) | 238 | 9.19 |
| detect-secrets | 961/3,457 (27.8%) | 74/1,197 (6.2%) | 1 | 0.427 |
| betterleaks | 628/2,293 (27.4%) | 7/940 (0.7%) | 0 | 3.74 |
| mask-go | 473/2,070 (22.9%) | 10/814 (1.2%) | 0 | 92.7 |
| goredact | 551/3,265 (16.9%) | 16/1,123 (1.4%) | 5 | 334 |

We exclude each tool’s own cases and ours, so the denominators differ. Every tool saw the same 32,000 [Loghub lines](#harmless-text-changed). For accuracy we used goredact’s deep profile and flare-redact’s fixed mask. For speed we used their defaults. [Exact settings](../compare/tools.go) · [Binary sizes and dependencies](#dependencies-and-size)

## Secrets hidden

Read across a row to see how many secrets each tool hid in that suite. The **bold diagonal** shows each tool on its own tests. We exclude those cells and the entire `redact` row from the headline percentages.

| Cases from | Secrets | redact | PII-Shield | betterleaks | flare-redact¹ | goredact² | mask-go | portcullis | detect-secrets | Gitleaks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| redact | 2,051 | **2,051** | 1,591 | 471 | 669 | 247 | 223 | 236 | 393 | 270 |
| PII-Shield | 341 | 243 | **341** | 82 | 154 | 49 | 28 | 17 | 74 | 26 |
| betterleaks | 1,164 | 1,069 | 1,082 | **1,164** | 831 | 435 | 249 | 379 | 498 | 860 |
| flare-redact | 162 | 134 | 133 | 64 | **162** | 14 | 46 | 49 | 48 | 28 |
| goredact | 192 | 184 | 181 | 154 | 170 | **192** | 82 | 70 | 98 | 146 |
| mask-go | 1,387 | 1,308 | 1,338 | 318 | 686 | 42 | **1,387** | 490 | 204 | 357 |
| portcullis | 211 | 183 | 54 | 10 | 115 | 11 | 68 | **211** | 39 | 13 |

<sub>A secret counts as hidden if fewer than four consecutive characters survive. For secrets shorter than 16 characters, the threshold is a quarter of the length, rounded up. [Grading rules](../compare/README.md#how-grading-works)<br>¹ flare-redact uses a fixed mask. Its default mask leaves the start of the token visible.<br>² goredact uses its deep profile, which finds more than the default.</sub>

The goredact and portcullis tests don't mark the exact secret. We use each library's own matches as the answer key for its suite, so both get full marks on the diagonal.

**Gitleaks and betterleaks share many rules.** With all six external sets, masking Gitleaks findings hid 1,430 of 3,457 secrets (41%). Of those, 860 came from betterleaks. Without that set, Gitleaks covered 570 of 2,293 (25%) and `redact` hid 2,052 (89%). This second comparison uses the same cases as the 27% for betterleaks.

PII-Shield hid more secrets on the betterleaks and mask-go sets. Without the portcullis cases it would lead on the combined total. The bigger difference is [how often the tools change harmless text](#harmless-text-changed).

On the same five sets excluding PII-Shield's own, `redact` hid 92% and PII-Shield hid 89%. Giving each of those projects equal weight yields 90% and 78% respectively.

Eight cases contain the same [AWS documentation access key ID](limits.md#public-examples-and-previews). `redact` leaves that example readable. All eight count as misses.

We exclude [one PII-Shield file](../compare/README.md#what-is-fair-and-what-is-not) of generated strings from the table. That favors `redact`. In `event … done`, PII-Shield hid 1,167 of its 1,381 labeled secrets and `redact` hid none. After `password=`, `redact` hid all 1,381.

Common misses include unfamiliar tokens without a field name, truncated tokens, and short session IDs like `sid=abc123`. [Known limits](limits.md)

## Which inputs trigger a finding?

[TruffleHog v3.101.0](https://github.com/trufflesecurity/trufflehog/releases/tag/v3.101.0) runs offline in this test. The fixtures use made-up values, so provider verification is off.

Here we count **inputs**, once each. A scanner counts if it reports anything in the input. `redact` counts if it changes anything. An input with three secrets counts even if the tool only notices one. This is why these numbers differ from the chart.

| Tool | Flagged or changed, of 3,240 inputs with secrets | Flagged or changed, of 1,197 harmless examples |
|---|---:|---:|
| `redact` | 3,000 (92.6%) | 24 (2.0%) |
| Gitleaks | 1,506 (46.5%) | 12 (1.0%) |
| TruffleHog | 418 (12.9%) | 14 (1.2%) |

All three tools see the same text from six external test suites. Many fixtures contain placeholders, short passwords or incomplete tokens that a scanner may intentionally ignore. This test says little about finding live credentials in Git history. [How we counted](../compare/README.md#trufflehog)

## Harmless text changed

| | redact | PII-Shield | betterleaks | flare-redact | goredact | mask-go | portcullis | detect-secrets | Gitleaks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Lines changed, of 32,000 in public logs | **0** | 12,833 | **0** | 57 | 2 | **0** | 238 | 1 | **0** |
| Harmless examples changed | 2.0% | 45% | 0.7% | 10% | **0.2%** | 1.2% | 2.6% | 6.2% | 1.0% |
| All cases expected to stay unchanged | 18% | 79% | 4.4% | 19% | **2.0%** | 7.8% | 7.1% | 12% | 2.8% |

<sub>Each column excludes that tool’s own test cases. This table uses goredact’s default profile. Its deep profile changes 5 public log lines and 1.4% of the examples from the other suites.</sub>

**Public logs.** The 32,000 lines come from 16 [Loghub](https://github.com/logpai/loghub) samples of 2,000 lines each.¹ [Run the same comparison](../compare/README.md#running-the-harness)

**Test cases.** The six external suites contain 3,611 examples that the source projects expect to stay unchanged. Many resemble credentials, including truncated tokens and placeholder passwords. Two AI models from different companies classified the examples independently, without seeing their source or the tools' output. They agreed that 1,197 contained nothing resembling a credential. The table shows both sets. [Labels](../compare/corpus/labels.txt)

`redact` changed 24 of those 1,197 examples. Eleven came from betterleaks. On the same 940 examples from the other five projects, `redact` changed 13 and betterleaks changed 7.

PII-Shield and portcullis also look for personal data. A change we count here can be useful if you want to hide card numbers or other personal information.

<sub>¹ Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. [Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics](https://arxiv.org/abs/2008.06448). ISSRE, 2023.</sub>

## CredDetX

[CredDetX v0.2](https://huggingface.co/datasets/CobuildX-AI/CredDetX/tree/9e2e4e14c25e98395b0a7c1dff1c6e2390e98b69) puts synthetic credentials in logs, config files, code, tickets, documents and chats. The test split has 4,511 texts. We’ve used this dataset to improve `redact`, so these results measure performance on familiar data.

**How often does the whole secret disappear?** The chart counts a secret only if the findings cover every character of its label. If the label spans a database URL, masking just the password gets no credit. The horizontal axis counts labeled lookalikes such as placeholders and hashes that overlap any finding.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/creddetx-dark.svg">
  <img src="img/creddetx-light.svg" alt="TF-IDF covered 75.3% of secrets and touched 14.0% of lookalikes. Redact covered 69.2% and touched 15.9%. Gitleaks covered 34.5% and touched 8.7%.">
</picture>

| Tool | Fully covered / 4,996 | Lookalikes touched / 13,613 | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| TF-IDF classifier | **3,760 (75.3%)** | 1,903 (14.0%) | 40.7% | **81.8%** | 54.4% |
| **redact** | 3,458 (69.2%) | 2,163 (15.9%) | 48.6% | 77.4% | **59.7%** |
| Gitleaks | 1,726 (34.5%) | 1,183 (8.7%) | 58.2% | 37.0% | 45.3% |
| detect-secrets | 1,530 (30.6%) | 2,157 (15.8%) | 38.5% | 34.1% | 36.2% |
| TruffleHog | 632 (12.7%) | **104 (0.8%)** | **75.6%** | 17.7% | 28.7% |
| GLiNER PII | 184 (3.7%) | 381 (2.8%) | 21.0% | 4.2% | 7.1% |

The [official scorer](https://huggingface.co/datasets/CobuildX-AI/CredDetX/blob/9e2e4e14c25e98395b0a7c1dff1c6e2390e98b69/score.py) uses individual findings for precision, recall and F1. It credits partial matches once per secret and counts up to five false positives per text.

**Why does `redact` score higher on F1?** TF-IDF found more secrets. It also flagged more fragments that the scorer couldn’t pair with a secret. If a tool flags three pieces of one key, two can count against its precision. Across all texts the scorer counted 8,850 unmatched findings for TF-IDF and 5,918 for `redact` before applying the cap.

- **Logs.** TF-IDF covered 608 of 774 secrets in full and flagged 390 of 3,050 lookalikes. `redact` covered 588 and flagged 363. Of 985 repeated log IDs, TF-IDF flagged 129 and `redact` flagged 3.
- **Texts without secrets.** TF-IDF flagged 463 of 1,176. `redact` flagged 594.
- **AWS access key IDs.** CredDetX labels them as harmless. We mask them by default, except for the [AWS documentation example](limits.md#public-examples-and-previews). Of 785 such IDs, `redact` flagged 772 and TF-IDF flagged 20. On the other 12,828 lookalikes, `redact` flagged 10.8% and TF-IDF flagged 14.7%.

We used the authors’ [saved predictions](https://huggingface.co/datasets/CobuildX-AI/CredDetX/blob/9e2e4e14c25e98395b0a7c1dff1c6e2390e98b69/data/preds/manifest.json) for the other five entries. Their TF-IDF classifier uses logistic regression trained on the development data. The published run includes no inference timings. [Reproduce the chart and scores](../compare/README.md#creddetx-scoring)

## Other public datasets

| Dataset | What `redact` did |
|---|---|
| [CrossVault transcripts](https://github.com/crossvault/redact-transcripts/tree/9124199939a2c5519f484fbd46b1a77b076094ba/vectors) | Passed 38/66 positive, 7/7 split and 4/7 encoded cases. Changed 2/56 controls. Some cases test personal data. |
| [redact-secret](https://github.com/redact-secret/redact-secret-benchmarks/tree/019a450a4dbecf7d4dc0941b06ca4fbcb726cd0e/fixtures) | Covered 3/4 required secrets and changed 25/131 controls in the draft static fixtures. |
| [Fluent Bit](https://github.com/fluent/fluent-bit/tree/e7117a6d3b8dbec1bc51e73d56793377e80e5fc1/tests) | Changed 0/95 log files. |
| [Censgate](https://github.com/censgate/redact/tree/8f63eb78b946ccecd77a376f7c1038519b579689/crates/redact-core/tests/fixtures/oss-slice) | Changed 3/159 source files. |

Fluent Bit, Censgate and Loghub have no secret labels. A change could be a real credential or a false alarm. [What each check measures](../compare/README.md#evaluate-a-detector-change)

## Services covered

| | Documented coverage |
|---|---|
| **redact** | [316 services by token format](../SERVICES.md#known-by-format), plus tests of named settings for 249 more |
| TruffleHog | [Over 800 secret types](https://github.com/trufflesecurity/trufflehog) |
| betterleaks | 291 services. Up to 164 by format alone, and 127 only with the name of the service beside the key |
| portcullis | 242 patterns, for services and personal data |
| Gitleaks | 222 [default rules](https://github.com/gitleaks/gitleaks/blob/v8.30.1/config/gitleaks.toml), including multiple rules for some services |
| flare-redact | 147 detectors, for services and personal data |
| mask-go | 87 kinds of key |
| goredact | 67 rules |
| detect-secrets | 26 plugins |
| PII-Shield | 7 formats. It mostly goes by how random a value looks |

Service counts and rule counts measure different things. We grouped betterleaks rules by service. The other tools can have several rules for one service or a single rule for a field like `api_key` used by many services. The [connector field tests](../SERVICES.md#connector-fields) count toward the service total in the README. We exclude them from this table and the external benchmark.

## Speed

| | a log line | 64 KiB of logs | 1 MiB of JSON, a list of pods | slowest hostile 64 KiB |
|---|---:|---:|---:|---:|
| **redact** | 0.18 µs | 0.076 ms | 2.5 ms | 5.8 ms |
| goredact | 0.62 µs | 0.19 ms | 3.0 ms | 0.85 ms |
| mask-go | 0.66 µs | 0.67 ms | 6.3 ms | 0.23 ms |
| PII-Shield | 6.6 µs | 3.2 ms | 47 ms | 3.1 ms |
| portcullis | 3.4 µs | 6.8 ms | 78 ms | 5.9 ms |
| betterleaks | 6.5 µs | 17 ms | 160 ms | over 5 s |
| Gitleaks | 53 µs | 43 ms | 261 ms | 116 ms |
| detect-secrets (Python) | 737 µs | 146 ms | over 5 s | 117 ms |
| flare-redact | 608 µs | 300 ms | 4.81 s | 301 ms |

<sub>Apple M1 Pro, macOS ARM64, Go 1.27.4. The first two columns use the best of three runs. The last two time individual inputs with a five-second timeout. [Raw timings](img/timings.csv) · [Benchmark code](../compare/cmd/compare/bench.go)</sub>

We also timed deliberately repetitive inputs such as `key=` thousands of times in a row. On these inputs goredact, mask-go and PII-Shield had a lower worst-case time than `redact`.

## Dependencies and size

| | Linked modules | Modules in its `go.mod` | Added to HTTP server | Added to stdin filter |
|---|---:|---:|---:|---:|
| **redact** | **0** | **0** | 571 KB | 1.47 MB |
| mask-go | 0 | 0 | 267 KB | 334 KB |
| flare-redact | 0 | 0 | 270 KB | 3.39 MB |
| portcullis | 0 | 2 | **119 KB** | 1.68 MB |
| goredact | 0 | 4 | 286 KB | 542 KB |
| PII-Shield | 0 | 13 | 250 KB | 1.87 MB |
| betterleaks | 8 | 67 | 6.19 MB | 10.7 MB |
| Gitleaks | 59 | 74 | 3.96 MB | 7.68 MB |
| detect-secrets | 2 packages (Python) | – | – | – |

We compiled each program with and without the library and subtracted the file sizes. The HTTP server already uses `net/http`, `encoding/json` and `regexp`. The stdin filter reads and writes text. Both builds use Go 1.27.4 on macOS ARM64 with `-trimpath -ldflags="-s -w"`. Sizes use decimal KB and MB.

The [standalone CLI](https://github.com/skyhook-io/redact/releases/tag/v0.4.2) for macOS ARM64 is **3.91 MiB** uncompressed.

The linked module count excludes the library itself. The `go.mod` column counts all `require` entries, including those used only for tests or commands.

<a id="where-we-chose-differently"></a>

## What the built-in rules keep or hide

These examples use the built-in rules. You can supply an otherwise unrecognizable value with `--secret-env` or `WithSecrets`.

| | `redact` | Others |
|---|---|---|
| A key with a character too few | Can hide a truncated key | betterleaks, mask-go and other scanners keep it, as it can't be valid |
| A random string with no format or name | Keeps it because request IDs and commit hashes look similar | PII-Shield hides it |
| Personal data | Keeps it | flare-redact, PII-Shield and portcullis hide some kinds |
| Publishable keys, such as `pk_live_…` | Keeps them because they're public | Some hide them |
| `password=${DB_PASSWORD}` | Keeps the reference | PII-Shield changes part of it and flare-redact hides it |

## When to use another tool

- For [bounded-memory streaming or fixed-width output](https://github.com/baum-ai/goredact/blob/v0.5.0/api.go), try goredact. `redact` buffers incomplete lines and can hold a Kubernetes manifest until it sees the kind.
- To hide [other copies of a detected secret](#when-the-same-password-appears-twice) in the same fragment without supplying its value, try betterleaks.
- To hide personal data as well as credentials, check [flare-redact](https://github.com/flare-collection/flare-redact), [PII-Shield](https://github.com/pii-shield/pii-shield) or [portcullis](https://github.com/docker/portcullis). PII-Shield also masks many random-looking strings, including IDs and hashes.
- To scan Git history, see [Gitleaks](https://github.com/gitleaks/gitleaks), [TruffleHog](https://github.com/trufflesecurity/trufflehog) or [betterleaks](https://github.com/betterleaks/betterleaks). TruffleHog can also verify credentials with the provider.
- For a native JavaScript or Python library, see [flare-redact](https://github.com/flare-collection/flare-redact).

## Reproduce the results

Run `make comparison-report` from the repository root with [these prerequisites](../compare/README.md#release-comparison). This runs all nine tools, including detect-secrets and the full flare-redact suite. The summary, charts, per-suite counts and timings land in `compare/results/release/`. These results use [v0.4.2](https://github.com/skyhook-io/redact/tree/v0.4.2). The [release workflow](https://github.com/skyhook-io/redact/actions/runs/52498484370) also ran on Linux. Compare speeds on the same hardware.

For changes to Redact, `make evaluate BASE=main` reports gains and losses on the six external test suites and [additional datasets](../compare/README.md#evaluate-a-detector-change). [The full CredDetX comparison](../compare/README.md#creddetx-scoring), [binary sizes](#dependencies-and-size), [the six examples](../compare/README.md#try-the-examples) and [TruffleHog](../compare/README.md#trufflehog) run separately.
