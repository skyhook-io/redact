# Comparing secret redaction tools for logs and Kubernetes

We gave seven Go libraries the same [Kubernetes YAML](#what-the-tools-mask). Only `redact` masked the password under `name: DB_PASSWORD`. When we [printed a password twice](#when-the-same-password-appears-twice) and labelled only the second copy, only betterleaks hid both.

All seven libraries return masked text. The [benchmarks](#at-a-glance) also include findings from Gitleaks and detect-secrets. We ran [TruffleHog separately](#which-inputs-trigger-a-finding).

[Features](#feature-comparison) · [Example inputs](#what-the-tools-mask) · [Accuracy](#secrets-hidden) · [False positives](#harmless-text-changed) · [Speed](#speed) · [Dependencies](#dependencies-and-size) · [Reproduce the results](#reproduce-the-results)

## Feature comparison

We compared the Go API in `redact` v0.4.0 with six other libraries. [See the exact versions](../compare/go.mod).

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

The charts show the [results published in `22f61cb`](https://github.com/skyhook-io/redact/blob/22f61cbc600d9d2f5bf5a43f170ace479cddb2c9/docs/comparison.md). They measure the built-in rules before we added [nine token rules](https://github.com/skyhook-io/redact/pull/23), custom rules, known values and IDs.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/accuracy-dark.svg">
  <img src="img/accuracy-light.svg" alt="Secrets hidden, public log lines changed and harmless test cases changed, for nine tools. redact hides 91 percent, and changes 5 of 32,000 log lines and 2.1 percent of the harmless cases. PII-Shield hides 89 percent, and changes 40 percent of the log lines and 45 percent of the harmless cases. The others hide 59 percent or less. betterleaks changes the fewest harmless cases, 0.7 percent. The tables below have all numbers.">
</picture>

[Gitleaks](https://github.com/gitleaks/gitleaks) and [detect-secrets](https://github.com/Yelp/detect-secrets) report findings. Our harness replaces the values they report before grading the text. `gitleaks --redact` masks its own reports. We gave the tools plain text without a file path or Git history.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/speed-dark.svg">
  <img src="img/speed-light.svg" alt="Log throughput in MiB/s on one core. redact 931, goredact 339, mask-go 93, PII-Shield 20, portcullis 9.2, betterleaks 3.7, Gitleaks 1.46, detect-secrets 0.4, flare-redact 0.2.">
</picture>

We timed the same generated logs in 64 KiB chunks on one Apple M-series core and took the best of three rounds. Timing excludes setup and CLI startup.

### Results by tool

The accuracy chart and summary use goredact's deep profile and a fixed mask for flare-redact. The speed chart uses the balanced profile and default mask respectively. See [the exact settings](../compare/tools.go).

| | **redact** | PII-Shield | betterleaks | flare-redact | goredact | mask-go | portcullis | [detect-secrets](https://github.com/Yelp/detect-secrets) | Gitleaks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Secrets hidden in the _other_ projects' tests¹ | **91%** | 89% | 27% | 59% | 17% | 23% | 31% | 28% | 41% |
| Lines changed, of 32,000 in public logs² | 5 | 12,833 | 0 | 57 | 5 | 0 | 238 | 1 | 0 |
| Harmless text changed in those tests³ | 2.1% | 45% | 0.7% | 10% | 1.4% | 1.2% | 2.6% | 6.2% | 1.0% |
| Time for a line of logs | **0.16 µs** | 6.3 µs | 6.5 µs | 601 µs | 0.68 µs | 0.65 µs | 3.4 µs | 760 µs | 52 µs |
| Dependencies it brings⁴ | **0** | 0 | 8 | 0 | 0 | 0 | 0 | 2 | 59 |
| Added to a Go server⁴ | 0.5 MB | 0.3 MB | 6.0 MB | 0.3 MB | 0.3 MB | 0.3 MB | 0.2 MB | Python | 4.0 MB |

<sub>¹ We exclude each tool's own cases and exclude ours for everyone. We tuned `redact` on these tests and [left out one file of random strings](#secrets-hidden) that favors PII-Shield.<br>² The first run on 32,000 lines from [Loghub](#harmless-text-changed), before we fixed the five false positives.<br>³ Of 1,197 cases that two AI models judged to contain nothing like a credential, excluding each tool's own cases.<br>⁴ For Go tools, we count only modules compiled into the program. We measured the increase in binary size on a server that already uses `net/http`, `encoding/json` and `regexp`.</sub>

## Secrets hidden

Read across a row to see how many secrets each tool hid in that suite. The **bold diagonal** shows each tool on its own tests. We exclude those cells and the entire `redact` row from the headline percentages.

| Cases from | Secrets | redact | PII-Shield | betterleaks | flare-redact¹ | goredact² | mask-go | portcullis | detect-secrets | Gitleaks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| redact | 1,584 | **1,584** | 1,276 | 413 | 528 | 218 | 216 | 233 | 246 | 242 |
| PII-Shield | 341 | 250 | **341** | 82 | 154 | 49 | 28 | 17 | 74 | 26 |
| betterleaks | 1,164 | 1,069 | 1,082 | **1,164** | 831 | 435 | 249 | 379 | 498 | 860 |
| flare-redact | 162 | 135 | 133 | 64 | **162** | 14 | 46 | 49 | 48 | 28 |
| goredact | 192 | 184 | 181 | 154 | 170 | **192** | 82 | 70 | 98 | 146 |
| mask-go | 1,387 | 1,308 | 1,338 | 318 | 686 | 42 | **1,387** | 490 | 204 | 357 |
| portcullis | 211 | 183 | 54 | 10 | 115 | 11 | 68 | **211** | 39 | 13 |

<sub>A secret counts as hidden if fewer than four consecutive characters survive. For secrets shorter than 16 characters, the threshold is a quarter of the length, rounded up. [Grading rules](../compare/README.md#how-grading-works)<br>¹ flare-redact uses a fixed mask. Its default mask leaves the start of the token visible.<br>² goredact uses its deep profile, which finds more than the default.</sub>

The goredact and portcullis tests don't mark the exact secret. We use each library's own matches as the answer key for its suite, so both get full marks on the diagonal.

The [1,584 secrets in our suite](https://github.com/skyhook-io/redact/pull/23) include 13 added after the chart was published.

**Gitleaks and betterleaks share many rules.** With all six external sets, masking Gitleaks findings hid 1,430 of 3,457 secrets (41%). Of those, 860 came from betterleaks. Without that set, Gitleaks covered 570 of 2,293 (25%) and `redact` hid 2,060 (90%). This second comparison uses the same cases as the 27% for betterleaks.

PII-Shield hid more secrets on the betterleaks and mask-go sets. Without the portcullis cases it would lead on the combined total. The bigger difference is [how often the tools change harmless text](#harmless-text-changed).

On the same five sets excluding PII-Shield's own, `redact` hid 92% and PII-Shield hid 89%. Giving each of those projects equal weight yields 90% and 78% respectively.

**What favors `redact`?** We tuned it on these suites. We excluded [one PII-Shield file](../compare/README.md#what-is-fair-and-what-is-not) that labels 1,381 generated strings as secrets. In isolation, PII-Shield hid 1,167 and `redact` hid none. We usually want to keep strings like these in logs because they often identify requests or commits. After `password=`, `redact` hid all 1,381.

Common misses include unfamiliar tokens without a field name, truncated tokens, and short session IDs like `sid=abc123`. [Known limits](limits.md)

## Which inputs trigger a finding?

We also ran [TruffleHog v3.101.0](https://github.com/trufflesecurity/trufflehog/releases/tag/v3.101.0) offline. It reports findings and can check credentials with their providers. Our fixtures use made-up values, so we disabled verification.

Here we count **inputs**, once each. A scanner counts if it reports anything in the input. `redact` counts if it changes anything. An input with three secrets counts even if the tool only notices one. This is why these numbers differ from the chart.

| Tool | Flagged or changed, of 3,240 inputs with secrets | Flagged or changed, of 1,197 harmless inputs |
|---|---:|---:|
| `redact` | 3,008 (92.8%) | 25 (2.1%) |
| Gitleaks | 1,506 (46.5%) | 12 (1.0%) |
| TruffleHog | 418 (12.9%) | 14 (1.2%) |

All three saw the same text from six external test suites. We tuned `redact` on those suites. Many fixtures contain placeholders, short passwords or incomplete tokens that a scanner may intentionally ignore. This test says little about finding live credentials in Git history. [How we counted](../compare/README.md#trufflehog)

## Harmless text changed

| | redact | PII-Shield | betterleaks | flare-redact | goredact | mask-go | portcullis | detect-secrets | Gitleaks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Lines changed, of 32,000 in public logs | 5 | 12,833 | **0** | 57 | 2 | **0** | 238 | 1 | **0** |
| Harmless test cases changed, of 1,197 | 2.1% | 45% | 0.7% | 10% | **0.2%** | 1.2% | 2.6% | 6.2% | 1.0% |
| _Tuned on by us:_ lines changed, of 56,162 in our own logs | 0 | 19,042 | 0 | 2 | 0 | 0 | 1,194 | 6 | – |
| _Mostly look like a secret:_ all 3,611 harmless test cases | 19% | 79% | 4.4% | 19% | **2.0%** | 7.8% | 7.1% | 12% | 2.8% |

<sub>goredact with its default profile. The deep one changes 5 public log lines, 1.4% of the test cases and 119 lines of our logs.</sub>

**Public logs.** We used 16 [Loghub](https://github.com/logpai/loghub) samples of 2,000 lines each.¹ All five changes on our first run were Android window identifiers such as `token=Token{a64f992 …`. The table keeps the first result because we adjusted the rule after seeing these logs. [How to repeat the run](../compare/README.md#running-the-harness)

**Our own logs.** We used logs from our Kubernetes clusters while tuning `redact`. We can't publish them and didn't run Gitleaks on them.

**Test cases.** The projects expect 3,611 examples to stay unchanged. Many resemble credentials, including truncated tokens and placeholder passwords. Two AI models from different companies classified the examples independently, without seeing their source or the tools' output. They agreed that 1,197 contained nothing resembling a credential. The table shows both sets. [Labels](../compare/corpus/labels.txt)

`redact` changed 25 of those 1,197 examples. Betterleaks contributed 12 of the 25. On the same 940 examples from the other five projects, `redact` changed 13 and betterleaks changed 7.

PII-Shield and portcullis also look for personal data. A change we count here can be useful if you want to hide card numbers or other personal information.

<sub>¹ Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. [Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics](https://arxiv.org/abs/2008.06448). ISSRE, 2023.</sub>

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
| **redact** | 0.16 µs | 0.07 ms | 2.4 ms | 5.3 ms |
| goredact | 0.62 µs | 0.2 ms | 3.2 ms | 0.8 ms |
| mask-go | 0.65 µs | 0.7 ms | 6.3 ms | 0.2 ms |
| portcullis | 3.4 µs | 6.8 ms | 77 ms | 5.8 ms |
| PII-Shield | 6.3 µs | 3.1 ms | 49 ms | 3.1 ms |
| betterleaks | 6.5 µs | 17 ms | 159 ms | over 5 s |
| Gitleaks | 52 µs | 43 ms | 260 ms | 114 ms |
| flare-redact | 598 µs | 294 ms | 4.7 s | 298 ms |
| detect-secrets (Python) | 760 µs | 164 ms | over 5 s | 143 ms |

<sub>On one core of an Apple M-series laptop. goredact with its default profile, flare-redact with its default mask.</sub>

We also timed deliberately repetitive inputs such as `key=` thousands of times in a row. On these inputs goredact, mask-go and PII-Shield had a lower worst-case time than `redact`.

## Dependencies and size

The [original size measurements](https://github.com/skyhook-io/redact/blob/22f61cbc600d9d2f5bf5a43f170ace479cddb2c9/docs/comparison.md#dependencies-and-size) show how much each library added to a compiled Go program. They predate v0.4.0.

| | Modules it brings into your program | Modules in its `go.mod` | Adds to a Go server | Adds to a bare program |
|---|---:|---:|---:|---:|
| **redact** | **0** | **0** | 480 KB | 911 KB |
| mask-go | 0 | 0 | 276 KB | 309 KB |
| flare-redact | 0 | 0 | 313 KB | 3.0 MB |
| portcullis | 0 | 2 | **182 KB** | 1.4 MB |
| goredact | 0 | 4 | 295 KB | 328 KB |
| PII-Shield | 0 | 13 | 294 KB | 1.6 MB |
| betterleaks | 8 | 66 | 6.0 MB | 10 MB |
| Gitleaks | 59 | 74 | 4.0 MB | 7.5 MB |
| detect-secrets | 2 packages (Python) | – | – | – |

<sub>Built with Go 1.27 for macOS on ARM, with `-trimpath -ldflags="-s -w"`. The server already uses `net/http`, `encoding/json` and `regexp`. The bare program only reads its input and prints it. Modules in `go.mod` that aren't compiled in are there for tests and commands. They add no code, but tools that check dependencies may list them.</sub>

## Where we chose differently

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

The [comparison harness](../compare/README.md) tests your checkout. For the version behind the charts, use a checkout of [`22f61cb`](https://github.com/skyhook-io/redact/tree/22f61cbc600d9d2f5bf5a43f170ace479cddb2c9). For all six external suites, [clone the pinned flare-redact release](../compare/README.md#running-the-harness) first. Its Go module omits the fixtures for 162 of the 3,457 secrets. Then run from the repository root with Go 1.27.4 or later.

```sh
cd compare
go run ./cmd/compare -src flare-redact=/path/to/flare-redact
```

The harness writes per-suite counts and timings to `results/RESULTS.md` and `results/results.json`. To get the headline detection rate, sum the hidden counts and divide by the total secrets across the included suites. Exclude our suite and the tool's own suite. We measured binary sizes separately. [Run the six examples](../compare/README.md#try-the-examples) on v0.4.0 to check the examples table.

See the [setup instructions](../compare/README.md#running-the-harness) to include the detect-secrets scanner or run against public logs. [TruffleHog runs separately](../compare/README.md#trufflehog).
