# redact compared with Gitleaks, betterleaks, PII-Shield, flare-redact, goredact, mask-go, portcullis and detect-secrets

We ran nine tools that find or hide secrets on the same input: our own test cases, those that six of the other projects wrote for themselves, and logs. This page has the results, what they mean, and what is unfair about them. [compare/](../compare) has the code, the versions and settings, and how we grade. To run it yourself:

```sh
cd compare && go run ./cmd/compare
```

Without more flags this leaves out detect-secrets and the cases of flare-redact, which need a checkout of those projects. [compare/README.md](../compare/README.md) says how to add them.

## At a glance

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/accuracy-dark.svg">
  <img src="img/accuracy-light.svg" alt="Secrets hidden, public log lines changed and harmless test cases changed, for nine tools. redact hides 91 percent, and changes 5 of 32,000 log lines and 2.1 percent of the harmless cases. PII-Shield hides 89 percent, and changes 40 percent of the log lines and 45 percent of the harmless cases. The others hide 59 percent or less. betterleaks changes the fewest harmless cases, 0.7 percent. The tables below have all numbers.">
</picture>

**What we measure for scanners.** [Gitleaks](https://github.com/gitleaks/gitleaks) and detect-secrets report findings. Our harness masks the values they report before grading the text. Gitleaks’ `--redact` flag masks its own reports. It doesn't return a cleaned copy of the input. These results measure text filtering without a file path or Git history.

The unfilled part of each bar in the first column shows how many secrets stay readable. The other two columns show how often each tool hides harmless text.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/speed-dark.svg">
  <img src="img/speed-light.svg" alt="Log throughput in MiB/s on one core. redact 931, goredact 339, mask-go 93, PII-Shield 20, portcullis 9.2, betterleaks 3.7, Gitleaks 1.46, detect-secrets 0.4, flare-redact 0.2.">
</picture>

We timed the libraries on one Apple M-series core using the same generated logs in 64 KiB chunks. The best of three rounds counts. Setup and CLI startup are excluded.

### Results by tool

The accuracy chart and the table below use goredact's deep profile and a fixed mask for flare-redact. The speed chart above uses their defaults.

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

| Cases from | Secrets | redact | PII-Shield | betterleaks | flare-redact¹ | portcullis | goredact² | mask-go | detect-secrets | Gitleaks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| this project | 1,571 | **1,571** | 1,263 | 413 | 520 | 233 | 217 | 216 | 246 | 242 |
| betterleaks | 1,164 | 1,069 | 1,082 | **1,164** | 831 | 379 | 435 | 249 | 498 | 860 |
| goredact | 192 | 184 | 181 | 154 | 170 | 70 | **192** | 82 | 98 | 146 |
| mask-go | 1,387 | 1,308 | 1,338 | 318 | 686 | 490 | 42 | **1,387** | 204 | 357 |
| portcullis | 211 | 183 | 54 | 10 | 115 | **211** | 11 | 68 | 39 | 13 |
| flare-redact | 162 | 135 | 133 | 64 | **162** | 49 | 14 | 46 | 48 | 28 |
| PII-Shield | 341 | 250 | **341** | 82 | 154 | 17 | 49 | 28 | 74 | 26 |

<sub>A secret counts as hidden if less than four characters in a row are left, or less than a quarter of a short one. ¹ With a fixed mask. By default it shows the start of a token, and the numbers are lower. ² Its deep profile, which finds more than the default. goredact and portcullis don't say where the secret is in their own cases, so we count what the library itself finds there, and it can only get all of them.</sub>

**Gitleaks and betterleaks share many rules.** With all six external sets, masking Gitleaks findings hid 1,430 of 3,457 secrets (41%). Of those, 860 came from betterleaks. Without that set, Gitleaks covered 570 of 2,293 (25%) and `redact` hid 2,060 (90%). This second comparison uses the same cases as the 27% for betterleaks.

For tools with their own cases, look at the other rows. There `redact` hides the most on the cases of four projects. On those of betterleaks and mask-go, PII-Shield hides a few more. It hides whatever looks random, and the next table shows the price. The two are close: without the cases of portcullis, PII-Shield would be slightly ahead in the sum of the others.

Each tool is judged on a slightly different mix in the chart, as it is left out for its own cases. The order at the top stays the same if each is compared with `redact` on the same cases only (PII-Shield 89%, `redact` 92%), and if each project counts the same, however many cases it has (PII-Shield 78%, `redact` 90%).

**This is no blind test.** We read what we missed in those cases and added what made sense. The other projects never saw ours.

**One file is left out, in our favor.** PII-Shield has a test file of generated strings that no name describes, 1,381 of them labelled as secrets. It hides 1,167 of those, and `redact` none, because in a log such strings are mostly ids and hashes. After `password=`, `redact` hides them all.

What `redact` still misses there is mostly strings with no known format and no telling name, truncated test tokens, or several in a row, such as `cio0123…cio0123…`, short session ids such as `sid=abc123`, and public values beside a hidden secret. [Known limits](limits.md) has the kinds that matter outside of tests.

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

| | redact | goredact | mask-go | betterleaks | flare-redact | detect-secrets | portcullis | PII-Shield | Gitleaks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Lines changed, of 32,000 in public logs | 5 | 2 | **0** | **0** | 57 | 1 | 238 | 12,833 | **0** |
| Harmless test cases changed, of 1,197 | 2.1% | **0.2%** | 1.2% | 0.7% | 10% | 6.2% | 2.6% | 45% | 1.0% |
| _Tuned on by us:_ lines changed, of 56,162 in our own logs | 0 | 0 | 0 | 0 | 2 | 6 | 1,194 | 19,042 | – |
| _Mostly look like a secret:_ all 3,611 harmless test cases | 19% | **2.0%** | 7.8% | 4.4% | 19% | 12% | 7.1% | 79% | 2.8% |

<sub>goredact with its default profile. The deep one changes 5 public log lines, 1.4% of the test cases and 119 lines of our logs.</sub>

**The public logs** are the 16 samples of [Loghub](https://github.com/logpai/loghub), 2,000 lines each, from systems such as Hadoop, OpenStack, Linux, Android and Windows.¹ The 5 of `redact` are from the first time we ran it on them, before it could be tuned on them. They were all one kind of line, in which Android prints the number of a window as `token=Token{a64f992 …`. We have fixed that since, so a new run changes no line. The table keeps the 5, as the other tools had no such chance. [compare/README.md](../compare/README.md) says how to repeat the run.

**Our own logs** were not part of the Gitleaks run. They come from our Kubernetes clusters, and we can't publish them. We fixed what `redact` got wrong there while we wrote it, and the other tools had no such chance. So its zero says little.

**The test cases** are 1,197 that the other projects expect to stay as they are, and that have nothing in them like a credential. Again each tool is left out for its own, as nobody fails those. The projects have 3,611 harmless cases in all, but two thirds of them look like a secret: a key with a character too few, `API_KEY=short`, `password = "changeme"`. They check that a scanner reports only keys that can be valid. For a redactor, hiding such a key is no mistake, as it may be a real one that was cut off. The last row has them in.

To tell the two kinds apart, two AI models from different companies read every case, in random order, without knowing which project it came from or what any tool does with it. We count only those in which both saw nothing like a credential. The labels are in [compare/corpus/labels.txt](../compare/corpus/labels.txt).

**Some calls are debatable.** The original labels stay fixed. If the models disagreed, the case is marked `unclear` and counts only in the last row. Even among the 1,197 they agreed on, an empty private key block or a shell variable with a default can be worth hiding. We count every change to those cases, including these.

`redact` changed 25 of 1,197 cases. Of those 25, 12 come from betterleaks' own tests. On the same 940 cases from the other five projects, `redact` changed 13 and betterleaks changed 7. We fixed some of our mistakes after reading these cases, as we did with the secrets.

PII-Shield also hides personal data such as card and phone numbers, and whatever looks random, such as ids and hashes. Some of its users want just that, and it has no setting to turn it off. portcullis hides personal data too, and takes some long numbers for it. In flare-redact we turned that part off.

<sub>¹ Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. [Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics](https://arxiv.org/abs/2008.06448). ISSRE, 2023.</sub>

## Services covered

| | What it has rules for |
|---|---|
| **redact** | **554 services:** 305 by the format of their key alone, and 249 by the name of their setting, each with a test |
| betterleaks | 291 services. Up to 164 by format alone, and 127 only with the name of the service beside the key |
| portcullis | 242 patterns, for services and personal data |
| Gitleaks | 222 [default rules](https://github.com/gitleaks/gitleaks/blob/v8.30.1/config/gitleaks.toml), including multiple rules for some services |
| flare-redact | 147 detectors, for services and personal data |
| mask-go | 87 kinds of key |
| goredact | 67 rules |
| detect-secrets | 26 plugins |
| PII-Shield | 7 formats. It mostly goes by how random a value looks |

Only for betterleaks did we sort the rules by service, as its list is the only one that comes near. The others have fewer rules than `redact` has services, and often several rules for one service. Most of these tools also have a general rule for names such as `api_key`, so they hide keys of services that they don't list. So does `redact`.

Scanners for repositories that we didn't run can have longer lists. [TruffleHog](https://github.com/trufflesecurity/trufflehog) says that it knows over 800 kinds of secret. It reports leaked keys, and doesn't clean a text.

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

Hostile input is made to be slow, such as `key=` thousands of times over. What matters most there is that time grows with the length of the input and no faster, which a test checks for every rule of `redact`.

## Dependencies and size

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

<sub>Built with Go 1.27 for macOS on ARM, with `-trimpath -ldflags="-s -w"`. The server already uses `net/http`, `encoding/json` and `regexp`; the bare program only reads its input and prints it. Modules in `go.mod` that aren't compiled in are there for tests and commands. They add no code, but tools that check dependencies may list them.</sub>

Most of these libraries are small, and `redact` isn't the smallest: its half megabyte is the rules for services, names and Kubernetes. What counts more for a library that sees your secrets is the first column, as every module is code that someone has to trust and update.

## Where we chose differently

Some differences aren't errors of either side. The tools answer different questions.

| | `redact` | Others |
|---|---|---|
| A key with a character too few | Hides it: it may be a real one, cut off | betterleaks, mask-go and other scanners keep it, as it can't be valid |
| A random string with no format or name | Keeps it: request ids and commit hashes look the same | PII-Shield hides it |
| Personal data | Keeps it | flare-redact, PII-Shield and portcullis hide some kinds |
| Publishable keys, such as `pk_live_…` | Keeps them: they are made to be public | Some hide them |
| `password=${DB_PASSWORD}` | Keeps it: it shows where the value comes from | PII-Shield and flare-redact hide it |

## When to use another tool

- **Your own rules, or a choice of what to hide:** [Gitleaks](https://github.com/gitleaks/gitleaks), [betterleaks](https://github.com/betterleaks/betterleaks), [flare-redact](https://github.com/flare-collection/flare-redact), [goredact](https://github.com/baum-ai/goredact).
- **Personal data:** [flare-redact](https://github.com/flare-collection/flare-redact), [PII-Shield](https://github.com/pii-shield/pii-shield), [portcullis](https://github.com/docker/portcullis).
- **Anything that looks random**, at the price of ids and hashes: [PII-Shield](https://github.com/pii-shield/pii-shield).
- **Secrets in source code and git history:** [Gitleaks](https://github.com/gitleaks/gitleaks), [TruffleHog](https://github.com/trufflesecurity/trufflehog), [betterleaks](https://github.com/betterleaks/betterleaks), [detect-secrets](https://github.com/Yelp/detect-secrets).
- **JavaScript or Python:** [flare-redact](https://github.com/flare-collection/flare-redact).
