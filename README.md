# redact: hide secrets in logs, shell output, JSON and Kubernetes YAML

`redact` masks passwords, API keys and tokens before you share logs with a teammate or an AI agent. Use it as a CLI, a Go library or an agent hook. It runs locally with no third-party dependencies, network calls or telemetry.

```console
$ kubectl logs my-pod | redact
msg="connect failed" dsn=postgres://app:[REDACTED]@db:5432/orders
DB_PASSWORD=[REDACTED] DB_HOST=db.internal secretName=db-creds
```

In our [nine-tool comparison](#benchmarks), `redact` hid **3,121 of 3,457 secrets** in six other projects’ tests and processed **817 MiB/s** of logs on one core.

[Install](#install) · [Go](#use) · [Agent setup](#hide-secrets-from-claude-code-codex-and-other-agents) · [Custom rules](#custom-rules) · [Feature comparison](docs/comparison.md#feature-comparison) · [Benchmarks](#benchmarks) · [Limits](docs/limits.md)

## Install

```sh
brew install skyhook-io/tap/redact
```

With Go 1.26+, run `go install github.com/skyhook-io/redact/cmd/redact@latest`. You can also [download a binary](https://github.com/skyhook-io/redact/releases/latest) for Linux, macOS or Windows.

```sh
redact app.log > clean.log
redact -c 'terraform plan'                  # filter both stdout and stderr
kubectl logs -f my-pod | redact
kubectl get deploy my-app -o json | redact --json
redact --jsonl events.jsonl
```

`redact -c` keeps stdout and stderr separate and returns the command's exit code.

Use `--json` for a single document and `--jsonl` for one JSON value per line. Both match decoded values and preserve the JSON structure. If a JSON Lines record is invalid, the command stops and reports the line number. Earlier records have already been written.

To see which rule matched without printing the log, use `--explain`.

```console
$ echo 'DB_PASSWORD=example' | redact --explain
1:13 named-value
```

For CI, `redact --check app.log` exits **0** if nothing matched, **1** if redaction would change the input, or **2** on error. You can also [make a redacted copy of a file in GitHub Actions](docs/recipes.md#how-do-i-redact-a-file-in-github-actions).

<a id="why-we-built-it"></a>

## Kubernetes logs and manifests

An agent that can read pod logs can see a database password in a connection error even if it can't read a single Kubernetes Secret. [Radar](https://github.com/skyhook-io/radar) uses `redact` to filter Kubernetes data before returning it over MCP.

In a [Deployment](docs/comparison.md#what-the-tools-mask), the password and the log level both sit under `value`. `redact` checks the preceding `name` to decide which one to mask.

```console
$ kubectl get deploy my-app -o yaml | redact
...
        env:
          - name: DB_PASSWORD
            value: [REDACTED]
          - name: LOG_LEVEL
            value: debug
```

## Hide secrets from Claude Code, Codex and other agents

On macOS, Linux or WSL, install the hook for your agent. Start a new session to [check that it works](docs/agents.md#hide-secrets-from-coding-agents).

```sh
redact install claude-code
redact install codex          # then review and trust the hooks in /hooks
redact doctor                 # check local settings with a sample
```

The hooks filter shell output, including failed commands, and successful MCP results before the model reads them. The first interactive install also asks about **typed and pasted prompts**. The recommended setting masks matches and continues in Claude Code, and blocks the prompt for editing in Codex.

**What can still reach the model?**

- [Files the agent reads directly](docs/agents.md#hide-secrets-from-coding-agents), failed MCP calls and secrets the rules miss.
- In Codex, output from commands that are still running.
- Prompts when protection is off. A fresh non-interactive install leaves it off unless you [choose a mode](docs/agents.md#prompt-protection) with `--prompts`. Even with protection on, [attachments and hook timeouts](docs/agents.md#limits) can let secrets through.

To remove the hooks, run `redact uninstall claude-code` or `redact uninstall codex` before removing the binary.

[Let your agent set it up](docs/agents.md) · [opencode plugin](docs/agents.md#opencode) · [Prompt settings](docs/agents.md#prompt-protection)

<a id="use"></a>

## Go library

```sh
go get github.com/skyhook-io/redact
```

```go
import "github.com/skyhook-io/redact"
```

```go
redact.Text("login failed: password=hunter2 user=app")
// login failed: password=[REDACTED] user=app

redact.Contains("password=hunter2") // true
```

| If you have | Use | What to expect |
|---|---|---|
| A log or error message | `redact.Text(s)` | Each call sees only the text you pass in. |
| A decoded JSON or YAML document | `safe, err := redact.Object(obj)` | Returns a copy. Pass maps and slices such as `map[string]any`. Convert typed structs first. |
| A stream | `redact.NewReader(src)` or `redact.NewWriter(dst)` | Handles secrets split across reads and writes. Close the writer to flush the last line. |
| One line at a time | `var lines redact.Lines`, then `lines.Next(s)` | Use one per stream. It remembers earlier lines, including the start of a private key. |

`Lines.Next` emits each line immediately. If a Kubernetes Secret lists `data` before `kind: Secret`, it's too late to mask earlier lines. Use `Object`, `Text` on the complete document, or the stream wrappers for that case.

[Go API](https://pkg.go.dev/github.com/skyhook-io/redact) · [Go loggers](docs/recipes.md#how-do-i-redact-secrets-from-go-logs) · [MCP servers](docs/recipes.md#how-do-i-keep-secrets-out-of-what-my-own-ai-agent-or-mcp-server-returns) · [All recipes](docs/recipes.md)

`redact` uses only the Go standard library and adds [571 KB](docs/comparison.md#dependencies-and-size) to our test server binary. The API may change before v1.0.

## Hide values you already know

A CI job prints `retrying with demo-sparrow`. Nothing in that line tells you `demo-sparrow` is the password. If your job already has it in `DB_PASSWORD`, pass the **variable name** to `redact`.

```console
$ redact --secret-env DB_PASSWORD build.log
retrying with [REDACTED]
```

Repeat `--secret-env` for more values. Matching is exact and case-sensitive. The CLI requires at least six bytes on one line and stops before reading input or running a command if a requested variable is missing or invalid. The flag applies to this run only.

In Go, `WithSecrets` returns a new redactor that keeps the original rules and ID key. [Limits and examples](docs/recipes.md#how-do-i-hide-a-known-value)

```go
var base redact.Redactor
r, err := base.WithSecrets(dbPassword, apiToken)
if err != nil {
    return err
}
fmt.Println(r.Text(logLine))
```

## Compare secrets without printing them

Are the pods using the same password? Pipe their logs through one `redact --ids` process. Here the first two pods logged the same value and the third logged a different one.

```console
$ kubectl logs -l app=orders --prefix --tail=-1 | redact --ids
[pod/orders-1/app] password=[REDACTED-4424be2af91a0d3c]
[pod/orders-2/app] password=[REDACTED-4424be2af91a0d3c]
[pod/orders-3/app] password=[REDACTED-a318f8368cc4350e]
```

Each run generates a fresh key. **Compare IDs only within that run.** Each hook call starts a new one. In Go, reuse the same redactor from `redact.NewWithIDs(redact.Config{})` across the streams you want to compare. [How IDs work](docs/recipes.md#how-do-i-tell-if-two-redacted-values-are-the-same)

## Custom rules

Add a field when you know the name. Add a pattern when your token has a recognizable format and can appear anywhere. Both work alongside the built-in rules.

Save this as `rules.json`.

```json
{
  "fields": ["X-Acme-Auth", "ACME_SIGNING_MATERIAL"],
  "patterns": {"acme": "acme_(live|test)_[A-Za-z0-9]{8,}"}
}
```

```console
$ echo 'X-Acme-Auth: abc' | redact --config rules.json
X-Acme-Auth: [REDACTED]
$ echo 'invalid acme_test_12345678' | redact --config rules.json
invalid [REDACTED]
```

Patterns use Go regular expressions with a fixed prefix of at least three ASCII bytes. Match the entire token. To apply rules automatically, including in agent hooks, save the file at `~/.config/redact/rules.json`. Keep actual secret values out of the file. [Go configuration and rule limits](docs/recipes.md#how-do-i-add-my-own-rules)

<a id="how-it-compares-with-other-redaction-tools"></a>

## How does redact compare with Gitleaks and TruffleHog?

[Gitleaks] and [TruffleHog] find credentials in source code and Git history. TruffleHog can check them with the issuing service. `gitleaks stdin --redact` masks values in its report.

`redact` writes the original text with matching values masked, so you can pipe it straight to a log collector or an agent. [Betterleaks] also filters text. [See how seven Go libraries handle the same log lines and Kubernetes YAML](docs/comparison.md#what-the-tools-mask).

## Benchmarks

[`redact` v0.4.2](https://github.com/skyhook-io/redact/releases/tag/v0.4.2) hid **90.3%** of the marked secrets in six other projects’ test suites. It changed **24 of 1,197** [harmless examples](docs/comparison.md#harmless-text-changed) and left all **32,000** public log lines unchanged.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/accuracy-dark.svg">
  <img src="docs/img/accuracy-light.svg" alt="Redact hid 90% of the marked secrets, left all 32,000 Loghub lines unchanged and changed 2.0% of harmless examples. PII-Shield hid 89% and changed 45% of harmless examples.">
</picture>

On one Apple M1 Pro core, `redact` processed **817 MiB/s** of generated logs in 64 KiB chunks. The next fastest tool, goredact, processed **334 MiB/s**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/speed-dark.svg">
  <img src="docs/img/speed-light.svg" alt="Single-core log throughput in MiB/s. Redact 817, goredact 334, mask-go 92.7, PII-Shield 19.8, portcullis 9.19, betterleaks 3.74, Gitleaks 1.47, detect-secrets 0.427, flare-redact 0.208.">
</picture>

We use these tests and logs to improve the rules. Each tool’s score excludes its own tests, our tests and [one file of generated strings](docs/comparison.md#secrets-hidden). For scanners, we mask the values they report.

On [CredDetX](docs/comparison.md#creddetx), the benchmark’s TF-IDF classifier covered more secrets in full (75.3% vs. 69.2%) and flagged fewer harmless lookalikes (14.0% vs. 15.9%). `redact` made fewer extra predictions, giving it higher precision (48.6% vs. 40.7%) and F1 (59.7% vs. 54.4%). We’ve used this dataset to improve `redact`.

[Feature matrix](docs/comparison.md#feature-comparison) · [Results and methodology](docs/comparison.md#at-a-glance) · [When to use another tool](docs/comparison.md#when-to-use-another-tool)

## What it hides, and what it doesn't

`redact` recognizes token formats, field names such as `API_KEY` and structures such as Kubernetes environment lists. It also handles passwords in URLs, authorization headers, cookies, private keys and signed URLs. [Exact formats and limits](docs/limits.md)

In this example, `redact` keeps the environment variable name and masks the fallback value.

```console
$ echo 'const apiKey = process.env.API_KEY || "demo-9876"' | redact
const apiKey = process.env.API_KEY || "[REDACTED]"
```

Our [tests cover 1,056 services](SERVICES.md). We recognize standalone token formats for **316 services** and named settings for **249 more**. For [491 integrations](SERVICES.md#connector-fields), we test specific connector fields across 129 distinct field paths.

A random string on its own could be a request ID or a password. By default, `redact` keeps it. Use [known values](#hide-values-you-already-know) or [custom rules](#custom-rules) when you know more. It doesn't target personal data such as names, email addresses or card numbers. [Known limits](docs/limits.md)

## Questions

**Does it send anything anywhere?** Redaction runs locally. `redact` never contacts a provider to check a key. A command you run with `redact -c` retains its usual permissions, environment and network access. [Security policy](SECURITY.md#commands-and-agents)

**Can I call it from Python or JavaScript?** Run the CLI as a subprocess. It reads a file or standard input and writes to standard output.

**How should I share a Kubernetes Secret?** Prefer `kubectl get secret my-secret -o json | redact --json`. It recognizes the `data` and `stringData` fields regardless of the key names. [Kubernetes examples](docs/recipes.md#how-do-i-redact-secrets-from-kubectl-output-before-i-share-it) · [YAML limitations](docs/limits.md#text-mode)

**Can I rely on it alone?** No. Restrict what the caller can read and check the result before sharing it. A clean scan only means the rules found nothing.

## Contributing

Found a missed secret or a false positive? [Add a test case](CONTRIBUTING.md) with a placeholder. Please [report security issues privately](SECURITY.md#report-a-security-issue).

[Apache-2.0](LICENSE)

[betterleaks]: https://github.com/betterleaks/betterleaks
[Gitleaks]: https://github.com/gitleaks/gitleaks
[TruffleHog]: https://github.com/trufflesecurity/trufflehog
