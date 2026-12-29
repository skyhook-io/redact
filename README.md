# redact

**Mask secrets in logs, shell output and Kubernetes manifests.** Pipe logs through `redact` before shipping them to a collector, filter tool results before Claude Code or Codex reads them, or call it from Go. It runs locally with zero third-party dependencies.

```console
$ echo 'request_id=8fd2 connect failed: postgres://app:hunter2@db:5432/orders' | redact
request_id=8fd2 connect failed: postgres://app:[REDACTED]@db:5432/orders
```

<a id="why-we-built-it"></a>

We built `redact` for [Radar](https://github.com/skyhook-io/radar), our Kubernetes UI. You can deny an agent access to every Secret in the cluster and still give it the database password when it reads a pod’s crash log. So Radar filters logs and Kubernetes objects before sending them over MCP.

We [benchmarked `redact` against eight other open source tools](#benchmarks). It masked **90.3%** of secrets, compared to **59.4%** for the [next best comparable tool](#comparable-tools).

On a [1 MiB Kubernetes pod list](docs/comparison.md#speed), `redact` took **2.5 ms**. Gitleaks took **261 ms**. For streaming logs, `redact` processed **817 MiB/s on one core**, **2.45×** as fast as the runner-up.

[Install](#install) · [Agent hooks](#hide-secrets-from-claude-code-codex-and-other-agents) · [Go library](#go-library) · [Supported services](SERVICES.md) · [Custom rules](#custom-rules) · [Compare tools](docs/comparison.md#best-for) · [Limits](docs/limits.md)

## Install

```sh
brew install skyhook-io/tap/redact
```

With Go 1.26+, run `go install github.com/skyhook-io/redact/cmd/redact@latest`. You can also [download a binary](https://github.com/skyhook-io/redact/releases/latest) for Linux, macOS or Windows.

```sh
kubectl logs -f my-pod | redact
redact app.log > clean.log
redact -c 'terraform plan'                  # filter both stdout and stderr
kubectl get deploy my-app -o json | redact --json
redact --jsonl events.jsonl
```

`redact -c` keeps stdout and stderr separate and returns the command's exit code.

## Hide secrets from Claude Code, Codex and other agents

On macOS, Linux or WSL, install the hook for your agent. Start a new session to [check that it works](docs/agents.md#hide-secrets-from-coding-agents).

```sh
redact install claude-code
redact install codex          # then review and trust the hooks in /hooks
redact doctor                 # check local settings with a sample
```

The hooks filter output from completed shell commands (including failures) and successful MCP calls before the model reads it. The first interactive install also asks about **typed and pasted prompts**. The recommended setting masks matches and continues in Claude Code, and blocks the prompt for editing in Codex.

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

## What it hides, and what it doesn't

`redact` recognizes token formats, field names such as `API_KEY` and structures such as Kubernetes environment lists. It also handles passwords in URLs, authorization headers, cookies, private keys and signed URLs. [Exact formats and limits](docs/limits.md)

In this example, `redact` keeps the environment variable name and masks the fallback value.

```console
$ echo 'const apiKey = process.env.API_KEY || "demo-9876"' | redact
const apiKey = process.env.API_KEY || "[REDACTED]"
```

Our [tests cover 1,056 services and integrations](SERVICES.md).

- **316 services** have at least one token format `redact` can spot on its own.
- For **249 more**, we test named settings like `DEEPGRAM_API_KEY`.
- For [491 integrations](SERVICES.md#connector-fields), we test 129 distinct field paths. Many connectors use the same name, such as `api_key`.

A string with no recognizable format or field name usually stays visible. It could be a request ID or a password. Use [known values](#hide-values-you-already-know) or [custom rules](#custom-rules) when you know more. It doesn't target personal data such as names, email addresses or card numbers. [Known limits](docs/limits.md)

## Kubernetes logs and manifests

In a Deployment, the password and the log level both sit under `value`. `redact` checks the preceding `name` to decide which one to mask. Of the [seven libraries we tried](docs/comparison.md#what-the-tools-mask), only `redact` masked the password in the `env` list.

```console
$ kubectl get deploy my-app -o yaml | redact
...
        env:
          - name: DB_PASSWORD
            value: [REDACTED]
          - name: LOG_LEVEL
            value: debug
```

## JSON and CI checks

For prefixed logs like `INFO payload={"args":["redis-cli","-a","demoPass42"]}`, pipe the log through `redact`. It masks the password and keeps the prefix and formatting. See [which JSON fields text mode checks](docs/limits.md#text-mode).

Use `--json` for a single document and `--jsonl` for one JSON value per line. Both match decoded values and preserve the JSON structure. If a JSON Lines record is invalid, the command stops and reports the line number. Earlier records have already been written.

To see which rule matched without printing the log, use `--explain`.

```console
$ echo 'DB_PASSWORD=example' | redact --explain
1:13 named-value
```

For CI, `redact --check app.log` exits **0** if nothing matched, **1** if redaction would change the input, or **2** on error. You can also [make a redacted copy of a file in GitHub Actions](docs/recipes.md#how-do-i-redact-a-file-in-github-actions).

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
<a id="how-does-redact-compare-with-gitleaks-and-trufflehog"></a>

## Which tool should I use?

- **Filter logs or agent input** with `redact`. It writes the log back with secrets masked, even on a live stream like `kubectl logs -f`.
- **Find the commit that introduced a secret** with [Gitleaks]. Its `--redact` flag masks values in the scanner’s report.
- **Check whether a credential still works** with [TruffleHog]. It can verify supported credentials with the provider.

[Best tool for each task](docs/comparison.md#best-for) · [Feature matrix](docs/comparison.md#feature-comparison) · [Same inputs, seven libraries](docs/comparison.md#what-the-tools-mask)

## Benchmarks

[`redact` v0.4.2](https://github.com/skyhook-io/redact/releases/tag/v0.4.2) hid **3,121 of 3,457** marked secrets in six other projects’ test suites. It changed **24 of 1,197** [harmless examples](docs/comparison.md#harmless-text-changed) and left all **32,000** public log lines unchanged.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/accuracy-dark.svg">
  <img src="docs/img/accuracy-light.svg" alt="Redact hid 90% of the marked secrets, left all 32,000 Loghub lines unchanged and changed 2.0% of harmless examples. PII-Shield hid 89% and changed 45% of harmless examples.">
</picture>

<a id="comparable-tools"></a>

> Eight tools changed less than 1% of the public log lines. Of those, `redact` led on coverage, followed by flare-redact at 59.4%.
>
> [PII-Shield](docs/comparison.md#why-we-list-pii-shield-separately) also targets personal data and masks more aggressively. It caught **89.5%** of secrets but changed **40%** of the 32,000 log lines. `redact` changed **none**.

### How much time does redaction add?

**Agent tool calls.** When an agent lists pods or fetches logs, it waits for the filter even when there’s nothing to hide. We passed each tool the same [1 MiB JSON list of Kubernetes pods](docs/comparison.md#speed) with no planted secrets. `redact` took **2.5 ms**, betterleaks **160 ms**, Gitleaks **261 ms** and flare-redact **4.81 seconds**. These times cover text processing only, excluding CLI startup and agent hooks.

**Streaming logs.** We fed each tool 64 KiB chunks of generated logs on one Apple M1 Pro core. `redact` processed **817 MiB/s**, goredact **334 MiB/s** and Gitleaks **1.47 MiB/s**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/speed-dark.svg">
  <img src="docs/img/speed-light.svg" alt="Single-core log throughput in MiB/s. Redact 817, goredact 334, mask-go 92.7, PII-Shield 19.8, portcullis 9.19, betterleaks 3.74, Gitleaks 1.47, detect-secrets 0.427, flare-redact 0.208.">
</picture>

We use these tests and logs to improve the rules. Each tool’s score excludes its own tests, our tests and [one file of generated strings](docs/comparison.md#secrets-hidden). For scanners, we mask the values they report.

[Full results and methodology](docs/comparison.md#at-a-glance) · [CredDetX results on code, logs, tickets and chats](docs/comparison.md#creddetx) · [Other public datasets](docs/comparison.md#other-public-datasets)

## Questions

**Does it send anything anywhere?** Redaction runs locally. `redact` never contacts a provider to check a key. A command you run with `redact -c` retains its usual permissions, environment and network access. [Security policy](SECURITY.md#commands-and-agents)

**Can I call it from Python or JavaScript?** Run the CLI as a subprocess. It reads a file or standard input and writes to standard output.

**How should I share a Kubernetes Secret?** Prefer `kubectl get secret my-secret -o json | redact --json`. It recognizes the `data` and `stringData` fields regardless of the key names. [Kubernetes examples](docs/recipes.md#how-do-i-redact-secrets-from-kubectl-output-before-i-share-it) · [YAML limitations](docs/limits.md#text-mode)

**Can I rely on it alone?** No. Restrict what the caller can read and check the result before sharing it. A clean scan only means the rules found nothing.

## Contributing

Found a missed secret or a false positive? [Add a test case](CONTRIBUTING.md) with a placeholder. Please [report security issues privately](SECURITY.md#report-a-security-issue).

[Apache-2.0](LICENSE)

[Gitleaks]: https://github.com/gitleaks/gitleaks
[TruffleHog]: https://github.com/trufflesecurity/trufflehog
