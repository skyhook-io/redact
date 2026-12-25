# redact: hide secrets in logs, JSON and Kubernetes YAML

**An open-source Go library and command-line tool that redacts passwords, API keys and tokens before they reach an AI agent, a ticket or a teammate.**

```console
$ kubectl logs my-pod | redact
msg="connect failed" dsn=postgres://app:[REDACTED]@db:5432/orders
DB_PASSWORD=[REDACTED] DB_HOST=db.internal secretName=db-creds
```

It replaces each secret with `[REDACTED]` and keeps the names, hosts, IDs and structure you need to debug.

**Redaction runs locally.** No network calls, no telemetry, no third-party dependencies. It works without configuration.

[Install](#install) · [Usage examples](#use) · [Security and private reporting](SECURITY.md)

<a id="how-it-compares-with-other-redaction-tools"></a>

## How does redact compare with Gitleaks and TruffleHog?

Use [Gitleaks] or [TruffleHog] to find secrets in a repository and its Git history. TruffleHog can also check credentials with the issuing service.

Use `redact` when you need **the original text with secrets masked**. You can pipe the result to an agent or a log collector. `gitleaks stdin --redact` masks findings in its own reports and doesn't pass the input through.

[Betterleaks] also filters logs with `betterleaks redact`. In our [Kubernetes YAML example](#why-we-built-it), `redact` uses `name: DB_PASSWORD` to hide the `value` on the next line. Betterleaks leaves it visible.

`redact` hid **91% of secrets** in six other projects' tests and changed **5 of 32,000 lines** on its first run through [public logs](https://github.com/logpai/loghub).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/accuracy-dark.svg">
  <img src="docs/img/accuracy-light.svg" alt="redact hid 91% of secrets and changed under 0.1% of public log lines and 2.1% of harmless test cases. PII-Shield hid 89% and changed 40% of log lines and 45% of harmless cases. Masking Gitleaks findings hid 41% and changed 1% of harmless cases.">
</picture>

On one Apple M-series core, `redact` processed **931 MiB of logs per second** in 64 KiB chunks.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/speed-dark.svg">
  <img src="docs/img/speed-light.svg" alt="Log throughput in MiB/s on one core. redact 931, goredact 339, mask-go 93, PII-Shield 20, portcullis 9.2, betterleaks 3.7, Gitleaks 1.46, detect-secrets 0.4, flare-redact 0.2.">
</picture>

For Gitleaks and detect-secrets, the benchmark masks the values they report. We measured [TruffleHog findings separately](docs/comparison.md#which-inputs-trigger-a-finding). We tuned `redact` on the test cases and excluded one file of random strings that PII-Shield handles better. [Full results and methodology](docs/comparison.md) · [When to use another tool](docs/comparison.md#when-to-use-another-tool)

- **[Tests across 1,056 services](SERVICES.md).** We recognize standalone token formats for **316 services** and named settings like `DEEPGRAM_API_KEY` for **249 more**. For [491 integrations](SERVICES.md#connector-fields) we test only the listed connector field. These cover 129 distinct field paths such as `api_key`. Each of these rows links to the provider’s docs or code and the connector definition.
- **Kubernetes.** It hides every value in a Secret and passwords in container environment variables, even in plain YAML.
- **Small.** The library adds [about 0.5 MB](docs/comparison.md#dependencies-and-size) to a Go server.

> **Status:** new. Until v1.0, the API may still change.

## Install

```sh
brew install skyhook-io/tap/redact                           # command, on macOS and Linux
go install github.com/skyhook-io/redact/cmd/redact@latest    # command, with Go
go get github.com/skyhook-io/redact                          # library
```

Or take a file for Linux, macOS or Windows from the [latest release](https://github.com/skyhook-io/redact/releases/latest).

**Try it on a log of your own.** This prints where the secrets are and which rule found them, never the secrets:

```console
$ redact --explain app.log
1:41 url-password
2:13 named-value
```

For a silent check in CI, `redact --check app.log` exits **0** if nothing needs redacting, **1** if it would redact something, and **2** on error. With `--json`, changes to spacing and key order do not count.

## Hide values you already know

A CI job may print a password on its own, with no field name or recognizable format. Give `redact` the **environment variable name** and it will also hide the exact value wherever it appears on a line.

```sh
redact --secret-env DB_PASSWORD --secret-env API_TOKEN build.log
```

In Go, use `r.WithSecrets(dbPassword, apiToken)`. Built-in detection stays on. [Examples and limits](docs/recipes.md#how-do-i-hide-a-known-value)

## Compare secrets without printing them

Are all the pods logging the same password? Send all the logs through one `redact --ids` process. Here the first two pods logged the same value and the third logged a different one.

```console
$ kubectl logs -l app=orders --prefix | redact --ids
[pod/orders-1/app] password=[REDACTED-4424be2af91a0d3c]
[pod/orders-2/app] password=[REDACTED-4424be2af91a0d3c]
[pod/orders-3/app] password=[REDACTED-a318f8368cc4350e]
```

**Compare IDs only within one run.** Each run picks a new random key. In Go, share one `redact.NewWithIDs(redact.Config{})` redactor across the streams you want to compare. The default stays `[REDACTED]`. [Go example and limits](docs/recipes.md#how-do-i-tell-if-two-redacted-values-are-the-same)

## Custom rules

If your app writes a credential under a name only your team knows, add it to `fields`. If the token also appears on its own, give it a pattern. Both are optional and the built-in rules stay on.

Save this as `rules.json`:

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

To use the rules automatically, including in agent hooks, put the file at `~/.config/redact/rules.json`. Each invocation reads it again. [Go example, pattern syntax and limits](docs/recipes.md#how-do-i-add-my-own-rules)

## Hide secrets from Claude Code, Codex and other agents

Paste this into your agent:

```text
Read https://raw.githubusercontent.com/skyhook-io/redact/main/docs/agents.md and set up redact for yourself.
```

Or do it yourself:

```sh
redact install claude-code
redact install codex          # then review and trust the hooks in /hooks
redact doctor                 # check local settings and a sample redaction
```

This works on macOS, Linux and WSL. From then on, the agent gets the output of shell commands and the results of MCP tools without the secrets in them, also when a command fails. `redact uninstall ...` undoes it. For opencode there is [a short plugin](docs/agents.md#opencode), and for others [an instruction](docs/agents.md#other-agents).

**Pasting logs into a prompt?** On first install in a terminal, choose [how to handle likely secrets](docs/agents.md#prompt-protection). Press Enter to mask them and continue in Claude Code or block the prompt for editing in Codex. Choose **Off** for tool output only. The installer shows what it masks, blocks and leaves unchecked.

It does not cover files that the agent opens, MCP calls that fail, or in Codex the output of a command that is still running. **[How it works with each agent, and what it doesn't cover](docs/agents.md)**

## Use

**Text**, such as logs, command output and error messages:

```go
redact.Text("login failed: password=hunter2 user=app")
// login failed: password=[REDACTED] user=app

redact.Contains("password=hunter2") // true
```

**Data**, such as parsed JSON, YAML or a Kubernetes object:

```go
safe, err := redact.Object(map[string]any{"user": "app", "password": "hunter2"})
// map[password:[REDACTED] user:app]
```

Use `Object` when you have the structure, as it sees which value belongs to which field. It takes what `encoding/json` and YAML decoders return, such as `map[string]any` or the content of an `unstructured.Unstructured`; convert typed structs first. It returns a copy. On a type it doesn't know you get an error and no data.

**Streams**, even when reads or writes split a secret across chunks:

```go
_, err := io.Copy(dst, redact.NewReader(src))
```

For a logger, wrap its destination with [`redact.NewWriter`](docs/recipes.md#how-do-i-redact-secrets-from-go-logs). Close the wrapper to flush the last line. Both wrappers can hold a Kubernetes manifest until its kind is known.

**Lines** that arrive one by one, such as a log you follow:

```go
var lines redact.Lines // one for each log
for scanner.Scan() {
	fmt.Println(lines.Next(scanner.Text()))
}
```

It remembers the lines before, so it also finds a private key that spans several. It never holds a line back, so it misses the values in the YAML of a Secret that says `kind: Secret` only at the end, as `kubectl` prints it. Use `Text` or the command for that. `Text` sees only what you pass in one call.

Running it twice is safe: what is hidden already stays as it is.

**On the command line:**

```sh
redact app.log > clean.log                               # write to a separate file
kubectl logs -f my-pod | redact                          # line by line, as they come
kubectl get deploy my-app -o json | redact --json        # valid JSON in, valid JSON out
redact --jsonl events.jsonl                              # one JSON value per line
redact -c 'terraform plan'                               # runs a command, and keeps its exit code
```

`--jsonl` applies the same rules as `--json` to each line and writes each result immediately. A blank or invalid line stops the command with its line number. Earlier results stay written. Use `--jsonl --explain` for line numbers, paths and rules, or `--jsonl --check` for a silent check.

**In your own AI agent or MCP server**, at the one place all tool results pass through:

```go
out, err := runTool(ctx, call)
if err != nil {
	return "", errors.New(redact.Text(err.Error())) // errors quote connection strings
}
return redact.Text(out), nil
```

**[Recipes](docs/recipes.md)** for `slog` and other Go loggers, an MCP server, `kubectl`, [GitHub Actions](docs/recipes.md#how-do-i-redact-a-file-in-github-actions), CI output, and text you paste into a chat.

## Why we built it

We make [Radar](https://github.com/skyhook-io/radar), which shows Kubernetes clusters to people and to AI agents. An agent reads logs, manifests and command output directly, and what it reads goes on to a model provider, a transcript and other tools. Nobody looks it over first, and it's full of credentials.

Most rules for finding secrets come from scanners, which search code for keys of a known format, so that someone can revoke them. Text for an agent needs something else:

- **Hide ordinary passwords too,** as in `DB_PASSWORD=hunter2`, and those in Kubernetes objects.
- **Keep what the agent needs** to find the problem: ids, names, references.
- **Be fast and small** enough to run on every response of a server.

None of the tools we tried does all three. goredact, mask-go and portcullis miss ordinary passwords. betterleaks, PII-Shield and flare-redact find them, but not in the environment list of a Kubernetes YAML file, and they take about 40 to 3,800 times as long per line as `redact`. PII-Shield also hides ids and object names.

| | **redact** | [betterleaks] | [PII-Shield] | [flare-redact] | [goredact] | [mask-go] | [portcullis] |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| **Hides the secret in** | | | | | | | |
| a GitHub token in a sentence | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `DB_PASSWORD=hunter2-prod` | ✓ | ✓ | ✓ | ✓ | – | – | – |
| `Authorization: Bearer …` | ✓ | – | ✓ | ✓ | ✓ | – | – |
| `- name: DB_PASSWORD`<br>`  value: hunter2-prod` | ✓ | – | – | – | – | – | – |
| every value in a Kubernetes Secret | ✓ | – | – | – | – | – | – |
| **Keeps** | | | | | | | |
| image digests, trace ids, pod names | ✓ | ✓ | – | ✓ | ✓ | ✓ | ✓ |
| `nextPageToken: …` | ✓ | – | – | – | ✓ | ✓ | ✓ |
| `password=${DB_PASSWORD}` | ✓ | ✓ | – | – | ✓ | ✓ | ✓ |

<sub>With default settings, except that rules for personal data are off in flare-redact and all patterns are on in mask-go, and without a file name, which betterleaks needs for its rule for Kubernetes Secrets. betterleaks, PII-Shield and flare-redact still hide a value in a Secret if its key is one such as `password`.</sub>

## What it hides, and what it doesn't

It finds a secret in one of three ways:

1. **A known format:** tokens, keys and secret addresses from [the service catalog](SERVICES.md#known-by-format), JWTs, private keys, password hashes, signed URLs.
2. **A telling name:** `password=`, `"clientSecret":`, `--token`, `Authorization:`, cookies, connection strings, and commands such as `curl -u` and `mysql -p`.
3. **Structure:** Kubernetes Secrets, environment lists, and blocks that span several lines.

It does **not** hide:

- **Random-looking strings without a known format or a telling name**, such as `deepgram = 3f9a…`. Request ids and commit hashes look the same, and hiding those makes logs useless.
- **Personal data:** names, emails, card numbers, addresses.
- **A few harder cases**, such as the rest of an unquoted password with spaces. [All known limits](docs/limits.md).

You can't add rules of your own yet.

No redactor catches everything. **Limit what an agent can read as well.**

## Questions

**How do I stop Claude Code or Codex from reading my secrets?** `redact install claude-code` or `redact install codex` hides them in shell output and MCP results. For files such as `.env`, use the agent's own settings to deny reading them. [Both, step by step](docs/agents.md)

**Does it send anything anywhere?** No. Redaction happens locally, and `redact` never contacts a provider to check whether a key works. A command you run with `redact -c` still has its usual network access. [How redaction works with commands and agents](SECURITY.md#commands-and-agents)

**Can I use it from Python, JavaScript or a shell script?** Through the command: it reads a file or standard input and writes to standard output.

**Does it clean `kubectl get secret -o yaml`?** Yes, every value, and also the copy of them that `kubectl apply` leaves in the `last-applied-configuration` annotation.

**Is it safe to rely on alone?** No redactor is. Use it as a second layer, and [read what it misses](docs/limits.md).

## Contributing

If you suspect a security issue, [report it privately](SECURITY.md#report-a-security-issue).

Missed a secret, or hid something it shouldn't? Add the line as a test case, with a placeholder for the secret. A new token format is one line of code. See [CONTRIBUTING.md](CONTRIBUTING.md).

[Apache-2.0](LICENSE)

[betterleaks]: https://github.com/betterleaks/betterleaks
[Gitleaks]: https://github.com/gitleaks/gitleaks
[TruffleHog]: https://github.com/trufflesecurity/trufflehog
[PII-Shield]: https://github.com/pii-shield/pii-shield
[flare-redact]: https://github.com/flare-collection/flare-redact
[goredact]: https://github.com/baum-ai/goredact
[mask-go]: https://github.com/koki-develop/mask-go
[portcullis]: https://github.com/docker/portcullis
