# redact: hide secrets in logs, JSON and Kubernetes YAML

**An open-source Go library and command-line tool that redacts passwords, API keys and tokens before they reach an AI agent, a ticket or a teammate.**

```console
$ kubectl logs my-pod | redact
msg="connect failed" dsn=postgres://app:[REDACTED]@db:5432/orders
DB_PASSWORD=[REDACTED] DB_HOST=db.internal secretName=db-creds
```

It replaces each secret with `[REDACTED]` and keeps what you need to debug: names, hosts, ids, structure. We ran it against seven similar tools, on public logs and on those projects' own test cases. It is:

- **The fastest on logs and JSON.** It reads about 1 GB of logs per second on one laptop core, 0.14 µs for a line. That's 3 times as much as the next best, and 10 to 4,600 times as much as the others.
- **The most thorough.** It hides 91% of the secrets in the other projects' own tests. Only one other comes close, with 89%. The rest hide 59% or less.
- **Quiet.** It changed **5** of 32,000 lines of [public logs](https://github.com/logpai/loghub) that we had never tried it on. The one tool that hides about as much changed 12,833.
- **The broadest.** It knows the keys of **304 services** by their format, anywhere in a text, and of **249 more** by the name of their setting, such as `DEEPGRAM_API_KEY` ([the list](SERVICES.md)). The next longest list of the eight covers 291.
- **Made for Kubernetes.** In plain YAML text, it's the only one of the eight that hides every value in a Secret and the passwords in a container's environment.
- **Small, with zero dependencies.** Two functions and one type, nothing to `require` in its `go.mod`, no network calls, nothing to configure. It adds half a megabyte to a Go server.

[The numbers](#how-it-compares-with-other-redaction-tools) are below, with their fine print. See also the [charts](docs/comparison.md#at-a-glance) and [where other tools win](docs/comparison.md#when-to-use-another-tool).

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
$ redact --explain < app.log
1:41 url-password
2:13 named-value
```

## Hide secrets from Claude Code, Codex and other agents

Paste this into your agent:

```text
Read https://raw.githubusercontent.com/skyhook-io/redact/main/docs/agents.md and set up redact for yourself.
```

Or do it yourself:

```sh
redact install claude-code
redact install codex          # then trust the hook: /hooks in Codex
```

This works on macOS, Linux and WSL. From then on, the agent gets the output of shell commands and the results of MCP tools without the secrets in them, also when a command fails. `redact uninstall ...` undoes it. For opencode there is [a short plugin](docs/agents.md#opencode), and for others [an instruction](docs/agents.md#other-agents).

It does not cover files that the agent opens, MCP calls that fail, or in Codex the output of a command that is still running. **[How it works with each agent, and what it doesn't cover](docs/agents.md)**

## Use

**Text**, such as logs, command output and error messages:

```go
redact.Text("login failed: password=hunter2 user=app")
// login failed: password=[REDACTED] user=app
```

**Data**, such as parsed JSON, YAML or a Kubernetes object:

```go
safe, err := redact.Object(map[string]any{"user": "app", "password": "hunter2"})
// map[password:[REDACTED] user:app]
```

Use `Object` when you have the structure, as it sees which value belongs to which field. It takes what `encoding/json` and YAML decoders return, such as `map[string]any` or the content of an `unstructured.Unstructured`; convert typed structs first. It returns a copy. On a type it doesn't know you get an error and no data.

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
kubectl logs -f my-pod | redact                          # line by line, as they come
kubectl get deploy my-app -o json | redact --json        # valid JSON in, valid JSON out
redact -c 'terraform plan'                               # runs a command, and keeps its exit code
```

**In your own AI agent or MCP server**, at the one place all tool results pass through:

```go
out, err := runTool(ctx, call)
if err != nil {
	return "", errors.New(redact.Text(err.Error())) // errors quote connection strings
}
return redact.Text(out), nil
```

**[Recipes](docs/recipes.md)** for `slog` and other Go loggers, an MCP server, `kubectl`, CI output, and text you paste into a chat.

## Why we built it

We make [Radar](https://github.com/skyhook-io/radar), which shows Kubernetes clusters to people and to AI agents. An agent reads logs, manifests and command output directly, and what it reads goes on to a model provider, a transcript and other tools. Nobody looks it over first, and it's full of credentials.

Most rules for finding secrets come from scanners, which search code for keys of a known format, so that someone can revoke them. Text for an agent needs something else:

- **Hide ordinary passwords too,** as in `DB_PASSWORD=hunter2`, and those in Kubernetes objects.
- **Keep what the agent needs** to find the problem: ids, names, references.
- **Be fast and small** enough to run on every response of a server.

None of the tools we tried does all three. goredact, mask-go and portcullis miss ordinary passwords. betterleaks, PII-Shield and flare-redact find them, but not in the environment list of a Kubernetes YAML file, and they take about 45 to over 4,000 times as long as `redact`. PII-Shield also hides ids and object names.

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

## How it compares with other redaction tools

We ran eight tools on the same input: the test cases that six of the projects wrote for themselves, and public logs.

| | **redact** | PII-Shield | betterleaks | flare-redact | goredact | mask-go | portcullis | [detect-secrets] |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Secrets hidden in the _other_ projects' tests¹ | **91%** | 89% | 27% | 59% | 17% | 23% | 31% | 28% |
| Lines changed, of 32,000 in public logs² | 5 | 12,833 | 0 | 57 | 5 | 0 | 238 | 1 |
| Harmless text changed in those tests³ | 2.8% | 45% | 0.7% | 10% | 1.4% | 1.2% | 2.6% | 6.2% |
| Time for a line of logs | **0.14 µs** | 6.4 µs | 6.4 µs | 600 µs | 0.68 µs | 0.64 µs | 3.4 µs | 740 µs |
| Dependencies it brings⁴ | **0** | 0 | 8 | 0 | 0 | 0 | 0 | 2 |
| Added to a Go server⁴ | 0.5 MB | 0.3 MB | 6.0 MB | 0.3 MB | 0.3 MB | 0.3 MB | 0.2 MB | Python |

<sub>Each tool has one setting in the whole table, the one that hides most: the deep profile of goredact, a fixed mask for flare-redact.<br>¹ Each tool is left out of the count for its own cases, and ours are left out for all. This is no blind test: we read what we missed there while writing `redact`. One large file of PII-Shield, random strings without a name, is not in it; PII-Shield hides 85% of those, and `redact` none.<br>² The 16 samples of [Loghub](https://github.com/logpai/loghub). The 5 are from the first time we ran `redact` on them. They were all one kind of line, which we have fixed since, so a new run changes none.<br>³ Of 1,197 cases in which two AI models, who knew nothing of the tools, saw nothing like a credential. Each tool's own are left out here too. The [other cases](docs/comparison.md#harmless-text-changed) are mostly keys of a wrong length and placeholders.<br>⁴ Modules compiled into your program, and what they add to a server that already uses `net/http`, `encoding/json` and `regexp`.</sub>

In short: `redact` and PII-Shield hide the most, but PII-Shield changes 40% of ordinary log lines. The tools that leave logs alone hide a third of the secrets or less, except for flare-redact, which takes over 4,000 times as long. Four of the tools, goredact, betterleaks, mask-go and portcullis, make fewer mistakes than `redact` on the harmless text in the tests.

**[Full results](docs/comparison.md)**, with the method, what is unfair about it, and when another tool is the better choice.

## What it hides, and what it doesn't

It finds a secret in one of three ways:

1. **A known format:** tokens, keys and secret addresses of 304 services, JWTs, private keys, password hashes, signed URLs.
2. **A telling name:** `password=`, `"clientSecret":`, `--token`, `Authorization:`, cookies, connection strings, and commands such as `curl -u` and `mysql -p`.
3. **Structure:** Kubernetes Secrets, environment lists, and blocks that span several lines.

It does **not** hide:

- **Random-looking strings without a known format or a telling name**, such as `deepgram = 3f9a…`. Request ids and commit hashes look the same, and hiding those makes logs useless.
- **Personal data:** names, emails, card numbers, addresses.
- **A few harder cases**, such as the rest of an unquoted password with spaces. [All known limits](docs/limits.md).

You can't add rules of your own yet.

No redactor catches everything. **Limit what an agent can read as well.**

## Questions

**Is it a secret scanner?** No. Scanners such as betterleaks search code and git history, so that you can revoke what leaked. `redact` cleans text on its way out, and also hides ordinary passwords, which have no known format.

**How do I stop Claude Code or Codex from reading my secrets?** `redact install claude-code` or `redact install codex` hides them in shell output and MCP results. For files such as `.env`, use the agent's own settings to deny reading them. [Both, step by step](docs/agents.md)

**Does it send anything anywhere?** No. It makes no network calls, and it doesn't check whether a key works.

**Can I use it from Python, JavaScript or a shell script?** Through the command: it reads standard input and writes standard output.

**Does it clean `kubectl get secret -o yaml`?** Yes, every value, and also the copy of them that `kubectl apply` leaves in the `last-applied-configuration` annotation.

**Is it safe to rely on alone?** No redactor is. Use it as a second layer, and [read what it misses](docs/limits.md).

## Contributing

Missed a secret, or hid something it shouldn't? Add the line as a test case, with a placeholder for the secret. A new token format is one line of code. See [CONTRIBUTING.md](CONTRIBUTING.md).

[Apache-2.0](LICENSE)

[betterleaks]: https://github.com/betterleaks/betterleaks
[PII-Shield]: https://github.com/pii-shield/pii-shield
[flare-redact]: https://github.com/flare-collection/flare-redact
[goredact]: https://github.com/baum-ai/goredact
[mask-go]: https://github.com/koki-develop/mask-go
[portcullis]: https://github.com/docker/portcullis
[detect-secrets]: https://github.com/Yelp/detect-secrets
