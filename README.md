# redact

Redact secrets from logs, config and Kubernetes objects before they reach an AI agent, a ticket or a teammate.

> **Status:** early development. Nothing is released yet, and the API below is a plan.

## Why

AI agents now read logs, manifests and command output directly. Whatever a tool returns goes into the model's context, and often on to a model provider, a transcript and other tools. Nobody looks it over first, the way a person might before pasting a log into a ticket.

That output often contains credentials: a password in a connection string, a token in a request header, an API key in an environment variable.

Blanking out anything that looks suspicious isn't the answer either. An agent debugging a failed deployment needs to see which Secret a pod refers to, which image it runs and which setting is wrong.

`redact` aims to do both: hide the secret values, and keep the names, references and structure that make the output useful.

## Where it fits

- **AI agents and MCP servers:** clean tool results before the model sees them.
- **Sharing by hand:** clean a log or manifest before pasting it into a chat, ticket or pull request.
- **Your own Go services:** clean text before it is logged or sent elsewhere.

## Design goals

- **Fast enough to always leave on.** A few microseconds for a typical log line, so it can run on every tool result and log stream. Benchmarks run in CI.
- **Broad coverage.** Three kinds of detection, because each misses what the others catch:
  - known formats, such as GitHub, AWS and Slack tokens, JWTs and private keys;
  - secrets identified by their name or position, such as `password=`, `Authorization:` headers and passwords in URLs;
  - structure, such as JSON fields, environment variables and Kubernetes Secrets.
- **Few false alarms.** Hiding an image digest or a resource version makes the output less useful, so harmless values are tested as carefully as secrets.
- **No dependencies in the library.** Only Go's standard library, so it's easy to add and review. The CLI may use a YAML parser, kept out of the library's module.
- **Local only.** It makes no network calls.

## Why not an existing tool?

We wanted to use one. In December 2026 we ran seven open source tools on 82 made-up secrets, 28 harmless values and about 67,000 real log lines from Kubernetes clusters, and read their source. Each does its own job well, but each had a drawback that ruled it out for cleaning what an AI agent reads from a cluster:

| Tool | What ruled it out for us |
|---|---|
| [flare-redact](https://github.com/flare-collection/flare-redact) | The closest fit. Its Go engine took about 870 µs per log line. On Kubernetes objects it hid the names of Secrets but left a `DB_PASSWORD` environment value visible. |
| [Betterleaks](https://github.com/betterleaks/betterleaks) | A scanner first. It missed `password=…` when more text followed on the line, and its redaction package brings in eight other modules. |
| [goredact](https://github.com/baum-ai/goredact) | Fast and dependency-free, but text only. It missed several token formats, such as DigitalOcean, Databricks and Atlassian. |
| [mask-go](https://github.com/koki-develop/mask-go) | The fastest, with no false alarms on our logs. It looks for known token formats, so it misses ordinary passwords. |
| [portcullis](https://github.com/docker/portcullis) | It also looks for card numbers and hid Kubernetes resource versions as if they were cards, with no option to turn that off. It has no general rule for passwords. |
| [PII-Shield](https://github.com/pii-shield/pii-shield) | It caught nearly every secret, but changed 38% of our log lines, and still 20% after we raised its threshold. |
| [ferret-scan](https://github.com/awslabs/ferret-scan) | Built for files and documents. It took about 330 µs per log line and missed many token formats. |

None of them handled Kubernetes objects the way we needed: hide the value, keep the reference.

We wrote the test samples ourselves, so treat this as why we made our choice, not as a ranking. These projects are changing quickly, and corrections are welcome.

## Planned interface

```go
redact.Text(s)     // logs, command output, error messages
redact.Object(obj) // JSON-style data, including Kubernetes objects
```

```sh
kubectl logs my-pod | redact
kubectl get deploy my-app -o yaml | redact
```

## What it isn't

- **Not a guarantee.** It lowers the risk of exposing a secret, but no redactor catches everything. Limit what agents can read as well.
- **Not a personal data filter.** It looks for credentials, not names, emails or addresses.
- **Not a repository scanner.** To find secrets in code and git history, use a tool such as [Betterleaks](https://github.com/betterleaks/betterleaks).

## License

[Apache-2.0](LICENSE)
