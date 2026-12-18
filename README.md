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
