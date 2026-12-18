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
