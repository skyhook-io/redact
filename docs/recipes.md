# Recipes: redact secrets in Go loggers, MCP servers, kubectl and CI

Short, complete answers. Each was run as it stands here. To install the command:

```sh
brew install skyhook-io/tap/redact
# or, with Go:
go install github.com/skyhook-io/redact/cmd/redact@latest
```

## How do I keep secrets out of Claude Code, Codex or opencode?

```sh
redact install claude-code
redact install codex          # then trust the hook: /hooks in Codex
```

[What it does, what it doesn't cover, and other agents](agents.md).

## How do I redact secrets from Go logs?

Wrap the destination of `log/slog`, `log` or any logger that writes text to an `io.Writer`. The writer keeps incomplete lines across writes.

```go
w := redact.NewWriter(os.Stdout)
logger := slog.New(slog.NewJSONHandler(w, nil))
logger.Error("connect failed", "user", "app", "password", "hunter2", "dsn", "postgres://app:hunter2@db/shop")
// {…,"msg":"connect failed","user":"app","password":"[REDACTED]","dsn":"postgres://app:[REDACTED]@db/shop"}
if err := w.Close(); err != nil {
    return err
}
```

Close the writer after the last log message to flush any remaining text. It leaves the destination open. Concurrent writes are serialized, so a logger can share the writer when it writes each record in one call.

If the destination fails, the writer stops forwarding text. Later writes and `Close` return the first error. This matters with `slog`, which doesn't return write errors to the caller.

It also catches secrets that nobody marked as such, for example in an error message from a database driver. For a type of your own that must never be logged, implement [`slog.LogValuer`](https://pkg.go.dev/log/slog#LogValuer) as well.

## How do I keep secrets out of what my own AI agent or MCP server returns?

Redact at the one place that all tool results pass through, not in each tool. In an MCP server with the [official Go SDK](https://github.com/modelcontextprotocol/go-sdk), that is a middleware:

```go
server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		result, err := next(ctx, method, req)
		if err != nil {
			return nil, errors.New(redact.Text(err.Error()))
		}
		if r, ok := result.(*mcp.CallToolResult); ok {
			for _, c := range r.Content {
				if text, ok := c.(*mcp.TextContent); ok {
					text.Text = redact.Text(text.Text)
				}
			}
		}
		return result, nil
	}
})
```

If your tools return `StructuredContent` or your server has resources, redact those too. Where you have the decoded data, use `redact.Object`: it sees which value belongs to which field. [Radar](https://github.com/skyhook-io/radar), a Kubernetes UI with an MCP server, is what `redact` was made for.

## How do I redact secrets from kubectl output before I share it?

```sh
kubectl logs -f my-pod | redact
kubectl describe pod my-pod | redact
kubectl get secret my-secret -o yaml | redact
kubectl get deploy my-app -o json | redact --json
```

In a Secret it hides every value, whatever its key is called, and also the copy that `kubectl apply` leaves in the `kubectl.kubernetes.io/last-applied-configuration` annotation. In a Pod or Deployment it hides the values of variables such as `DB_PASSWORD`, and keeps names, images and references to Secrets:

```yaml
    - name: DB_PASSWORD
      value: [REDACTED]
    - name: LOG_LEVEL
      value: debug
```

## How do I clean a log before I paste it into ChatGPT, Claude or an issue?

```sh
redact < app.log > clean.log
pbpaste | redact | pbcopy        # the clipboard, on macOS
```

To see first what it would hide, and why, without showing the secrets:

```sh
redact --explain < app.log
```

## How do I redact the output of a command or a CI job?

```sh
redact -c './deploy.sh'
```

It writes line by line as the output comes, keeps standard error apart, and exits with the exit code of the command. GitHub Actions and other CI systems mask the secrets that they handed out themselves. This also hides those that the job read from elsewhere.

## Which secrets does it find?

Tokens and keys with a [known format](../SERVICES.md#known-by-format), values with a telling name such as `password`, and Kubernetes Secrets. It does not hide personal data or random strings without a name. [What it misses](limits.md) and [how it compares with other tools](comparison.md) have the details.

## How do I redact a file in GitHub Actions?

The [action](../action.yml) builds the CLI from the same revision as the action. It needs Bash and Go 1.26 or later on the runner. This step creates a separate file in the runner's temporary directory.

```yaml
- uses: skyhook-io/redact@main
  id: clean
  with:
    file: build.log
```

For a JSON document, add `format: json`. A later step in the same job can read the copy from `${{ steps.clean.outputs.file }}`. The action leaves the original in place and never prints or uploads the file. It cannot change output already in the job log.

For reproducible builds, replace `main` with the commit SHA you reviewed.
