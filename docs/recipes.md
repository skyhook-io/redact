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
redact install codex          # then review and trust the hooks in /hooks
```

[What it does, what it doesn't cover, and other agents](agents.md).

## How do I hide a known value?

```console
$ printf 'retrying with demo-sparrow now\n' | DEMO=demo-sparrow redact --secret-env DEMO
retrying with [REDACTED] now
```

Repeat `--secret-env NAME` for each variable. Names start with an ASCII letter or underscore and may also contain digits, dots and hyphens. The CLI reads those variables once. It exits 2 before reading input or starting a command if a name is invalid, a variable is missing or a value fails validation. Each value must be at least **6 bytes**. The flag works with `--check`, `--explain`, `--ids`, `--json`, `--jsonl` and `-c`. It applies only to that invocation. Agent hooks and rules files don't discover environment variables.

In Go, pass values directly. A zero-value redactor is ready to use.

```go
var base redact.Redactor
r, err := base.WithSecrets("demo-sparrow", "demo-finch")
if err != nil {
    return err
}
fmt.Println(r.Text("retrying with demo-sparrow now")) // retrying with [REDACTED] now
```

`WithSecrets` returns a new redactor with the same rules and ID key. The original is unchanged. Each Go value must be at least **3 bytes**. Both interfaces accept up to **100 distinct values totaling 64 KiB**, including previous calls. Values must be valid UTF-8. CR, LF and values that conflict with a redaction marker are rejected.

- Matching is case-sensitive, including inside longer words. A short value can hide ordinary text. Touching and overlapping matches share one marker and ID. Matches entirely inside an existing marker are ignored.
- Text and `-c` match literal bytes on one line. Escaping, encoding, splitting or changing a value can leave it visible. A writer buffers across writes until a line ends or the writer closes.
- `Object`, `--json` and `--jsonl` check decoded strings and hide an entire matching number. Booleans and nulls stay unchanged. A match in a key stops processing with an error because renaming keys could discard data. Earlier JSON Lines records may already have been written. A string containing embedded JSON can be hidden as a whole.
- Built-ins and custom rules still run. `--explain` calls an explicit match `known-value`. The [security policy](../SECURITY.md) covers how long values are held.

## How do I tell if two redacted values are the same?

Pipe the logs through `redact --ids` together. It works with text, `--json`, `--jsonl` and `-c`. A single `-c` command uses the same key for stdout and stderr. The output of `--check` and `--explain` stays the same.

In Go, reuse the same redactor across calls. Each reader, writer or line stream keeps its own parsing state.

```go
r, err := redact.NewWithIDs(redact.Config{})
if err != nil {
    return err
}
fmt.Println(r.Text("pod-a password=example123"))
fmt.Println(r.Text("pod-b password=example123")) // same ID
fmt.Println(r.Text("pod-c password=example456")) // different ID
```

To enable IDs by default, including in hooks, set `"ids": true` in `~/.config/redact/rules.json`. The file can contain just `{"ids":true}`. Use `--ids=false` to turn them off for one command. **Each hook call gets a new key.** A marker already present in the input can come from an earlier run.

Each ID is the first 16 hex digits of HMAC-SHA-256 over the bytes being hidden. The random 32-byte key lives in memory for one invocation or Go redactor. No lookup table or saved key. IDs reveal when values repeat. Anyone who can feed guesses to that same redactor and see the output can compare them. Keep separate users or trust boundaries on separate redactors.

Compare the exact matched text. A connection string and its decoded password can differ in escaping. Touching matches share one marker. A multiline value can be hidden in fragments, so matching IDs on one line say nothing about the rest. The text private-key detector keeps plain markers. `Lines.Next` also returns a plain marker for each continuation line that the stream would otherwise remove. IDs can collide and input can contain a literal marker. Don't use them to verify credentials.

## How do I add my own rules?

In Go, compile once and share the redactor between goroutines. The library never reads config files.

```go
r, err := redact.New(redact.Config{
    Fields: []string{"X-Acme-Auth", "ACME_SIGNING_MATERIAL"},
    Patterns: map[string]string{"acme": `acme_(live|test)_[A-Za-z0-9]{8,}`},
})
if err != nil {
    return err
}
fmt.Println(r.Text("invalid acme_test_12345678")) // invalid [REDACTED]
```

Use `r.Contains`, `r.Object`, `r.NewReader` and `r.NewWriter` like their package equivalents. For line-by-line input, use a separate `r.NewLines()` for each stream.

For the CLI, [the JSON example](../README.md#custom-rules) works with text, `--json`, `--jsonl`, `--explain`, `--check` and `-c`. Use `--config file` to select that file instead of your home file. No project config is loaded automatically. Keep real secrets out of the file. Use short names for your patterns since they appear in diagnostics and `--explain`.

- **Fields** match whole names ignoring ASCII case. Use 3 to 256 ASCII letters, digits, dots, hyphens or underscores with at least one letter or digit and no final dot. The rule hides the value even if it looks like an ordinary word. Text understands assignments, headers, quoted fields and common Kubernetes name/value pairs. For parsed data use `Object` or `--json`. They handle numbers and strings, including scalar array elements and a nested `value` field. For name/value pairs, a field also matches the last segment of a name like `/prod/ACME_SIGNING_MATERIAL`. The paired value key can be `value`, `newValue` or `attribute_value`. They leave booleans, nulls, empty strings and the redaction marker alone. A field rule won't catch an unlabeled copy elsewhere.
- **Patterns** use [Go regexp syntax](https://pkg.go.dev/regexp/syntax). Each must start with a fixed prefix of at least three ASCII bytes that [LiteralPrefix](https://pkg.go.dev/regexp#Regexp.LiteralPrefix) can extract. For example, `acme_[a-z]+` works. A leading `(?i)` or `[a-z]+` gives no fixed prefix. Use a distinctive prefix. Every line containing it runs the expression. In structured mode patterns scan string values. For numeric values use a field rule. Matches are single-line and non-overlapping per pattern, and the whole match is hidden. Use `{8,}` for a variable length token. A fixed `{8}` leaves any extra characters visible. Escape backslashes in JSON. Use up to 1,024 bytes per expression and 1 to 64 characters per pattern name from the field alphabet. Patterns matching `[REDACTED]` itself are rejected. On a second pass, matches entirely inside an existing ID marker are ignored. Matches that extend outside it still apply.
- **Limits** are 50 fields and patterns combined and 64 KiB per file. Files need at least one rule or the `ids` setting. Unknown settings, duplicate keys, duplicate field names and invalid rules stop the command before it processes input or starts a shell. Config errors exit 2 in filter and command modes. Hooks hide the result on config errors. If the default file is absent or the home directory is unset, the CLI uses built-ins only. A broken symlink to the file or either config directory, or a permissions error, stops the CLI. Use `--config file` to select a readable file instead.
- **Agent hooks** read `~/.config/redact/rules.json` under the agent's own home directory. Run `redact doctor` to see which rules file your terminal uses. Try a synthetic value inside the agent, for example ask it to run `echo ACME_SIGNING_MATERIAL=demo`. Expect `ACME_SIGNING_MATERIAL=[REDACTED]` by default. Existing [agent limitations](agents.md) still apply.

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
