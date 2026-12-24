# Security policy

## Report a security issue

**Email [security@skyhook.io](mailto:security@skyhook.io).** Please avoid public issues and pull requests for security reports. If you're unsure whether a problem is sensitive, email us first.

Include the version (`redact --version` or the Go module version), how you used `redact`, what happened and who could be affected. For an agent hook, include the agent and its version too.

Use a small example with **invented data**. Leave out real credentials, production logs and session transcripts, even in email. If a real credential was exposed, revoke or rotate it at the provider.

For a new token format or a false alarm that you can safely discuss in public, see [Contributing](CONTRIBUTING.md).

## What happens to your data

The Go library and CLI redact locally using only the Go standard library and this project's code. They make no network calls, collect no telemetry and never contact a provider to validate a key.

Redaction changes the output. The original input can still exist in memory, files, logs or agent sessions. For example, `redact.Object` returns a copy and leaves the original object untouched.

`redact` helps prevent accidental disclosure. It can [miss secrets](docs/limits.md) and doesn't look for personal data such as names and email addresses. Limit what the person or agent running a command can access in the first place.

## Commands and agents

`redact -c` runs a shell command with your permissions and filters its standard output and standard error. The command can still write files and make network requests. Only pass commands you would run in your shell.

`redact install` changes your agent's settings. Claude Code also uses a shell wrapper. Review the [files it changes and what each hook covers](docs/agents.md) before installing.

The Codex hook filters completed results for the model. Local session files can still hold the original output. To filter a command's output before Codex receives it, use `redact -c`.

## Using redact in a service

- Redact before logging, storing or forwarding a result. Include error messages in that check.
- If redaction fails, withhold the result. Never fall back to the original input.
- Limit the size of untrusted input. `--json` reads the whole document into memory.
- Use a separate `redact.Lines` for each stream. It remembers context across lines.

## Verify a release

After downloading a CLI archive from [GitHub Releases](https://github.com/skyhook-io/redact/releases/latest), use the GitHub CLI to check that it came from this repository. This example verifies the Linux amd64 archive.

```sh
gh attestation verify redact_linux_amd64.tar.gz --repo skyhook-io/redact
```
