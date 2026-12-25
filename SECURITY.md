# Security policy

## Report a security issue

Private reports go to **[security@skyhook.io](mailto:security@skyhook.io)**. The most useful reports include the affected version, the impact and a small example with invented data. Please leave out real credentials and logs.

For new token formats and false alarms, see [Contributing](CONTRIBUTING.md).

## What happens to your data

The Go library and CLI redact locally, with no third-party dependencies, network calls or telemetry. `redact` can [miss secrets](docs/limits.md) and doesn't look for personal data.

`redact.Object` returns a redacted copy on success and `nil` with an error on failure. The original stays untouched in both cases. `redact.Text` returns a string and has no error return.

Redaction does not erase the original data from memory, files or logs. [Known values](docs/recipes.md#how-do-i-hide-a-known-value) stay in memory while the redactor or its streams are in use. Anyone who can submit guesses and see the output can learn whether a value matches.

## Commands and agents

`redact -c` filters standard output and standard error. The command keeps your permissions, including file and network access. It inherits environment variables even when their values are masked in output with `--secret-env`.

`redact install` changes [agent settings](docs/agents.md). Claude Code uses a shell wrapper and a hook. The Codex hook filters completed results for the model. Local Codex session files can still contain the original output.

[Prompt protection](docs/agents.md#prompt-protection) is opt-in. It checks plain text before submission to the model. The client, local history and other hooks can still see the original. Attachments and direct file reads are outside its scope.

## Releases

Release builds check for the latest patch in the selected Go series. When a Go security fix affects the CLI, we publish a new patch release. Applications that import the library use their own Go toolchain.

[Release archives](https://github.com/skyhook-io/redact/releases/latest) have GitHub build attestations. This command verifies the origin of the Linux amd64 archive.

```sh
gh attestation verify redact_linux_amd64.tar.gz --repo skyhook-io/redact
```
