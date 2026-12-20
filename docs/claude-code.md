# Hide secrets from Claude Code

Claude Code reads what your commands print. `kubectl describe`, `env`, `docker inspect` or a failed `terraform apply` can print passwords and API keys, and they then go to the model and into the transcript on your disk. `redact` takes them out first.

```sh
brew install skyhook-io/tap/redact
redact install claude-code
```

To check it, start a new session and ask Claude to run `echo DB_PASSWORD=hunter2`. It should see `DB_PASSWORD=[REDACTED]`.

To undo it: `redact uninstall claude-code`. Do that before you remove `redact` itself, as Claude Code can't run commands without it.

## What it covers

We tried each of these with Claude Code 2.1.353:

| What Claude gets | Secrets hidden |
|---|:-:|
| Output of a shell command | ✓ |
| Output of a shell command that **fails** | ✓ |
| Output of a command in the background | ✓ |
| Long output that Claude Code saves to a file | ✓ |
| Result of an MCP tool | ✓ |
| Error of an MCP tool that fails | – |
| A file that Claude opens with its Read tool | – |

- **Files.** If Claude saw `[REDACTED]` in a file that it then edits, it could write that over the real value. So `redact` leaves files alone. Keep Claude out of those with secrets instead, with rules in the same `settings.json`:

  ```json
  {"permissions": {"deny": ["Read(./.env)", "Read(./.env.*)", "Read(./secrets/**)"]}}
  ```

- **MCP tools that fail.** Claude Code doesn't let a hook change the text of an error. If the server is yours, [redact in the server](recipes.md#how-do-i-keep-secrets-out-of-what-my-own-ai-agent-or-mcp-server-returns).
- **Secrets without a known format or a telling name.** See [known limits](limits.md).

It hides what is printed by accident. It doesn't stop an agent that sets out to read a secret: that takes permissions, a sandbox, and credentials that can do little.

## How it works

It makes two changes in `~/.claude/settings.json`, and keeps the rest as it is:

1. **[`CLAUDE_CODE_SHELL_PREFIX`](https://code.claude.com/docs/en/env-vars)** names a short script, `~/.claude/redact-shell`. Claude Code passes it each shell command, and the script runs that with `redact -c`. The command itself doesn't change, and neither do its exit code or the files it writes. Your permission rules see the original command. Each command takes about 10 ms longer, or a second if it leaves something running in the background.
2. **A [`PostToolUse` hook](https://code.claude.com/docs/en/hooks)**, `redact hook`, replaces the results of MCP tools.

Why not just the hook? Claude Code doesn't let hooks change the output of a command that failed, and an error message is where connection strings turn up.

Claude Code also starts hooks and local MCP servers through the script. It recognizes them by `CLAUDE_PROJECT_DIR`, which Claude Code sets only for them, and doesn't touch what they print.

It works on macOS and Linux, and in WSL. Claude Code takes only one shell prefix, so if you have one already, `redact` changes nothing and says so.

## Only the hook

If you want to set it up yourself, or only for some MCP servers, leave out the installation and add this to your settings:

```json
{
  "hooks": {
    "PostToolUse": [
      {"matcher": "mcp__.*", "hooks": [{"type": "command", "command": "redact hook"}]}
    ]
  }
}
```
