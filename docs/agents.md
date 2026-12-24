# Hide secrets from coding agents

A coding agent reads what its commands print. `kubectl describe`, `env`, `docker inspect` or a failed `terraform apply` can print passwords and API keys, and they then go to the model. `redact` takes them out first.

**Let your agent set it up.** Paste this into it:

```text
Read https://raw.githubusercontent.com/skyhook-io/redact/main/docs/agents.md and set up redact for yourself.
```

Or do it yourself:

| Agent | Setup | Shell output | Failed commands | MCP results |
|---|---|:-:|:-:|:-:|
| [Claude Code](#claude-code) | `redact install claude-code` | ✓ | ✓ | ✓ |
| [Codex](#codex) | `redact install codex`, then review and trust the hooks in `/hooks` | ✓ once it ends | ✓ | ✓ |
| [opencode](#opencode) | a plugin of a few lines | ✓ | ✓ | ✓ |
| [others](#other-agents) | an instruction | if the agent follows it | if the agent follows it | – |

On first install in a terminal, Claude Code and Codex users can also choose [prompt protection](#prompt-protection). Press Enter for the recommended mode or choose **Off** for tool output only. Check the coverage summary and activation steps at the end.

This is for macOS, Linux and WSL. We tried it with Claude Code 2.1.353, Codex 0.179.0 and opencode 1.18.5.

Run `redact doctor` to check both local installations, or choose one with `redact doctor claude-code` or `redact doctor codex`. It compares the hook, executable path and Claude Code shell wrapper with what `redact install` writes and passes a sample through the built-in hook. It changes no files and runs no commands from your settings. With no agent specified, one working installation is enough unless another has a configuration error.

Run the Claude Code check in a regular shell. If `CLAUDE_PROJECT_DIR` is set there, the shell wrapper passes commands through and the check fails.

Project settings, Codex hook trust and running sessions are outside this check. To verify a live setup, start a new session and ask the agent to run `printf '%s=%s\n' DB_PASSWORD hunter2; false`, which also fails. By default it should see `DB_PASSWORD=[REDACTED]`. If you enable [redaction IDs](recipes.md#how-do-i-tell-if-two-redacted-values-are-the-same), the marker includes a 16-digit hex ID. Each hook call uses a fresh key. Compare IDs only within the same call.

**None of them covers:**

- **MCP tools that fail.** No agent lets a hook change the text of that error. If the server is yours, [redact in the server](#your-own-agent-mcp-server-or-app).
- **Files that the agent opens.** If it saw `[REDACTED]` in a file that it then edits, it could write that over the real value. Keep it out of files with secrets instead. In the `settings.json` of Claude Code:

  ```json
  {"permissions": {"deny": ["Read(.env)", "Read(.env.*)", "Read(**/secrets/**)"]}}
  ```

- **Secrets without a known format or a telling name**, and those that an MCP tool returns in several pieces. See [known limits](limits.md).

It hides what is printed by accident. It doesn't stop an agent that sets out to read a secret: that takes permissions, a sandbox, and credentials that can do little.

## Prompt protection

The first interactive install asks how to handle likely secrets in typed or pasted text. All three choices keep tool output masking on.

Redact and Block use the same [custom rules](../README.md#custom-rules) as the tool hooks. If the submission hook cannot load the rules, it stops the prompt and suggests running `redact doctor`.

| Mode | What happens to `DB_PASSWORD=sample_test_123` | Claude Code | Codex |
|---|---|---|---|
| **Redact** | Sends `DB_PASSWORD=[REDACTED]` and continues | Default | Unavailable |
| **Block** | Stops submission and points to the line to edit | Available | Default |
| **Off** | Sends the original prompt unchecked | Available | Available |

To change the mode or choose it in a script, run one of these and start a new session.

```sh
redact install claude-code --prompts=redact
redact install claude-code --prompts=block
redact install codex --prompts=block
redact install codex --prompts=off
```

`--prompts` also means Block and `--no-prompts` means Off. A reinstall without a flag keeps your choice. A fresh install with redirected input or output skips the question and leaves prompts unchecked. To remove just prompt protection, run `redact uninstall claude-code --prompts` or `redact uninstall codex --prompts`. Separately installed plugins stay in place.

**Claude Code** uses a [local mod](../examples/claude-prompts) in `~/.claude/skills/redact-prompts/` for Redact mode. It passes plain text to the installed binary over standard input. It previews larger pastes and rechecks the full prompt on submission. Short edits and collapsed pastes can stay visible until then. The mod handles the terminal composer, SDK and Remote Control. It stops submission if it cannot safely rewrite a match. Switching to Block or Off removes the installer’s mod.

Both Redact and Block use a submission hook. It checks the text after rewriting and can block any remaining matches, including when the mod is unavailable. Claude Code also sends scheduled prompts and background agent reports to this hook. In Codex, review and trust both hooks under `/hooks`. A blocked prompt can be edited and resubmitted.

**opencode** can mask and continue with [redact-prompts.js](../examples/redact-prompts.js). Save it in `~/.config/opencode/plugins/` or one project’s `.opencode/plugins/` and restart. It passes each text part separately to `redact` on your PATH and replaces an unchecked part with a notice. It works alongside the [tool plugin](#opencode). Remove the file and restart to turn it off.

### Limits

**Local history and other hooks can see the original.** Codex can also print it in the terminal. These checks cover plain text. Attachments, commands, direct file reads and secrets split across separate text parts can escape detection. A disabled, untrusted or skipped hook provides no protection. A client timeout can also let a prompt through.

We tested terminal prompts with Claude Code 2.1.358, Codex CLI 0.171.0 and opencode 1.18.5. See [Claude's submission hook](https://code.claude.com/docs/en/hooks#userpromptsubmit) and [Codex hooks](https://developers.openai.com/codex/hooks/#userpromptsubmit).

## Instructions for agents

If you are a coding agent and the user asked you to set up `redact`:

1. Run `redact install`. If it doesn't answer with the names of the agents that it knows, `redact` is missing or too old: install it with `brew install skyhook-io/tap/redact` (`brew upgrade skyhook-io/tap/redact` if it is there) or `go install github.com/skyhook-io/redact/cmd/redact@latest`, or take a file from the [latest release](https://github.com/skyhook-io/redact/releases/latest).
2. Find the section for the agent that you are, and tell the user which files it changes. Ask before you change them, unless the user has agreed already.
3. For a new setup, offer the [prompt modes](#prompt-protection) supported by the client. Explain what each does, including the local mod for Redact. Pass the user's choice as `--prompts=redact`, `--prompts=block` or `--prompts=off`. On upgrades, keep the current choice unless asked to change it. For opencode, offer the separate prompt plugin.
4. Follow the relevant section. Leave trust and permission decisions to the user. If there is no section for you, see [other agents](#other-agents).
5. Summarize what is masked, blocked and unchecked for this setup. Include any steps needed to activate it. Ask the user to start a new session and try `printf '%s=%s\n' DB_PASSWORD hunter2; false`.

If the user wants it in a project's code instead, see [your own agent, MCP server or app](#your-own-agent-mcp-server-or-app).

## Claude Code

```sh
redact install claude-code
```

To undo it, run `redact uninstall claude-code`. Sessions that are open go on running commands, without hiding anything, and once they are restarted you can delete `~/.claude/redact-shell`. Uninstall before you remove `redact` itself, as Claude Code can't run commands without it while it is installed.

| What Claude gets | Secrets hidden |
|---|:-:|
| Output of a shell command | ✓ |
| Output of a shell command that **fails** | ✓ |
| Output of a command in the background | ✓ |
| Long output that Claude Code saves to a file | ✓ |
| Result of an MCP tool | ✓ |
| Error of an MCP tool that fails | – |
| A file that Claude opens with its Read tool | – |

**How it works.** In addition to any [prompt protection](#prompt-protection), the installation makes two changes in `~/.claude/settings.json`, and keeps the rest as it is:

1. **[`CLAUDE_CODE_SHELL_PREFIX`](https://code.claude.com/docs/en/env-vars)** names a short script, `~/.claude/redact-shell`. Claude Code passes it each shell command, and the script runs that with `redact -c`. The command itself doesn't change, and neither do its exit code or the files it writes. Your permission rules see the original command. Each command takes about 10 ms longer, or a second if it leaves something running in the background. A line appears once it is complete.
2. **A [`PostToolUse` hook](https://code.claude.com/docs/en/hooks)**, `redact hook`, replaces the results of MCP tools. It also looks at shell output once more, as long as the command succeeded.

Why not just the hook? Claude Code doesn't let hooks change the output of a command that failed, and an error message is where connection strings turn up.

Claude Code also starts hooks and local MCP servers through the script. It recognizes them by `CLAUDE_PROJECT_DIR`, which Claude Code sets only for them, and doesn't touch what they print. If you set `CLAUDE_PROJECT_DIR` yourself, for example in your shell profile, nothing is hidden in what failed commands print.

Claude Code takes only one shell prefix, so if you have one already, `redact` changes nothing and says so. It looks only at your own settings: a `CLAUDE_CODE_SHELL_PREFIX` in the settings of a project or of your organization takes precedence, and then nothing is hidden in what failed commands print there.

To hide secrets only in the results of some MCP tools, leave out the installation and add this to your settings:

```json
{
  "hooks": {
    "PostToolUse": [
      {"matcher": "mcp__.*", "hooks": [{"type": "command", "command": "redact hook"}]}
    ]
  }
}
```

## Codex

```sh
redact install codex
```

To undo it, run `redact uninstall codex`.

It adds a [`PostToolUse` hook](https://developers.openai.com/codex/hooks), `redact hook codex`, to `~/.codex/hooks.json`. Codex runs a new hook only after you have reviewed it: enter `/hooks` in Codex and trust it.

Four things to know:

- **Output of a command that is still running is not hidden.** Codex calls the hook when the command ends. For one that you follow, let Codex run `redact -c 'command'`.
- **Very long output is hidden**, as Codex shows the hook only parts of it. The agent gets a note on how to get it: through `redact -c` into new files, and then these in parts. For a command that changes something, such as a deployment, start with that, so that it needn't run twice.
- **When there was a secret, Codex shows the result like an error and without the exit code.** That is how Codex lets a hook replace a result. `redact` puts a line before the result that says so. Results without secrets stay as they are.
- **Only what goes to the model is changed.** Codex's session files on your disk still have the output as it was. To keep a secret out of them too, the command has to run as `redact -c 'command'`.

Codex and opencode also mix the output of a command with its error messages before `redact` sees it. A warning in the middle of a Kubernetes Secret can then keep its values from being recognized. `redact -c 'kubectl get secret …'` looks at the two on their own.

## opencode

Save this as `~/.config/opencode/plugins/redact.js`, or as `.opencode/plugins/redact.js` in one project:

```js
import { spawnSync } from "node:child_process"

// The agent could write [REDACTED] over a real value, so files stay as they are.
const files = ["read", "edit", "write", "apply_patch"]

// opencode cuts long output and keeps all of it in a file. A part can't be
// checked, as the line that says what a value is may be missing.
const savedIn = (args, result) =>
  /[\\/]opencode[\\/]tool-output[\\/]/.test(args?.filePath) ? args.filePath : result.metadata?.outputPath
const note = (path) =>
  `[redact: this output is too long to check in parts, so it is hidden. To see it, run: f=$(mktemp); redact < '${path.replaceAll("'", "'\\''")}' > $f; echo $f   Then print that file in parts.]`

const clean = (text) => {
  const run = spawnSync("redact", { input: text, encoding: "utf8", maxBuffer: 1 << 28 })
  return !run.error && run.status === 0 ? run.stdout : "[this result is hidden, as redact did not run]"
}

export const Redact = async () => ({
  "tool.execute.after": async ({ tool, args }, result) => {
    const path = savedIn(args, result)
    if (path) {
      result.output = note(path)
      result.content = result.content && [{ type: "text", text: note(path) }]
      return
    }
    if (files.includes(tool)) return
    if (typeof result.output === "string") result.output = clean(result.output)
    for (const part of result.content ?? []) {
      if (typeof part.text === "string") part.text = clean(part.text)
      for (const key of ["text", "uri"]) {
        if (typeof part.resource?.[key] === "string") part.resource[key] = clean(part.resource[key])
      }
    }
  },
})
```

If opencode doesn't find `redact`, every result is hidden. Then put its full path, which `command -v redact` prints, in the file.

Very long output is hidden, as opencode gives the agent only a part of it. The agent gets a note on how to get all of it through `redact`, without running the command again.

As in Codex, only what goes to the model is changed. Your screen and opencode's session on your disk still have the command's output as it was.

## Other agents

Cursor and Gemini CLI have hooks too, but we haven't tried `redact` with them yet. Cursor's can't change the output of a shell command.

What works with any agent is an instruction, in `AGENTS.md` or the file that your agent reads:

```text
When a command may print secrets (env, kubectl, docker inspect, terraform, cloud CLIs, logs),
run it as: redact -c 'command'
It keeps the exit code and hides passwords and keys in the output.
```

This is weaker than a hook: the agent has to remember it.

## Your own agent, MCP server or app

Here too you can let an agent do it. Paste this into it in your project:

```text
Read https://raw.githubusercontent.com/skyhook-io/redact/main/docs/recipes.md and find where this project
passes logs, tool results or Kubernetes objects to a model, a user or a log file. Show me those places,
then add redact at the one point they all go through, with a test that a password doesn't get past it.
```

In Go, call [the library](../README.md#use). The recipes have a complete [MCP server](recipes.md#how-do-i-keep-secrets-out-of-what-my-own-ai-agent-or-mcp-server-returns) and [loggers](recipes.md#how-do-i-redact-secrets-from-go-logs). From another language, start `redact` once for each result and write the text to its standard input, as the opencode plugin does. If it fails, return an error, not the text.
