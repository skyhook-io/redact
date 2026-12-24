import { spawnSync } from "node:child_process"

// Optional opencode plugin. Only change text in the submitted message.
export const RedactPrompts = async () => ({
  "chat.message": async (_, { parts }) => {
    for (const part of parts) {
      if (part.type !== "text" || !part.text) continue
      const run = spawnSync("redact", ["-"], {
        input: part.text, encoding: "utf8", timeout: 2000, maxBuffer: 8 << 20,
      })
      part.text = !run.error && run.status === 0 && run.stdout
        ? run.stdout
        : "[Redact could not check this text, so it was withheld.]"
    }
  },
})
