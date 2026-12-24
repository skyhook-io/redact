import { strict as assert } from "node:assert"
import { spawnSync } from "node:child_process"
import { test } from "node:test"
import { register } from "./claude-prompts/hooks/register.js"
import { RedactPrompts } from "./redact-prompts.js"

const log = "HTTP 503\nDB_PASSWORD=sample_test_123"
const clean = "HTTP 503\nDB_PASSWORD=[REDACTED]"

// Run the real CLI on PATH, supplying the mod's process and editor APIs.
const client = {
  process: {
    run([bin, ...args], { stdin }) {
      const r = spawnSync(bin, args, { input: stdin, encoding: "utf8" })
      return { exitCode: r.status, stdout: r.stdout }
    },
  },
  ui: { toast() {} },
}
const handlers = {}
register((name, handle) => ({
  catch(recover) {
    handlers[name] = async (event, api = client) => {
      const next = e => e
      try {
        return await handle(api, event, next)
      } catch {
        return recover(api, event, next)
      }
    }
  },
}))

test("preview uses the surrounding draft and only changes the paste", async () => {
  const text = "DB_PASSWORD=\nHTTP 503"
  const edit = { text, start: 12, end: 12, inputText: "sample_test_12345" }
  const apply = handlers["prompt.edit"]
  assert.deepEqual(await apply(edit), { ...edit, inputText: "[REDACTED]" })
  assert.equal((await apply({ ...edit, inputText: "abc" })).inputText, "abc")
})

test("submission rechecks the full text and refuses unsafe rewrites", async () => {
  const submit = handlers["prompt.submit"]
  const prompt = { origin: { kind: "composer" }, text: log }
  assert.deepEqual(await submit(prompt), { ...prompt, text: clean })
  assert.deepEqual(await submit({ ...prompt, text: "hello" }), { ...prompt, text: "hello" })
  assert.ok((await submit({ ...prompt, attachments: [{}] })).drop)
  for (const result of [{ exitCode: 1 }, { exitCode: 0, stdout: "short", isStdoutTruncated: true }]) {
    const api = { process: { run: () => result } }
    assert.ok((await submit(prompt, api)).drop)
  }
})

test("opencode rewrites text only and withholds it if redact cannot run", async t => {
  const plugin = await RedactPrompts()
  const file = { type: "file", url: "file:///example" }
  const parts = [{ type: "text", text: log }, file, { type: "text", text: "hello" }]
  await plugin["chat.message"]({}, { parts })
  assert.deepEqual(parts, [{ type: "text", text: clean }, file, { type: "text", text: "hello" }])
  const path = process.env.PATH
  t.after(() => { process.env.PATH = path })
  process.env.PATH = "/nonexistent"
  parts[0].text = log
  await plugin["chat.message"]({}, { parts })
  assert.match(parts[0].text, /withheld/)
  assert.ok(!parts[0].text.includes("sample_test_123"))
})
