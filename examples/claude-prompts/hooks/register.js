// Send text on stdin, never in a command line or a diagnostic.
async function sanitize($, text) {
  const r = await $.process.run(["redact", "-"], { stdin: text, timeoutMs: 2000 })
  if (r.exitCode !== 0 || r.isStdoutTruncated || (text && !r.stdout)) {
    throw new Error("Redact could not check this text.")
  }
  return r.stdout
}

export function register(on) {
  // In a catch handler, once next.called is true, Claude replays the
  // previous result. It ignores the argument and never dispatches again.
  // Claude can combine a burst of keystrokes into one edit. Leave small
  // edits alone and check the entire prompt at submission, including pastes
  // that Claude expanded from a placeholder.
  on("prompt.edit", async ($, e, next) => {
    if (e.key || (e.inputText.length < 16 && !e.inputText.includes("\n"))) return next(e)
    // Include the existing draft in case someone typed "password=" first.
    // Only replace the insertion. Leave other edits to the submission check.
    const left = e.text.slice(0, e.start)
    const right = e.text.slice(e.end)
    const draft = left + e.inputText + right
    if (/^\s*[!/]/.test(draft)) return next(e)
    const clean = await sanitize($, draft)
    if (clean === draft || !clean.startsWith(left) || !clean.endsWith(right) ||
        clean.length < left.length + right.length) return next(e)
    const inputText = clean.slice(left.length, clean.length - right.length)
    $.ui.toast("Redact masked likely secrets")
    return next({ ...e, inputText })
  }).catch(($, e, next) => {
    if (next.called) return next(e)
    $.ui.toast("Redact will retry when you submit")
    return next(e)
  })

  on("prompt.submit", async ($, e, next) => {
    if (!["composer", "sdk", "bridge"].includes(e.origin.kind)) return next(e)
    const text = await sanitize($, e.text)
    if (text === e.text) return next(e)
    if (e.command || e.isMeta || e.attachments?.length) {
      return { drop: "Redact blocked a prompt it could not safely rewrite." }
    }
    $.ui.toast("Redact masked likely secrets")
    return next({ ...e, text })
  }).catch(($, e, next) => next.called ? next(e) : { drop: "Redact could not check this prompt." })
}
