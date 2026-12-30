# What redact does not hide: known limits

What `redact` leaves readable although it may be a secret. Some of it is on purpose, because the rule that would catch it hides too much else. Know of another one? [Add it as a test case](../CONTRIBUTING.md).

[Custom rules](recipes.md#how-do-i-add-my-own-rules) can cover private field names or token formats. A pattern only hides what it matches on one line. For JSON, use `--json` to match decoded string values and preserve valid JSON.

**Custom fields in positional arguments**. A field named `internal_ref` matches `--internal_ref=abc`. It won't match `--internal_ref abc` or the two separate strings in `["--internal_ref","abc"]`, even with `--json`. A token pattern can cover those values if they have a recognizable prefix.

## Public examples and previews

Redact can miss shortened tokens. For GitHub prefixes like `ghp_` and Stripe `sk_` or `rk_` live and test keys, it hides a preview with at least eight letters or digits after the prefix followed by three or more stars or bullets. It hides an attached suffix too. Exactly three stars on each side of a full-length token count as Markdown emphasis, so a word after those stars stays readable. Shorter fragments, ellipses and other prefixes such as `github_pat_` can pass through. Use `--json` for bullets written as `\u2022`. With `--ids`, the ID depends on the exact bytes hidden.

Redact leaves the [AWS documentation ID](https://docs.aws.amazon.com/cli/latest/userguide/welcome-examples.html) `AKIAIOSFODNN7EXAMPLE` readable on its own. A password field or an explicit rule can still mask it. To test your installation, use `DB_PASSWORD=hunter2`.

Redact also recognizes Stripe publishable keys in fields like `STRIPE_PUB_KEY`, Twilio’s `Account SID:` label and previews like `masked_token=********aK23`. A preview needs a masked or preview label, at least eight stars or bullets and exactly four trailing letters or digits. Register the value if you use it as a credential.

## No format and no telling name

[Known values](recipes.md#how-do-i-hide-a-known-value) can cover these cases when your application or CI job already has the exact secret.

- **Django debug tables.** For `csrftoken`, `csrfmiddlewaretoken` and `sessionid`, Redact looks for a quoted value after a pipe or on the next line, allowing one blank line. It recognizes 32 or 64 alphanumeric characters for CSRF tokens and 32 lowercase letters or digits for session IDs. Custom cookie names and formats may pass through.
- **A random-looking string on its own**, such as `deepgram = 3f9a…`. It has the same shape as a request id or a commit hash.
- **A readable value after a bare `secret`, `token:` or `key`**, such as `secret=Sommerberlin42`. There it is often a name or a word. After `DB_SECRET=` it is hidden.
- **AWS session tokens.** Without a field name, Redact recognizes the `IQoJb3JpZ2luX2Vj` form with at least 100 Base64 characters. Other prefixes and shortened values can pass through. For JSON containing Unicode escapes inside the identifying prefix, use `--json`.
- **PKCS#12 (.pfx, .p12).** Redact masks complete single-line Base64 bundles with a version 3 DER header, two-byte sequence lengths and PKCS#7 data content. That includes certificate-only bundles. Wrapped, truncated or differently encoded exports, including escapes inside the version marker, may pass through.
- **Abbreviated names** such as `client_sec`, `app_sec`, `access_tok` and `refresh_tok` only trigger masking for generated-looking values of at least 32 characters. A short value, hex string or UUID can pass through.
- **Compound fields** like `csrfmiddlewaretoken` and `sessionCookie` need a generated-looking value of 24–256 characters before any trailing `=` padding, with mixed case and at least three switches between letters and digits. Short values, hex IDs and UUIDs can pass through. A random preference ID in a cookie field can get masked too. This rule applies to direct assignments and fields on one line.
- **OAuth codes.** The `code_verifier` rule looks for at least 43 characters, the [PKCE minimum](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.1). The `device_code` rule looks for generated values of at least 20 characters so hardware model numbers stay readable.
- **URL query codes.** In `/callback?code=…&state=…`, the `code` rule looks for a mixed-case value of 24–256 characters before padding, with at least three switches between letters and digits. Short, hex, percent-encoded and longer codes can pass through, as can `#code=` fragments. An unrelated ID in a `code` parameter can get masked if it has the same shape.
- **URL credentials.** Outside known signed URLs, Redact checks percent-encoded `auth` and `sig` query values for at least 16 printable, non-space bytes after decoding, including uppercase and lowercase letters and at least eight distinct bytes. Short values, fragments and plain signatures can pass through. An encoded URL in one of these parameters can also get masked.
- **A session id that is short or only digits**, such as `sid=abc123`, and the value of other names that end in `id`.
- **A value after `pw`,** unless it has at least 8 characters, with letters and digits. The name also stands for a pulse width or a `PrintWriter`.
- **A value that starts with `=`**, as in `password==a3J8…`: it looks like a comparison. After a name in all caps, where `env` and `docker inspect` print one, it is hidden if it is clearly a password. With characters such as `-`, `_` or `#` in it, it stays.
- **Names that are not in English**, except the word for password in about 30 languages, and for key or token in some.
- **An argument of a function in source code**, such as `login(user, "hunter2")`. Redact does recognize a quoted Fernet key in `Fernet("…")` or `Fernet(b'…')` if it decodes from padded URL-safe Base64 to 32 bytes. Use `--json` when JSON escapes the quotes.
- **Credentials in prose.** Redact can catch a generated value of 32 to 64 bytes directly after phrases like `session secret is set to`. Other lengths, extra words and hex strings can cause misses. Use `--json` for escaped quotes. Labels like `AES-256 key` identify hex keys of the corresponding size.

## Text mode

Use `Object` or `--json` for JSON and parsed manifests. They check structured fields directly, so `{"api_key":"your_api_key"}` gets masked. They also parse a string containing a complete JSON object, such as a tool’s JSON output. The limits below still apply to other text inside strings, like `{"message":"api_key=your_api_key"}`.

- **Escaped delimiters.** On a single line, text mode recognizes `\u0040`, `\u003a`, `\u002f` and `\u003d` as `@`, `:`, `/` and `=`. For example, `postgres://app:hunter2\u0040db/shop` becomes `postgres://app:[REDACTED]\u0040db/shop`. This applies to text inside object strings too. Redact checks one layer of escapes and leaves `\\u0040` literal. An escaped colon does not start a value on the next line. IDs and column numbers use the original bytes. Use `--json` for full JSON decoding.
- **Example values in assignments.** Text mode leaves matching examples like `api_key=your_api_key` and `apiKey="insert-your-api-key-here"` readable. This includes quoted examples in text like `{"api_key":"your_api_key"}` and `client(api_key="your_api_key")`. For `OPENAI_API_KEY`, both `your_api_key` and `your_openai_api_key` stay readable. For `GITHUB_TOKEN`, the full `your_github_token` stays readable but `your_token` gets masked. It still masks `api_key=your_token` and `password=your_api_key`. If you actually use an example as a credential, register it with `--secret-env` or `WithSecrets`, or add the field to your custom rules.
- **Bearer templates.** In `Authorization: Bearer {access-token}`, the placeholder stays readable. The other recognized spellings are `{access_token}`, `{accessToken}` and `{token}`, ignoring case. This also applies to `Authorization` and `Proxy-Authorization` fields in `Object` and `--json`.
- **Shell variables.** On a standalone assignment up to 256 bytes long, Redact keeps file reads like `DB_PASSWORD="$(cat "$PASSWORD_FILE")"` readable. In `DB_PASSWORD="${PASSWORD:-"${BACKUP:-hunter2}"}"` it masks `hunter2`. More complex commands, escaping and nested expansions can still leak literals.
- **PHP lookups.** On lines up to 256 bytes, text mode recognizes variable assignments and array entries like `$api_key = $this->api_key;` and `'api_key' => $cfg['api_key']`. Assignments to properties and array elements may still get masked. The field and lookup must both end in `key`, `token` or `secret` and the endings must match. It still masks quoted values and passwords.
- **Terraform references.** On a line by itself, `api_key = var.billing_key` stays readable. The same rule applies to `local.` references. It requires spaces around `=` and matching endings like `_key`, `_token` or `_secret`. It excludes password fields.
- **JavaScript and TypeScript.** Redact keeps environment references like `const apiKey = process.env.TOKEN;` and `apiKey: process.env.STRIPE_KEY!,` readable. It also recognizes a complete declaration on a line wrapped in Markdown backticks. For object properties it requires a trailing comma and excludes password fields. On short declarations like `const token = await getToken();` or `let privateKey = new crypto.Key(bytes);`, it leaves the keyword alone when it recognizes the call. It also keeps simple calls like `const token = getToken(ctx);` and lines ending in an opening parenthesis like `apiKey = vault.read(`. It still scans arguments for recognizable secrets.
- **Fallback credentials in code.** In a line like `const apiKey = process.env.API_KEY || "example-123"`, Redact masks the literal. It recognizes one quoted fallback after `process.env.NAME`, `import.meta.env.NAME` or a simple call like `await getToken()` with `||` or `??`, and after a single PHP property or array lookup with an identifier-like key with `??`. Calls can take identifiers, dotted names, integers or simple quoted keys as arguments. In SQL, `||` can mean concatenation, so a string after a call can be masked there too. The opening quote must be within the first 256 bytes of the value. Use `--json` for JSON-escaped quotes. Escaped literals, template strings, JavaScript bracket access, type annotations, nested calls, grouped expressions, chained lookups and multiline expressions can still leak. Redact can mask the reference as well as the fallback. The usual field and placeholder rules apply.
- **Custom fields with a colon** can have multiword values, so `pin: 1 status=500` may hide the status too. A custom field assignment inside a URL password can also mask the host. Text mode can miss fields in nested lists and later lines of a multiline assignment such as `internal_ref = [`. For change records, it can miss the second value in multiline YAML or after a long inline container. If the first container repeats the field name, the scan of a second list is bounded and may miss later items. Use `Object` or `--json` for structured data.
- **JSON in logs.** Text mode checks `command` and `args` string arrays together, even when `args` comes first. It also checks a string `value` before its `name` or `key` in the same object, as in `{"value":"…","name":"DB_PASSWORD"}`. These checks need a complete JSON object or array at the end of one line, with literal field names and no duplicate keys. Redact looks for the start in the first 256 bytes and tries up to three opening brackets or braces. Ordinary text rules still run on malformed JSON. Use `--json` for multiline documents. A bare list like `["redis-cli","-a","…"]` has no field to identify it as a command. For jq and HTTPie, put the executable first in the list.
- **Registry credentials in partial manifests.** Even without `kind: Secret`, Redact masks base64 values of at least 24 characters in `.dockerconfigjson` and `.dockercfg`. In text mode keep the encoded value on the same line as the field.
- **Some forms of a Kubernetes Secret:**
  - YAML on one line with braces, `{kind: Secret, data: {…}}`, or with its `data` in braces above its `kind`
  - JSON with several fields on a line and its `data` on another
  - one with a timestamp or pod name before every line. In Go, pass the lines without it to `redact.Lines`
  - one in a list above 2 MB whose items start with something other than their `apiVersion`, or don't say that they are Secrets

## Password sharing links

For HTTPS links from 1Password, Bitwarden Send and Proton Pass, `redact` hides the decryption key. Bitwarden and Proton item IDs stay visible. It recognizes `share.1password.com/s#`, `pass.proton.me/s/`, and the US and EU Bitwarden hosts (`send` and `vault`). Self-hosted links and percent-encoded URLs can pass through. A trailing underscore is part of the key alphabet, so it can disappear along with the key in italic Markdown.

## Values in several parts

- **Markdown passwords.** `redact` recognizes `**Password:** hunter2`, `**Password**: hunter2` and `Password: **hunter2**`. A bold label can also precede a value in backticks. The rule looks for one word of 6 to 256 bytes with letters and digits. It skips words containing a hyphen, even in backticks, and values that look like measurements, including `123abc`. Other labels, spaces, punctuation or trailing prose can cause misses.
- **An unquoted password with spaces in it**, as in `password = correct horse`: only the first word is hidden. In a sentence, such as `the password is "correct horse"`, a quoted one with spaces stays as well.
- **The second line of a password in quotes** in an `.env` file.
- **Passwords on a separate line.** After `Generated password:` or `DB_PASSWORD:`, Redact can hide a single unindented word like `correcthorse`. After a bare `Password:`, it hides `hunter2` but leaves `correcthorse` and `ready` visible. An unquoted word containing ASCII letters needs a digit and at least six bytes after a bare label. That can miss `p4ss` or hide a hostname like `node01`. The rule allows one blank line and skips prompts like `Enter password:`. Indented YAML and JSON fields have separate rules.
- **A value without quotes after `=` and a space, if there is text before the name**, as in `login password= hunter2`, other than a prefix like `INFO:root:`. Redact can still hide a generated value of 32 to 64 bytes after a credential name. Mostly the value is empty there and the next argument or field follows, as in `mysql --password= mydb`.
- **Other places where a hidden value appears again** without its name.
- **A password with an unescaped `/` in a URL.** Redact can miss the password if a slash looks like the start of the path, including when `\u002f` decodes to `/`. In database URLs it masks the password unless it starts like a port, as in `app:1234/abc@db`.

## Data

- **A secret used as a key** in a JSON object.

## Not what it is for

- **Personal data.** It doesn't look for names, emails, card numbers or addresses.
- **Scanning repositories.** It doesn't check whether a key is real or still works. Use [betterleaks](https://github.com/betterleaks/betterleaks) or a similar tool.
