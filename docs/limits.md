# What redact does not hide: known limits

What `redact` leaves readable although it may be a secret. Some of it is on purpose, because the rule that would catch it hides too much else. Know of another one? [Add it as a test case](../CONTRIBUTING.md).

## No format and no telling name

- **A random-looking string on its own**, such as `deepgram = 3f9a…`. It has the same shape as a request id or a commit hash.
- **A readable value after a bare `secret`, `token:` or `key`**, such as `secret=Sommerberlin42`. There it is often a name or a word. After `DB_SECRET=` it is hidden.
- **A session id that is short or only digits**, such as `sid=abc123`, and the value of other names that end in `id`.
- **A value after `pw`,** unless it has at least 8 characters, with letters and digits. The name also stands for a pulse width or a `PrintWriter`.
- **A value that starts with `=`**, as in `password==a3J8…`: it looks like a comparison. In what `env` prints, after an all-caps name that starts the line, it is hidden if it looks like a password. What looks like a password here is one word of at least 8 characters, letters from a to z and digits, with both. With other characters in it, such as `-` or `#`, it often stays, as does a time like `1234567s`.
- **Names that are not in English**, except the word for password in about 30 languages, and for key or token in some.
- **An argument of a function in source code**, such as `login(user, "hunter2")`.

## Text mode

`Object`, or `--json` on the command line, doesn't have the limits in this part. Use it for what is JSON or a parsed manifest.

- **A command written as a list**, such as `["redis-cli", "-a", "…"]`.
- **A value before its name:** `{"value": "…", "name": "DB_PASSWORD"}`.
- **Some forms of a Kubernetes Secret:**
  - YAML on one line with braces, `{kind: Secret, data: {…}}`, or with its `data` in braces above its `kind`
  - JSON with several fields on a line and its `data` on another
  - one with a timestamp or pod name before every line. In Go, pass the lines without it to `redact.Lines`
  - one in a list above 2 MB whose items start with something other than their `apiVersion`, or don't say that they are Secrets

## Values in several parts

- **An unquoted password with spaces in it**, as in `password = correct horse`: only the first word is hidden. In a sentence, such as `the password is "correct horse"`, a quoted one with spaces stays as well.
- **The second line of a password in quotes** in an `.env` file.
- **A value on the line after its name**, unless it is YAML or JSON. In other text it is hidden after `password:` if it looks like a password, as above, and is alone on its line. That isn't done after `password=`, in indented text, after a name in all caps, or after a prompt like `Enter password:`.
- **A value after `=` and a space**, if there is text before the name, other than a prefix like `INFO:root:`. At the end of the line it is hidden after `password=` if it looks like a password, as above. That isn't done after a name in all caps or a flag, as in `--password=` or `docker run -e password=`.
- **Other places where a hidden value appears again** without its name.
- **A password with an unescaped `/` in a URL.** In the URL of a database it is hidden, unless it starts like a port: `app:1234/abc@db`.

## Data

- **A secret used as a key** in a JSON object.

## Not what it is for

- **Personal data.** It doesn't look for names, emails, card numbers or addresses.
- **Scanning repositories.** It doesn't check whether a key is real or still works. Use [betterleaks](https://github.com/betterleaks/betterleaks) or a similar tool.
