# redact

Hide secrets in logs, config and Kubernetes objects before they reach an AI agent, a ticket or a teammate.

```console
$ kubectl logs my-pod | redact
msg="connect failed" dsn=postgres://app:[REDACTED]@db:5432/orders
DB_PASSWORD=[REDACTED] DB_HOST=db.internal secretName=db-creds
```

A Go library and a command. No dependencies, no network calls, nothing to configure.

> **Status:** new. Nothing is released yet, and the API may still change.

## Why

AI agents read logs, manifests and command output directly. Whatever a tool returns goes into the model's context, and often on to a model provider, a transcript and other tools. Nobody looks it over first, the way a person might before pasting a log into a ticket.

That output often contains credentials: a password in a connection string, a token in a request header, an API key in an environment variable.

Blanking out anything that looks suspicious isn't the answer either. An agent debugging a failed deployment needs to see which Secret a pod refers to, which image it runs and which setting is wrong. So `redact` hides the values of secrets, and keeps names, references and structure.

## Use

As a library:

```sh
go get github.com/skyhook-io/redact
```

```go
out := redact.Text(in)           // logs, command output, error messages

obj, err := redact.Object(input) // JSON-style data: map[string]any and the like
```

Give `Text` the whole text where you can. Called once per line, it finds what is on
that line, but not the rest of a private key or of a Kubernetes Secret that goes on
over several lines. The command keeps track of those as the lines come in.

As a command:

```sh
go install github.com/skyhook-io/redact/cmd/redact@latest

kubectl logs -f my-pod | redact                          # line by line, as they come
kubectl get deploy my-app -o yaml | redact
kubectl get deploy my-app -o json | redact --json        # finds more; output is valid JSON
redact --explain < app.log                               # which rule found what, and where
```

Use `Object` or `--json` when you have structured data. It sees which value belongs to which field, knows what a Kubernetes Secret and an environment variable look like, and looks inside JSON stored in strings. Plain text mode can't promise that JSON is still valid afterwards.

`Object` returns a copy and never changes what you pass in. If it can't handle a value, it returns an error and no data.

## What it finds

- **Known formats.** Tokens of about 200 kinds, from AWS, GitHub and Slack to OpenAI and Anthropic, as well as JWTs, private keys and signed URLs.
- **Values with a telling name.** `password=`, `"clientSecret":`, `DB_PASSWORD`, `--token`, `Authorization:` headers, cookies, passwords in URLs and connection strings, and common command lines such as `curl -u` and `mysql -p`.
- **Structure.** Kubernetes Secrets, environment variables, YAML blocks and PEM blocks that run over several lines.

Telling a secret from a harmless value matters as much. `secretName: db-creds`, `nextPageToken`, image digests, commit hashes, UUIDs and placeholders such as `${DB_PASSWORD}` stay. Half of our test cases are text that must not change. On 66,691 lines of real logs from Kubernetes clusters, which hold no secret that we know of, it changed none.

## Speed

About 1 GB of logs per second on one core, and no memory allocated for an ordinary line. On an Apple M-series laptop:

| | a log line | 64 KB of logs | 1 MB of JSON, a list of pods | slowest hostile 64 KB |
|---|---:|---:|---:|---:|
| **redact** | **0.13 µs** | **0.06 ms** | **2.0 ms** | 4 ms |
| [goredact](https://github.com/baum-ai/goredact) | 0.62 µs | 0.18 ms | 3.0 ms | 0.8 ms |
| [mask-go](https://github.com/koki-develop/mask-go) | 0.65 µs | 0.67 ms | 6.2 ms | **0.2 ms** |
| [portcullis](https://github.com/docker/portcullis) | 3.4 µs | 6.8 ms | 76 ms | 6 ms |
| [betterleaks](https://github.com/betterleaks/betterleaks) | 6.5 µs | 17 ms | 157 ms | over 5 s |
| [flare-redact](https://github.com/flare-collection/flare-redact) | 600 µs | 290 ms | 4.7 s | 307 ms |

All of them as text, goredact with its default profile and flare-redact with its default mask. Hostile input is made to be slow, such as `key=` thousands of times over. There `mask-go` and `goredact` are quicker. What matters is that time grows with the length of the input and no faster, which a test checks for every rule.

## Compared with other tools

`compare/` runs the same cases through six Go libraries, including the cases from each one's own tests. Secrets in text that are hidden, which means that less than four characters in a row are left, or less than a quarter of a short one:

| Cases from | Secrets | redact | betterleaks | flare-redact¹ | goredact² | mask-go | portcullis |
|---|---:|---:|---:|---:|---:|---:|---:|
| this project | 1,158 | **1,158** | 373 | 435 | 203 | 215 | 224 |
| betterleaks | 1,164 | 1,059 | **1,164** | 831 | 435 | 249 | 379 |
| flare-redact | 162 | 135 | 64 | **162** | 14 | 46 | 49 |
| goredact | 192 | 184 | 154 | 170 | **192** | 82 | 70 |
| mask-go | 1,387 | 1,305 | 318 | 686 | 42 | **1,387** | 490 |
| portcullis | 211 | 183 | 10 | 115 | 11 | 68 | **211** |

<sub>¹ With a fixed mask. By default it shows the start of a token, and the numbers are lower. ² Its deep profile. goredact and portcullis don't say where the secret is in their own cases, so we count what the library itself finds there, and it can only get all of them.</sub>

Each library does best on its own cases, this one too, so look at the other rows: there it comes second only to the library that wrote them. This is no blind test: we read what we missed in those cases and added what made sense. What it leaves is mostly public ids, user names and the fixed start of webhook addresses beside a hidden secret, filler such as `aaaaaaaa`, and values with only the name of a product beside them.

False alarms are harder to compare:

- On 66,691 lines of logs from real clusters, which we can't publish, it changed none. Neither did `mask-go`, `betterleaks` and `goredact`; `goredact`'s deep profile changed 458, `flare-redact` 2 and `portcullis` 3,678.
- Of 3,167 cases that the other libraries' tests call harmless, it changes 676, more than any of them; `flare-redact` follows with 673. In 325 of ours, the value stands beside a name such as `API_KEY`. Each library changes almost none of its own, as we leave out those it does, so this favors the ones with many cases. Many cases are there to show that a scanner reports only valid keys, not one with a character too few. We hide such a key on purpose: it may be a real one, cut off.

Other tools are the better choice if you need

- your own rules, or a choice of what to hide: betterleaks, flare-redact, goredact;
- personal data hidden too: flare-redact, portcullis;
- JavaScript or Python: flare-redact.

See [compare/](compare) for versions, settings, how cases are graded, and how to run it.

## What it misses

No redactor catches everything, and this one leaves some things alone on purpose, because guessing would hide too much else. **Limit what an agent can read as well.**

- A secret with no known format and no telling name, such as `deepgram = 3f9a…`. It doesn't guess at random-looking strings.
- The rest of an unquoted password with spaces in it: `password = correct horse`.
- A command written as a list, such as `["redis-cli", "-a", "…"]`, and other data whose structure matters, in text mode. Give `Object` or `--json` what is JSON.
- A Kubernetes Secret as YAML on one line with braces, or with only its `data` so and before its `kind`, one as JSON with several fields on a line and its `data` on another, one with a timestamp or pod name before every line, and one in a list above 2 MB whose items start with something other than their `apiVersion`, or don't say that they are Secrets.
- The second line of a password in quotes in an `.env` file, and the `-u` of a `curl` command on a line of its own.
- A value on the line after its name, except in YAML and JSON. Text mode also needs the name first: not `{"value": "…", "name": "DB_PASSWORD"}`.
- Other places where a hidden value appears again without its name.
- Names in languages other than English, except the word for password in about 30 of them.
- A secret used as a key in a JSON object.
- A password with an unescaped `/` in a URL.

It isn't a filter for personal data: it doesn't look for names, emails, card numbers or addresses. Nor is it a scanner for repositories: it doesn't check whether a key is real. To find secrets in code and git history, use a tool such as [Betterleaks](https://github.com/betterleaks/betterleaks).

## Contributing

A missed secret or a false alarm is easy to fix: add the line as a test case, with a placeholder for the secret. A new token format is one line of code. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache-2.0](LICENSE)
