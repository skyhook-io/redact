# Contributing

## Adding a connector field

If a service uses an existing rule like `api_key`, check for an existing entry under another name first. Each [connector field](SERVICES.md#connector-fields) needs two sources.

1. Link to the field in the connector at a specific commit and line. Use dots for nesting. Check how the connector uses the field. Some connectors mark a dummy password as sensitive.
2. Link to the provider's own documentation, code or example. Use **Same name** if it uses the listed spelling for the credential, including any nesting. Use **Credential** if it confirms the credential but you couldn't confirm the same name. Leave out entries with missing or conflicting evidence.

Pin GitHub references to a commit. Run `go test ./internal/engine -run TestService` to exercise the field with synthetic data and check the counts. Review the sources manually. Tests check the links' structure offline.

## Adding a token format

Say AcmeCloud has tokens like `acme_` and 32 letters and digits.

1. Add a line to the table it fits in best, one of `internal/engine/tokengen/tokens_*.go`:

   ```go
   // https://docs.acmecloud.example/tokens
   {id: "acme-token", pattern: `acme_[A-Za-z0-9]{32}`},
   ```

2. Run `go generate ./internal/engine`. Commit the updated `tokens_gen.go` with your rule. If that file conflicts, merge the source rules and regenerate it.

3. Add cases to the file of the same name in `testdata/cases`. What must be hidden goes between « and »; a line without them must not change:

   ```
   # acme-token
   deploying with «acme_{{alnum 32}}» to eu-west-1
   see the docs for the acme_ prefix
   ```

4. Add the service to the list in [SERVICES.md](SERVICES.md), with the id of your rule. The tests tell you the new totals to write there and in the README.

5. Run `make test`.

That's all. The tests check that the marked part is hidden and nothing else changes, also when the token is stuck to other text, and that hostile input doesn't slow it down.

A few rules make a format a good one:

- **Use the provider's documented format**, and link to it above the line. A pattern that is too loose hides harmless text.
- **Start the pattern with something literal**, at least three characters. The library searches for that text first and tries the pattern only where it finds it, so the rarer it is, the better.
- **Set `common: true` if ordinary text may look like the token**, as with `bl_` and 32 letters and digits. It must then be a whole word with a letter and a digit in it, or be long and have capitals all over it. Without it, the token is hidden even in the middle of a word.
- **Set `mixed: true` instead if real tokens always mix small letters, capitals and digits**, and the start is as common as `db-`. Names of hosts and pods have no capitals, so they stay.
- **Set `ending: true` if words end like the start of the token**, as `task-` ends like `sk-`. It must then start a word; an underscore before it is fine, as in `STRIPE_KEY_sk_live_…`.
- **If the literal part is not at the start**, set `anchor` to it and `before` to the number of characters in front of it.
- **Add a case without a telling name beside the token.** In `ACME_TOKEN=…` the name alone would get it hidden, and people would not see that your pattern missed it.
- **Never write out a token, not even a made-up one.** GitHub blocks the push. `{{alnum 32}}` stands for 32 random letters and digits; see `internal/cases/expand.go` for the others, including ones with a checksum.

You don't need to say what a placeholder looks like: `acme_xxxxxxxx`, `acme_****` and `acme_your-token-here` stay for every format, unless a telling name such as `ACME_TOKEN=` is beside them.

## Adding a name

Names such as `clientSecret` or `DB_PASSWORD` are read by `internal/engine/names.go`, one vocabulary for text, JSON, environment variables and Kubernetes objects. Add the word to the right list there, and a name to `TestClassify`. A name that holds none of the words in `nameAnchors` is never looked at; `TestClassify` says so, and then the word goes there too. Think of the names it must not match: `nextPageToken`, `secretName`, `publicKey`.

## Where the rest is

| File in `internal/engine` | What it knows |
|---|---|
| `named.go`, `names.go`, `value.go`, `languages.go` | a name, a separator and a value, as in `password=…` |
| `scan.go` | quotes, separators and where a value ends |
| `headers.go`, `urls.go` | `Authorization` headers, passwords in URLs |
| `context.go` | cookies, `curl`, signed URLs, webhooks, connection strings |
| `commands.go` | command lines such as `mysql -p` and `docker login` |
| `block.go`, `pem.go`, `manifest.go` | blocks over several lines: name/value pairs, YAML, keys, Kubernetes Secrets |
| `object.go` | JSON-style data |
| `engine.go`, `index.go` | running all of them in one pass |

A detector has an id, the literal text to look for, and a function that looks at the line around it and returns what to hide. It works on one line, unless it opens a block.

## Fixing a miss or a false alarm

Add the line as a case first, with any real secret replaced by a placeholder, and see it fail. After editing a token pattern, run `go generate ./internal/engine` before trying it again.

```sh
echo 'your line' | go run ./cmd/redact            # what comes out
echo 'your line' | go run ./cmd/redact --explain  # which rule found what, and where
go test -run '^TestCases$/^named-value$' ./internal/engine  # the cases of one rule
```

## Checks

| Command | What it does |
|---|---|
| `make test` | all cases and properties, in about ten seconds |
| `make check` | what CI runs: formatting, vet, race detector, a short fuzz run, the comparison's own tests; takes minutes |
| `make bench` | benchmarks |
| `make compare` | this library and other tools on the same cases, and their speed |
| `make noise LOGS=dir` | where results on your own logs differ from `main`; prints places, not content |

The library itself has no dependencies beyond the Go standard library, and that won't change. The comparison is a separate module, so what it needs never reaches users of the library.
