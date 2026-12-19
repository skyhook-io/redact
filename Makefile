GO ?= go
FUZZTIME ?= 2s
OUT ?= results

.PHONY: test check fuzz bench compare noise

# The fast loop: every case and property.
test:
	$(GO) test -timeout 60s ./...

# What CI runs. Set FUZZTIME for a longer search.
check:
	@test -z "$$($$($(GO) env GOROOT)/bin/gofmt -l . | tee /dev/stderr)"
	$(GO) vet ./...
	$(GO) test -timeout 120s ./...
	$(GO) test -race -short ./... # without the test that measures time
	@$(MAKE) --no-print-directory fuzz
	cd compare && $(GO) vet ./... && $(GO) test ./...

fuzz:
	@for p in $$($(GO) list ./...); do \
		for f in $$($(GO) test -list '^Fuzz' $$p | grep '^Fuzz'); do \
			echo "fuzz $$p $$f"; \
			$(GO) test -run '^$$' -fuzz "^$$f$$" -fuzztime $(FUZZTIME) -fuzzminimizetime 20x $$p || exit 1; \
		done; \
	done

bench:
	$(GO) test -run '^$$' -bench . -benchmem ./...

# Runs this library and other tools on the same cases and logs. See
# compare/README.md.
compare:
	cd compare && $(GO) run ./cmd/compare -out $(OUT)

# Shows where results on real logs differ from another commit:
#   make noise LOGS=dir [BASE=main]
# Prints places and rule names only, never what is in the logs.
noise:
	@GO="$(GO)" scripts/noise.sh "$(LOGS)" "$(or $(BASE),main)"
