GO ?= go
FUZZTIME ?= 2s
OUT ?= compare/results

PYTHON ?= python3

.PHONY: test check fuzz bench compare evaluate evaluate-private comparison-report noise

# The fast loop: every case and property.
test:
	$(GO) test -timeout 60s ./...

# What CI runs. Set FUZZTIME for a longer search.
check:
	@out=$$(find . \( -path ./.git -o -path ./.gocache -o -path ./.work \) -prune -o -type f -name '*.go' ! -name '.*' -exec "$$($(GO) env GOROOT)/bin/gofmt" -l {} +) || exit 1; \
	test -z "$$out" || { printf '%s\n' "$$out" >&2; exit 1; }
	$(GO) vet ./...
	$(GO) test -timeout 120s ./...
	$(GO) test -race -short ./... # without the test that measures time
	@$(MAKE) --no-print-directory fuzz
	cd compare && $(GO) vet ./... && $(GO) test ./...

fuzz:
	@pkgs=$$($(GO) list ./...) || exit 1; \
	for p in $$pkgs; do \
		list=$$($(GO) test -list '^Fuzz' "$$p") || exit 1; \
		for f in $$(printf '%s\n' "$$list" | awk '/^Fuzz/ {print $$1}'); do \
			echo "fuzz $$p $$f"; \
			$(GO) test -run '^$$' -fuzz "^$$f$$" -fuzztime $(FUZZTIME) -fuzzminimizetime 20x "$$p" || exit 1; \
		done; \
	done

bench:
	$(GO) test -run '^$$' -bench . -benchmem ./...

# Runs this library and other tools on the same cases and logs. See
# compare/README.md.
compare:
	@out="$(OUT)"; case "$$out" in ""|/*) ;; *) out="$$PWD/$$out" ;; esac; \
	cd compare && $(GO) run ./cmd/compare -out "$$out"

# Score pinned development sets. Pass BASE=main for case-by-case differences.
evaluate:
	@GO="$(GO)" OUT="$(OUT)" $(PYTHON) compare/evaluate.py

# Normalized private holdout on stdin. Never fetch inputs or write a report.
evaluate-private:
	@cd compare && GOPROXY=off GOTRACEBACK=none $(GO) run ./cmd/evaluate -private

comparison-report:
	@GO="$(GO)" OUT="$(OUT)" $(PYTHON) compare/evaluate.py --release

# Shows where results on real logs differ from another commit:
#   make noise LOGS=dir [BASE=main]
# Prints places and rule names only, never what is in the logs.
noise:
	@GO="$(GO)" scripts/noise.sh "$(LOGS)" "$(or $(BASE),main)"
