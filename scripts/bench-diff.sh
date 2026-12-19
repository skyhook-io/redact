#!/usr/bin/env bash
# bench-diff.sh <base commit>: benchmarks of this commit against base, as
# Markdown. Moves the checkout to base, so it is meant for CI.
set -euo pipefail

base=${1:?usage: bench-diff.sh <base commit>}
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
bench() { go test -run '^$' -bench . -benchmem -benchtime 200ms -count 6 ./...; }

bench >"$out/head.txt"
git checkout --quiet "$base"
has_base=0
if [ -f go.mod ]; then
	if ! bench >"$out/base.txt" 2>"$out/base.err"; then
		echo "base benchmark failed on $base:" >&2
		cat "$out/base.err" "$out/base.txt" >&2
		exit 1
	fi
	if grep -q '^Benchmark' "$out/base.txt"; then
		has_base=1
	fi
fi
echo '```'
if [ "$has_base" -eq 1 ]; then
	go run golang.org/x/perf/cmd/benchstat@v0.0.0-20261209194708-331cfee220ce "$out/base.txt" "$out/head.txt"
else
	echo "The base commit has no benchmarks to compare with."
	grep '^Benchmark' "$out/head.txt" || true
fi
echo '```'
