#!/usr/bin/env bash
# noise.sh <log directory> <base commit>: where do results differ from base?
# Prints file:line:column and rule, never text from the logs.
#
# Keeps a second checkout of this repository in .work/base, which git ignores,
# and reuses it on the next run.
set -euo pipefail

logs=${1:?usage: make noise LOGS=dir [BASE=main]}
base=${2:-main}
go=${GO:-go}
logs=$(cd "$logs" && pwd)
cd "$(git rev-parse --show-toplevel)"
work=$PWD/.work
mkdir -p "$work"

commit=$(git rev-parse --verify "$base^{commit}")
if [ -e "$work/base/.git" ]; then
	git -C "$work/base" checkout --quiet --detach "$commit"
else
	git worktree add --quiet --detach "$work/base" "$commit"
fi

# findings <source directory>: every finding in the logs, one per line.
findings() {
	[ -d "$1/cmd/redact" ] || return 0
	(cd "$1" && "$go" build -o "$work/redact-bin" ./cmd/redact)
	find "$logs" -type f | sort | while IFS= read -r f; do
		"$work/redact-bin" --explain <"$f" | PREFIX="${f#"$logs"/}" awk '{print ENVIRON["PREFIX"] ":" $0}'
	done | sort
}
findings "$PWD" >"$work/head.txt"
findings "$work/base" >"$work/base.txt"
[ -d "$work/base/cmd/redact" ] || echo "$base has no redact command: listing every finding"

{
	comm -23 "$work/head.txt" "$work/base.txt" | sed 's/^/+ /'
	comm -13 "$work/head.txt" "$work/base.txt" | sed 's/^/- /'
} >"$work/diff.txt"
head -n 200 "$work/diff.txt"
echo
lines=$(find "$logs" -type f -exec awk 'BEGIN { for (i = 1; i < ARGC; i++) { f = ARGV[i]; while ((getline < f) > 0) n++; close(f) } print n+0; exit }' -- {} + | awk '{s+=$1} END {print s+0}')
echo "lines read: $lines"
echo "new findings: $(grep -c '^+' "$work/diff.txt" || true), gone: $(grep -c '^-' "$work/diff.txt" || true)"
awk '{print $1, $NF}' "$work/diff.txt" | sort | uniq -c | sort -rn
