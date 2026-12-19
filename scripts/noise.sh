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
logs=$(cd "$logs" && pwd -P)
cd "$(git rev-parse --show-toplevel)"

counts=$(find "$logs" -type f -exec awk 'BEGIN { for (i = 1; i < ARGC; i++) { f = ARGV[i]; nf++; while ((getline < f) > 0) nl++; close(f) } print nf+0, nl+0; exit }' {} + | awk '{f+=$1; l+=$2} END {print f+0, l+0}')
read -r files lines <<<"$counts"
if [ "$files" -eq 0 ]; then
	echo "noise: no files found in $logs" >&2
	exit 1
fi
if [ "$lines" -eq 0 ]; then
	echo "noise: no lines read in $logs" >&2
	exit 1
fi

work=$PWD/.work
mkdir -p "$work"

commit=$(git rev-parse --verify "$base^{commit}")
if [ -e "$work/base/.git" ]; then
	git -C "$work/base" checkout --quiet --detach "$commit"
else
	git worktree prune
	git worktree add --quiet --detach "$work/base" "$commit"
fi

# findings <source directory>: every finding in the logs, one per line.
findings() {
	[ -d "$1/cmd/redact" ] || return 0
	(cd "$1" && "$go" build -o "$work/redact-bin" ./cmd/redact)
	find "$logs" -type f | LC_ALL=C sort | while IFS= read -r f; do
		"$work/redact-bin" --explain <"$f" | PREFIX="${f#"$logs"/}" awk '{print ENVIRON["PREFIX"] ":" $0}'
	done | LC_ALL=C sort
}
findings "$PWD" >"$work/head.txt"
findings "$work/base" >"$work/base.txt"
[ -d "$work/base/cmd/redact" ] || echo "$base has no redact command: listing every finding"

{
	LC_ALL=C comm -23 "$work/head.txt" "$work/base.txt" | sed 's/^/+ /'
	LC_ALL=C comm -13 "$work/head.txt" "$work/base.txt" | sed 's/^/- /'
} >"$work/diff.txt"
head -n 200 "$work/diff.txt"
echo
echo "lines read: $lines"
echo "new findings: $(grep -c '^+' "$work/diff.txt" || true), gone: $(grep -c '^-' "$work/diff.txt" || true)"
awk '{print $1, $NF}' "$work/diff.txt" | LC_ALL=C sort | uniq -c | LC_ALL=C sort -rn
