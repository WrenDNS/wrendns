#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# REQ: NFR-001, OBS-902 (ADR-1122 section 1) — the one method of the counted gate: what one
# query costs, as instructions, branches, mispredicted branches and D1 misses, from a test binary
# that counts a fixed number of queries when `COUNT_N` is set (`measure_handle_cost`,
# `measure_miss_cost` in crates/wrendns/src/pipeline.rs, `measure_miss_cache_cost` in
# crates/wrendns-cache/tests/cache.rs).
#
# Each run counts the binary twice under callgrind (cache and branch simulation on), at N1 and at
# N2 queries, and divides the difference of the totals by N2 - N1, so the start-up, the warm-up
# and everything else the process does cancels. The runs print one line each and the median of
# them last. Build base and change the same way (release test binaries, the same profile, the base
# tree being origin/main with the same measuring tests) and compare the medians:
#
#   scripts/callgrind-per-query.sh BIN TEST N1 N2 RUNS [NAME=VALUE ...]
#
#   hit:  scripts/callgrind-per-query.sh target/release/deps/wrendns-HASH measure_handle_cost 2000 6000 7
#         (with `COUNT_LISTS=1` as the last arguments, a filter is loaded)
#   miss: scripts/callgrind-per-query.sh target/release/deps/wrendns-HASH measure_miss_cost 1000 3000 7
#   cache only: scripts/callgrind-per-query.sh target/release/deps/cache-HASH measure_miss_cache_cost 2000 6000 7
set -eu
BIN=$1
TEST=$2
N1=$3
N2=$4
RUNS=$5
shift 5
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
total() { # file -> "instructions branches mispredicts d1-misses"
    awk '
        /I +refs:/ { gsub(",", "", $4); i = $4 }
        /D1 +misses:/ { gsub(",", "", $4); d = $4 }
        /Branches:/ { gsub(",", "", $3); b = $3 }
        /Mispredicts:/ { gsub(",", "", $3); m = $3 }
        END { print i, b, m, d }' "$1"
}
r=1
while [ "$r" -le "$RUNS" ]; do
    for n in "$N1" "$N2"; do
        env COUNT_N="$n" "$@" valgrind --tool=callgrind --cache-sim=yes --branch-sim=yes \
            --callgrind-out-file=/dev/null "$BIN" --ignored "$TEST" >/dev/null 2>"$TMP/$n.err"
        total "$TMP/$n.err" >"$TMP/$n.val"
    done
    echo "$(cat "$TMP/$N1.val") $(cat "$TMP/$N2.val")" | awk -v n=$((N2 - N1)) \
        '{ printf "%.3f %.3f %.3f %.3f\n", ($5-$1)/n, ($6-$2)/n, ($7-$3)/n, ($8-$4)/n }' >>"$TMP/runs"
    r=$((r + 1))
done
awk '{ printf "run %d: instructions %.2f, branches %.2f, mispredicted %.3f, D1 misses %.3f\n", NR, $1, $2, $3, $4 }' "$TMP/runs"
for c in 1 2 3 4; do
    sort -n -k"$c" "$TMP/runs" | awk -v c="$c" -v n="$RUNS" 'NR == int((n + 1) / 2) { print $c }'
done | paste -sd' ' | awk '{ printf "median of %d runs: instructions %.2f, branches %.2f, mispredicted %.3f, D1 misses %.3f\n", '"$RUNS"', $1, $2, $3, $4 }'
