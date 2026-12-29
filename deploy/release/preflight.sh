#!/bin/sh
# REQ: OPS-004 (T9.26, ADR-097) — checks before a release is tagged; the release workflow
# stops at the first failure, before anything is published.
#
#   GH_TOKEN=... deploy/release/preflight.sh 0.1.0 [commit]
#
# 1. X.Y.Z, with no suffix (pre-releases aren't cut by this workflow).
# 2. Cargo.toml's workspace version and the chart's version are X.Y.Z.
# 3. The tag vX.Y.Z doesn't exist yet.
# 4. Release notes exist, and aren't a draft: deploy/release/notes/vX.Y.Z.md.
# 5. The files that people install from name this repository's registry (#541).
# 6. CI passed on the commit being tagged (default: HEAD).
set -eu
v=${1:?usage: preflight.sh <X.Y.Z> [commit]}
sha=$(git rev-parse "${2:-HEAD}")
cd "$(dirname "$0")/../.."
fail() { echo "::error title=preflight::$*"; echo "preflight: $*" >&2; exit 1; }

# X.Y.Z: digits only in three parts. Reject letters, empty parts, a missing or extra part.
case "$v" in
  ''|.*|*.|*..*|*[!0-9.]*|*.*.*.*) ok=no ;;
  *.*.*) ok=yes ;;
  *) ok=no ;;
esac
[ "$ok" = yes ] || fail "version must be X.Y.Z (got '$v')"
cargo_v=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
[ "$cargo_v" = "$v" ] || fail "Cargo.toml says $cargo_v, not $v: run deploy/release/bump.sh $v on main first"
chart_v=$(awk '/^version:/ {print $2}' deploy/helm/wrendns/Chart.yaml)
[ "$chart_v" = "$v" ] || fail "Chart.yaml says $chart_v, not $v: run deploy/release/bump.sh $v on main first"
if git ls-remote --exit-code --tags origin "refs/tags/v$v" >/dev/null 2>&1; then
  fail "tag v$v already exists"
fi
[ -s "deploy/release/notes/v$v.md" ] || fail "write deploy/release/notes/v$v.md (the release's notes) first"
# Notes started early (upgrade items kept as tasks land) open with `_Draft`.
if grep -q '^_Draft' "deploy/release/notes/v$v.md"; then
  fail "deploy/release/notes/v$v.md is still a draft: write the highlights and remove the _Draft line"
fi

# The registry follows the repository's owner. After a move, an old address goes on serving old images.
repo=${GITHUB_REPOSITORY:-WrenDNS/wrendns}
owner=$(printf '%s' "${repo%%/*}" | tr '[:upper:]' '[:lower:]')
wrong=$(grep -rnoE 'ghcr\.io\}?/[a-z0-9-]+/(charts/)?wrendns(-cmdb)?' README.md deploy/compose deploy/helm deploy/keepalived docs/running.md site \
  crates/wrendns/src/selfupdate.rs crates/wrendns/src/updates.rs ui/src/lib/updates.svelte.ts | grep -vE "ghcr\.io\}?/$owner/" || true)
[ -z "$wrong" ] || fail "these files name another registry than ghcr.io/$owner: $(echo "$wrong" | cut -d: -f1,2 | sort -u | tr '\n' ' ')"

# The CI workflow's runs for this commit: the newest must have succeeded.
ci=$(gh run list --workflow main.yml --commit "$sha" --limit 1 --json status,conclusion \
  --jq '.[0] | "\(.status) \(.conclusion)"' 2>/dev/null || true)
[ "$ci" = "completed success" ] || fail "CI on ${sha%"${sha#???????}"} is '${ci:-missing}', not a success: fix or re-run it first"

echo "preflight OK: v$v at $sha (Cargo.toml, Chart.yaml, notes, CI)"
