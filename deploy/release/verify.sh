#!/bin/sh
# REQ: OPS-004 (T9.26, ADR-097) — checks that a stable release landed everywhere it should.
# The image workflow runs it at the end of a tag build; it also works by hand (anonymous
# reads of public GitHub and GHCR data).
#
#   deploy/release/verify.sh 0.1.0
#
# Needs: curl, minisign, sha256sum, helm, cosign, and docker (buildx) or crane.
set -eu
v=${1:?usage: verify.sh <X.Y.Z>}
repo=${GITHUB_REPOSITORY:-WrenDNS/wrendns}
owner=${repo%%/*}
owner_lower=$(printf '%s' "$owner" | tr '[:upper:]' '[:lower:]')
image="ghcr.io/$owner_lower/wrendns"
# REQ: DSC-918 (T31.11c) - the CMDB companion's image. It is pushed beside the node's, and stays private.
companion="ghcr.io/$owner_lower/wrendns-cmdb"
chart="oci://ghcr.io/$owner_lower/charts/wrendns"
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
ok() { echo "ok    $*"; }
bad() { echo "FAIL  $*"; fails=$((fails + 1)); }

# 1. The GitHub release: signed sums and index, the binaries match the sums.
base="https://github.com/$repo/releases/download/v$v"
for f in SHA256SUMS SHA256SUMS.minisig releases.json releases.json.minisig wrendns-x86_64-linux; do
  curl -fsSL --retry 3 -o "$tmp/$f" "$base/$f" || bad "release asset $f missing"
done
if minisign -Vq -p deploy/release/wrendns-release.pub -m "$tmp/SHA256SUMS" &&
  minisign -Vq -p deploy/release/wrendns-release.pub -m "$tmp/releases.json"; then
  ok "SHA256SUMS and releases.json signed with the release key"
else
  bad "signatures don't verify"
fi
if (cd "$tmp" && grep ' wrendns-x86_64-linux$' SHA256SUMS | sha256sum -c --quiet -); then
  ok "wrendns-x86_64-linux matches SHA256SUMS"
else
  bad "wrendns-x86_64-linux doesn't match SHA256SUMS"
fi
for t in x86_64-linux aarch64-linux armv7-linux; do
  grep -q " wrendns-$t\$" "$tmp/SHA256SUMS" || bad "no wrendns-$t in SHA256SUMS"
  # REQ: NFR-005 (T10.10) — a CycloneDX SBOM per binary, under the signed sums.
  grep -q " wrendns-$t.cdx.json\$" "$tmp/SHA256SUMS" || bad "no SBOM wrendns-$t.cdx.json in SHA256SUMS"
  # REQ: OPS-013 — the debug file of each binary is published and signed with the rest.
  grep -q " wrendns-$t.debug.zst\$" "$tmp/SHA256SUMS" || bad "no debug file wrendns-$t.debug.zst in SHA256SUMS"
done
grep -q "\"channel\": \"stable\"" "$tmp/releases.json" && grep -q "\"version\": \"$v\"" "$tmp/releases.json" &&
  ok "releases.json: channel stable, version $v" || bad "releases.json isn't stable $v"
# REQ: OPS-903 (T43.1, ADR-1124 point 10) — the update helper's signed fields: upgrade_from (a
# version or null), protocol and units (numbers).
if grep -Eq '"upgrade_from": (null|"[0-9]+\.[0-9]+\.[0-9]+[^"]*")' "$tmp/releases.json" &&
  grep -Eq '"protocol": [0-9]+' "$tmp/releases.json" && grep -Eq '"units": [0-9]+' "$tmp/releases.json"; then
  ok "releases.json: upgrade_from, protocol and units ($(grep -Eo '"(upgrade_from|protocol|units)": [^,}]*' "$tmp/releases.json" | tr '\n' ' '))"
else
  bad "releases.json lacks upgrade_from, protocol or units"
fi
chmod +x "$tmp/wrendns-x86_64-linux"
if "$tmp/wrendns-x86_64-linux" --version | grep -q "^wrendns $v (.*channel stable"; then
  ok "the binary says: $("$tmp/wrendns-x86_64-linux" --version | head -1)"
else
  bad "the binary reports $("$tmp/wrendns-x86_64-linux" --version | head -1)"
fi

# 2. "Latest release" (what install.sh and self-update take) is this one.
latest=$(curl -fsSI "https://github.com/$repo/releases/latest" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
case $latest in
  */tag/v$v) ok "releases/latest -> v$v" ;;
  *) bad "releases/latest -> ${latest:-nothing}" ;;
esac

# 3. Images: X.Y.Z, X.Y, X, and latest are the same multi-arch image.
digest() {
  if command -v crane >/dev/null 2>&1; then crane digest "$1"
  else docker buildx imagetools inspect "$1" --format '{{json .Manifest.Digest}}' | tr -d '"'; fi
}
want=$(digest "$image:$v" 2>/dev/null || true)
if [ -z "$want" ]; then
  bad "image $image:$v missing"
else
  ok "image $image:$v ($want)"
  for t in "${v%.*}" "${v%%.*}" latest; do
    [ "$(digest "$image:$t" 2>/dev/null || true)" = "$want" ] && ok "image :$t is $v" || bad "image :$t isn't $v"
  done
  if command -v docker >/dev/null 2>&1; then
    plats=$(docker buildx imagetools inspect "$image:$v" | grep -c 'Platform: *linux/\(amd64\|arm64\|arm/v7\)' || true)
    [ "$plats" -ge 3 ] && ok "image has amd64, arm64, arm/v7" || bad "image platforms: $plats of 3"
  fi
  # REQ: NFR-005 (T10.10) — signed keylessly by the image workflow of this repository.
  if cosign verify "$image@$want" \
    --certificate-identity-regexp "^https://github\.com/$repo/\.github/workflows/image\.yml@" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>&1; then
    ok "image $v signed (cosign, the image workflow's identity)"
  else
    bad "image $v has no valid cosign signature from the image workflow"
  fi
fi

# 4. The chart: version and appVersion X.Y.Z (so it installs the image above).
if helm show chart "$chart" --version "$v" >"$tmp/Chart.yaml" 2>/dev/null; then
  grep -q "^version: $v\$" "$tmp/Chart.yaml" && grep -q "^appVersion: \"\{0,1\}$v\"\{0,1\}\$" "$tmp/Chart.yaml" &&
    ok "chart $v (appVersion $v)" || bad "chart $v has: $(grep -E '^(version|appVersion):' "$tmp/Chart.yaml" | tr '\n' ' ')"
else
  bad "chart $chart --version $v missing"
fi
# The chart and the Compose file must name the image checked above: those of 1.0.1 and 1.1.0 named the
# address from before the repository moved (#541).
got=$(helm show values "$chart" --version "$v" 2>/dev/null | sed -n '/^image:/,/^[^ ]/s/^  repository: *//p' | head -1)
[ "$got" = "$image" ] && ok "the chart's image is $image" || bad "the chart's image is '${got:-missing}', not $image"
grep -q "^    image: $image:" deploy/compose/compose.yaml && ok "compose.yaml's image is $image" ||
  bad "compose.yaml doesn't name $image"

# 5. REQ: DSC-918 (T31.11c) - the CMDB companion: its binaries, SBOMs and debug files under the
# signed sums (install.sh --with-cmdb reads them). Its image is not public (owner decision 2026-12-26):
# this script reads without signing in, so it must not find it. The image workflow's companion-merge job
# checks the tags, the platforms and the signature.
missing=0
for t in x86_64-linux aarch64-linux armv7-linux; do
  for f in "wrendns-cmdb-$t" "wrendns-cmdb-$t.cdx.json" "wrendns-cmdb-$t.debug.zst"; do
    grep -q " $f\$" "$tmp/SHA256SUMS" || { bad "no $f in SHA256SUMS"; missing=1; }
  done
done
[ "$missing" -eq 1 ] || ok "the CMDB companion's binaries, SBOMs and debug files are in SHA256SUMS"
if [ -z "$(digest "$companion:$v" 2>/dev/null || true)" ]; then
  ok "image $companion:$v is not public, as decided"
else
  bad "image $companion:$v is public, but it is to stay private"
fi

if [ "$fails" -gt 0 ]; then
  echo "verify: $fails check(s) failed for v$v"
  exit 1
fi
echo "verify: v$v is published everywhere"
