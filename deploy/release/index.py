"""Writes `releases.json` (REQ: OPS-004, ADR-046; OPS-903, ADR-1124 point 10): the release index
nodes read once a day to see whether a newer build exists, and which asset to take per
architecture. Signed with the release key next to SHA256SUMS.

The update helper (T43.1) also reads three signed fields: `upgrade_from` (the oldest version that
may upgrade straight to this one; null means no limit), `protocol` (the cluster protocol this
build speaks, `PROTOCOL` in crates/wrendns-cluster/src/wire.rs) and `units` (the helper-units
version this build needs, `UNITS_VERSION` in crates/wrendns/src/updatehelper/mod.rs). The last
two are read from the source being released, so they cannot drift from the binary.

Usage: index.py <dist dir> <channel> <version> <commit> <date> <notes url> [--upgrade-from X.Y.Z]
"""
import json, os, re, sys

args = sys.argv[1:]
upgrade_from = None
if "--upgrade-from" in args:
    i = args.index("--upgrade-from")
    upgrade_from = args[i + 1] or None
    del args[i:i + 2]
dist, channel, version, commit, date, notes = args[0:6]
if upgrade_from is not None and not re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-edge\.(0|[1-9]\d*))?", upgrade_from):
    sys.exit(f"index.py: --upgrade-from {upgrade_from!r} is not a version")

root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")


def constant(path, name):
    text = open(os.path.join(root, path), encoding="utf-8").read()
    m = re.search(rf"pub(?:\(crate\))? const {name}: u32 = (\d+);", text)
    if not m:
        sys.exit(f"index.py: no {name} in {path}")
    return int(m.group(1))


targets = {
    "wrendns-x86_64-linux": "x86_64-unknown-linux-musl",
    "wrendns-aarch64-linux": "aarch64-unknown-linux-musl",
    "wrendns-armv7-linux": "armv7-unknown-linux-musleabihf",
}
assets = {}
for line in open(os.path.join(dist, "SHA256SUMS")):
    sha, name = line.split()
    name = name.lstrip("*")
    if name in targets:
        assets[targets[name]] = {"name": name, "sha256": sha}
print(json.dumps({
    "channel": channel,
    "version": version,
    "commit": commit,
    "date": date,
    "notes": notes,
    "assets": assets,
    "upgrade_from": upgrade_from,
    "protocol": constant("crates/wrendns-cluster/src/wire.rs", "PROTOCOL"),
    "units": constant("crates/wrendns/src/updatehelper/mod.rs", "UNITS_VERSION"),
}, indent=2))
