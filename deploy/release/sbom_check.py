"""REQ: NFR-005 (T10.10) — checks the release SBOMs before they're published: CycloneDX JSON,
listing the Rust crates the binary was built from (read from its cargo-auditable data, so an
SBOM with only a handful of components means that data was missing).

Usage: sbom_check.py <file.cdx.json>...
"""
import json
import sys

# Per binary (T31.11c): the node's must list its filter crates; the CMDB companion has none of them
# but has its own store. A binary not named here gets the node's rule.
RULES = {
    "wrendns-cmdb": (60, ("tokio", "rustls", "rusqlite", "wrendns-cmdb", "wrendns-sqlite")),
}
NODE_RULE = (100, ("tokio", "rustls", "fst", "wrendns-filter"))


def rule_for(path):
    base = path.replace("\\", "/").rsplit("/", 1)[-1]
    for prefix, rule in RULES.items():
        if base.startswith(prefix + "-"):
            return rule
    return NODE_RULE


failed = False
for path in sys.argv[1:]:
    doc = json.load(open(path))
    names = {c.get("name") for c in doc.get("components", [])}
    min_components, must_list = rule_for(path)
    missing = [n for n in must_list if n not in names]
    ok = doc.get("bomFormat") == "CycloneDX" and len(names) >= min_components and not missing
    print(f"{path}: CycloneDX {doc.get('specVersion')}, {len(names)} components"
          + (f", missing {missing}" if missing else ""))
    failed |= not ok
sys.exit(1 if failed else 0)
