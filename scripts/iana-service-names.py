#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Renews presets/iana-service-names.txt from IANA's public registry (API-917, ADR-1237).

A companion's name grant may not use a service name that the registry holds (`_ldap._tcp` leads
computers to a domain controller). Run this for a release and commit the result:

    python3 scripts/iana-service-names.py            # downloads the registry
    python3 scripts/iana-service-names.py FILE.csv   # reads a copy

Only the names are kept: the registry also has the people who asked for them.
"""

import csv
import io
import pathlib
import re
import sys
import urllib.request

URL = (
    "https://www.iana.org/assignments/service-names-port-numbers/"
    "service-names-port-numbers.csv"
)
OUT = pathlib.Path(__file__).resolve().parent.parent / "presets/iana-service-names.txt"
HEAD = """\
# The service names of IANA's Service Name and Transport Protocol Port Number Registry (RFC 6335),
# without everything else that the registry holds. A name grant never gets one of them (API-917).
# Renewed with a release by scripts/iana-service-names.py. Exceptions: iana-service-exceptions.txt.
"""
NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?")


def names(text: str) -> list[str]:
    """The registered names that a companion's ID could be, sorted, each once."""
    rows = csv.DictReader(io.StringIO(text))
    found = {(r["Service Name"] or "").strip().lower() for r in rows}
    return sorted(n for n in found if NAME.fullmatch(n))


def main() -> int:
    if len(sys.argv) > 1:
        text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
    else:
        with urllib.request.urlopen(URL, timeout=60) as r:
            text = r.read().decode("utf-8")
    got = names(text)
    if len(got) < 5000 or "ldap" not in got:
        print(f"only {len(got)} names: this is not the registry", file=sys.stderr)
        return 1
    OUT.write_text(HEAD + "\n".join(got) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(got)} names in {OUT.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
