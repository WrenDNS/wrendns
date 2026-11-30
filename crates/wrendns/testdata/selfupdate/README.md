Self-update test fixtures (not a real release): `SHA256SUMS` lists `release-binary` under
each release asset name, and `releases.json` is a release index in `deploy/release/index.py`'s
shape with the update helper's `upgrade_from`, `protocol` and `units` (ADR-1124 point 10). Both
are signed by a throwaway minisign key whose public half is `test.pub` (the secret half isn't
kept). To regenerate (needs Python's `cryptography` package), run `python make.py` here and paste
the key it prints into `TEST_KEY` in `src/selfupdate_tests.rs`.
