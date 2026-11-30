"""Regenerates the self-update fixtures (REQ: OPS-004, OPS-903): `SHA256SUMS` for `release-binary`
under each release asset name and `releases.json` (the release index with the update helper's
`upgrade_from`, `protocol` and `units`), each signed with a new throwaway minisign key (NOT the
release key), and `test.pub`. Needs the `cryptography` package. Prints the public key: paste it
into `TEST_KEY` in `src/selfupdate_tests.rs`. The signature is minisign's prehashed `ED` form, as
in `../updates/make.py`."""
import base64, hashlib, json, os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

here = os.path.dirname(os.path.abspath(__file__))
sk = Ed25519PrivateKey.generate()
pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
key_id = os.urandom(8)


def sign(data: bytes, name: str) -> str:  # minisign's prehashed ED form
    sig = sk.sign(hashlib.blake2b(data, digest_size=64).digest())
    trusted = f"timestamp:1791201600\tfile:{name}\thashed"
    glob = sk.sign(sig + trusted.encode())
    return (
        "untrusted comment: signature from a WrenDNS test key\n"
        + base64.b64encode(b"ED" + key_id + sig).decode() + "\n"
        + f"trusted comment: {trusted}\n"
        + base64.b64encode(glob).decode() + "\n"
    )


binary = open(os.path.join(here, "release-binary"), "rb").read()
digest = hashlib.sha256(binary).hexdigest()
sums = "".join(f"{digest}  wrendns-{a}-linux\n" for a in ("x86_64", "aarch64", "armv7")).encode()
open(os.path.join(here, "SHA256SUMS"), "wb").write(sums)
open(os.path.join(here, "SHA256SUMS.minisig"), "w", newline="\n").write(sign(sums, "SHA256SUMS"))

# REQ: OPS-903 (T43.1, ADR-1124 point 10) — the signed release index the update helper reads, in
# deploy/release/index.py's shape with its three new fields. The helper's own tests sign their
# variants at run time with a throwaway key (src/updatehelper/tests/fakes.rs); this fixture
# checks that an index made the way the release workflow makes it reads as expected.
targets = {
    "x86_64": "x86_64-unknown-linux-musl",
    "aarch64": "aarch64-unknown-linux-musl",
    "armv7": "armv7-unknown-linux-musleabihf",
}
index = {
    "channel": "stable",
    "version": "9.9.9",
    "commit": "0123456789abcdef0123456789abcdef01234567",
    "date": "2026-11-29T00:00:00Z",
    "notes": "https://releases.example.net/notes/v9.9.9",
    "assets": {t: {"name": f"wrendns-{a}-linux", "sha256": digest} for a, t in targets.items()},
    "upgrade_from": "9.0.0",
    "protocol": 1,
    "units": 1,
}
index_bytes = (json.dumps(index, indent=2) + "\n").encode()
open(os.path.join(here, "releases.json"), "wb").write(index_bytes)
open(os.path.join(here, "releases.json.minisig"), "w", newline="\n").write(sign(index_bytes, "releases.json"))
pub = base64.b64encode(b"Ed" + key_id + pk).decode()
open(os.path.join(here, "test.pub"), "w", newline="\n").write(pub + "\n")
print(pub)
