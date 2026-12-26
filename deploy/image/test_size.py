#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for deploy/image/size.py (OPS-001, DSC-918; T31.11c): each image has its own gate.

Run: python3 deploy/image/test_size.py
"""

from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("size", HERE / "size.py")
assert SPEC and SPEC.loader
size = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(size)

MIB = 1024 * 1024


def oci(path: Path, layers_mib: dict[str, float]) -> None:
    """Writes an OCI layout tarball: one manifest per platform, its layers summing to the size."""
    blobs: dict[str, bytes] = {}

    def put(obj: dict) -> dict:
        raw = json.dumps(obj).encode()
        digest = f"sha256:{len(blobs):064x}"
        blobs[digest] = raw
        return {"digest": digest, "size": len(raw)}

    manifests = []
    for plat, mib in layers_mib.items():
        os_, arch, *variant = plat.split("/")
        m = put({"layers": [{"size": int(mib * MIB) - 1000}, {"size": 1000}]})
        p = {"os": os_, "architecture": arch}
        if variant:
            p["variant"] = variant[0]
        manifests.append({"mediaType": "application/vnd.oci.image.manifest.v1+json", "platform": p, **m})
    # An attestation manifest is skipped by the gate whatever its size.
    att = put({"layers": [{"size": 100 * MIB}]})
    manifests.append({"mediaType": "application/vnd.oci.image.manifest.v1+json",
                      "platform": {"os": "unknown", "architecture": "unknown"}, **att})
    inner = put({"manifests": manifests})
    index = {"manifests": [{"mediaType": "application/vnd.oci.image.index.v1+json", **inner}]}
    with tarfile.open(path, "w") as tar:
        def add(name: str, data: bytes) -> None:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))

        add("index.json", json.dumps(index).encode())
        for digest, raw in blobs.items():
            algo, hexd = digest.split(":", 1)
            add(f"blobs/{algo}/{hexd}", raw)


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(HERE / "size.py"), *args], capture_output=True, text=True)


class Limits(unittest.TestCase):
    def test_dsc_918_each_image_has_its_own_gate(self):
        self.assertEqual(size.IMAGE_LIMITS_MIB["node"], 27)
        self.assertEqual(size.IMAGE_LIMITS_MIB["companion"], 12)
        self.assertEqual(size.LIMIT, 27 * MIB)


class Gate(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.tar = Path(self.dir.name) / "image.tar"

    def test_dsc_918_companion_gate_fails_where_the_node_gate_passes(self):
        oci(self.tar, {"linux/amd64": 13, "linux/arm64": 3})
        r = run("--image", "companion", "--oci", str(self.tar))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL companion linux/amd64", r.stdout)
        self.assertIn("ok   companion linux/arm64", r.stdout)
        self.assertIn("(limit 12 MiB)", r.stdout)
        r = run("--image", "node", "--oci", str(self.tar))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("(limit 27 MiB)", r.stdout)

    def test_ops_001_the_default_image_is_the_node(self):
        oci(self.tar, {"linux/arm/v7": 24.5})
        r = run("--oci", str(self.tar))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ok   node linux/arm/v7", r.stdout)

    def test_ops_001_limit_mib_overrides_the_image_gate(self):
        oci(self.tar, {"linux/amd64": 3})
        self.assertEqual(run("--image", "companion", "--limit-mib", "2", "--oci", str(self.tar)).returncode, 1)
        self.assertEqual(run("--image", "companion", "--limit-mib", "4", "--oci", str(self.tar)).returncode, 0)

    def test_ops_001_attestations_are_not_counted_and_an_unknown_image_is_refused(self):
        oci(self.tar, {"linux/amd64": 1})
        r = run("--image", "companion", "--oci", str(self.tar))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("unknown/unknown", r.stdout)
        self.assertNotEqual(run("--image", "other", "--oci", str(self.tar)).returncode, 0)

    def test_ops_001_an_empty_layout_fails(self):
        with tarfile.open(self.tar, "w") as tar:
            data = json.dumps({"manifests": []}).encode()
            info = tarfile.TarInfo("index.json")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        r = run("--image", "companion", "--oci", str(self.tar))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no platform manifests", r.stderr)


if __name__ == "__main__":
    unittest.main()
