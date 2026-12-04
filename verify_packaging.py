#!/usr/bin/env python3
"""Packaging integrity check for this repository.

Checks the files a reader needs (README, LICENSE, SECURITY.md) and, when the
repository ships a MANIFEST.json, that every declared file still matches the
declared SHA-256.  It says nothing about whether a research claim is true.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
REQUIRED = ("README.md", "LICENSE", "SECURITY.md")


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def declared_hashes(data):
    """Accept the common manifest shapes used across the repository family."""
    if not isinstance(data, dict):
        return {}
    for key in ("files", "artifacts", "sha256", "hashes"):
        value = data.get(key)
        if isinstance(value, dict):
            return {k: v for k, v in value.items() if isinstance(v, str)}
        if isinstance(value, list):
            out = {}
            for item in value:
                if isinstance(item, dict):
                    name = item.get("path") or item.get("file") or item.get("name")
                    digest = item.get("sha256") or item.get("hash")
                    if isinstance(name, str) and isinstance(digest, str):
                        out[name] = digest
            if out:
                return out
    return {}


def main() -> int:
    problems = []
    for name in REQUIRED:
        path = os.path.join(ROOT, name)
        if not os.path.isfile(path) or os.path.getsize(path) == 0:
            problems.append(f"missing or empty: {name}")

    manifest = os.path.join(ROOT, "MANIFEST.json")
    checked = 0
    if os.path.isfile(manifest):
        try:
            data = json.load(open(manifest))
            for rel, digest in declared_hashes(data).items():
                path = os.path.join(ROOT, rel)
                if not os.path.isfile(path):
                    problems.append(f"manifest file missing: {rel}")
                    continue
                actual = sha256(path)
                if actual != digest.lower():
                    problems.append(f"manifest hash mismatch: {rel}")
                checked += 1
        except (OSError, ValueError) as exc:
            problems.append(f"unreadable MANIFEST.json: {exc}")

    print(f"packaging check: {len(REQUIRED)} required files, {checked} manifest hashes")
    for problem in problems:
        print("  FAIL " + problem)
    if problems:
        return 1
    print("  PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
