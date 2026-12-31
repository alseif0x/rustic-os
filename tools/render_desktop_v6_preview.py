#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic host-side 2560x1600 (2x HiDPI) screenshot generator for RusticOS Desktop v6."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    parser = argparse.ArgumentParser(description="Render RusticOS Desktop v6 preview PNGs.")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "target" / "v6-preview")
    parser.add_argument("--size", default="2560x1600")
    parser.add_argument("--scale", type=int, default=200)
    parser.add_argument("--themes", default="obsidian,alabaster,tokyo-night")
    args = parser.parse_args()

    env = os.environ.copy()
    cargo_bin = str(Path.home() / ".cargo" / "bin")
    if cargo_bin not in env.get("PATH", ""):
        env["PATH"] = f"{cargo_bin}:{env.get('PATH', '')}"

    cmd = [
        "cargo",
        "run",
        "--release",
        "-p",
        "rustic-v6-preview",
        "--",
        "--out",
        str(args.out),
        "--size",
        args.size,
        "--scale",
        str(args.scale),
        "--themes",
        args.themes,
    ]
    res = subprocess.run(cmd, cwd=REPO_ROOT, env=env)
    if res.returncode != 0:
        return res.returncode

    manifest: dict[str, dict[str, object]] = {}
    for png in sorted(args.out.rglob("*.png")):
        rel = str(png.relative_to(args.out))
        data = png.read_bytes()
        manifest[rel] = {
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(manifest)} PNG previews and manifest.json to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
