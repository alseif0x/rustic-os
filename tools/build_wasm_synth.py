#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the portable WASI + UI + Audio `wasm-synth.wasm` application via
`rustic-mkfs wasm-synth`, and optionally package & sign it as an Ed25519 `.rpkg`
archive with an auto-discovered `/apps/wasm-synth.app` desktop manifest."""
import argparse
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def ensure_mkfs() -> Path:
    subprocess.run(
        ["cargo", "build", "-p", "rustic-mkfs", "--locked"],
        cwd=ROOT,
        check=True,
    )
    mkfs = ROOT / "target/debug/rustic-mkfs"
    if not mkfs.is_file():
        raise RuntimeError(f"missing rustic-mkfs binary: {mkfs}")
    return mkfs


def build_wasm_synth(out_wasm: Path | None = None) -> Path:
    mkfs = ensure_mkfs()
    if out_wasm is None:
        out_wasm = ROOT / "target/wasm/wasm-synth.wasm"
    out_wasm.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [str(mkfs), "wasm-synth", str(out_wasm)],
        cwd=ROOT,
        check=True,
    )
    return out_wasm.resolve()


def sign_wasm_synth_rpkg(
    wasm_path: Path,
    out_rpkg: Path,
    seed_hex: str,
    dest_path: str = "/apps/wasm-synth.wasm",
    version: str = "1.0.0",
    pubkey_out: Path | None = None,
) -> Path:
    """Signs `wasm_path` into a verified Ed25519 `.rpkg` with a desktop `.app` entry."""
    mkfs = ensure_mkfs()
    out_rpkg.parent.mkdir(parents=True, exist_ok=True)
    app_manifest_dest = dest_path.rsplit(".", 1)[0] + ".app"
    with tempfile.NamedTemporaryFile("w", suffix=".app", delete=False, encoding="utf-8") as mf:
        mf.write(
            "name=WASM Synth Studio\n"
            f"exec={dest_path}\n"
            "desc=Portable WebAssembly Interactive Synth & Audio Studio\n"
            "keywords=wasm wasi synth audio music studio\n"
        )
        manifest_host = Path(mf.name)
    try:
        subprocess.run(
            [
                str(mkfs),
                "pkg-sign",
                str(out_rpkg),
                "--seed-hex",
                seed_hex,
                "--name",
                "wasm-synth",
                "--version",
                version,
                "--file",
                f"{dest_path}={wasm_path}",
                "--file",
                f"{app_manifest_dest}={manifest_host}",
            ],
            cwd=ROOT,
            check=True,
        )
    finally:
        manifest_host.unlink(missing_ok=True)
    if pubkey_out is not None:
        pubkey_out.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                str(mkfs),
                "pubkey",
                "--seed-hex",
                seed_hex,
                "--out",
                str(pubkey_out),
            ],
            cwd=ROOT,
            check=True,
        )
        subprocess.run(
            [
                str(mkfs),
                "pkg-verify",
                str(out_rpkg),
                "--pubkey",
                str(pubkey_out),
            ],
            cwd=ROOT,
            check=True,
        )
    return out_rpkg.resolve()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build portable WASI Synth Studio (.wasm) and optional signed .rpkg"
    )
    parser.add_argument("out_wasm", nargs="?", help="Optional output .wasm path")
    parser.add_argument("--sign-rpkg", help="Optional output signed .rpkg path")
    parser.add_argument("--seed-hex", help="64-hex-char Ed25519 signing seed for --sign-rpkg")
    parser.add_argument("--pubkey-out", help="Optional Ed25519 public key output path")
    parser.add_argument("--dest", default="/apps/wasm-synth.wasm", help="Install path inside .rpkg")
    args = parser.parse_args()

    wasm = build_wasm_synth(Path(args.out_wasm) if args.out_wasm else None)
    print(wasm)
    if args.sign_rpkg:
        if not args.seed_hex:
            parser.error("--sign-rpkg requires --seed-hex")
        pkg = sign_wasm_synth_rpkg(
            wasm,
            Path(args.sign_rpkg),
            args.seed_hex,
            dest_path=args.dest,
            pubkey_out=Path(args.pubkey_out) if args.pubkey_out else None,
        )
        print(pkg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
