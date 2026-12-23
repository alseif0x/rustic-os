#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""External RusticOS Application SDK CLI (`new`, `build`, `pack`, `verify`).

Scaffolds, compiles, signs, and verifies standalone Ring-3 RusticOS apps
completely outside the RusticOS monorepo using only the Python stdlib, Cargo,
and `rustic-mkfs`.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_DIR = ROOT / "sdk-template"
SDK_DIR = ROOT / "crates/sdk"
sys.path.insert(0, str(ROOT / "tools"))
from boot_support import vfs_runner  # noqa: E402

APP_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
ELF64_X86_64_PREFIX = b"\x7fELF\x02\x01"


def validate_app_name(name):
    if not APP_NAME_RE.match(name):
        raise ValueError(
            f"invalid app name '{name}': must match ^[a-z][a-z0-9_-]{{0,31}}$"
        )


def cmd_new(name, dest_dir):
    validate_app_name(name)
    dest = Path(dest_dir).resolve()
    if dest.exists() and any(dest.iterdir()):
        raise ValueError(f"destination directory is not empty: {dest}")
    (dest / ".cargo").mkdir(parents=True, exist_ok=True)
    (dest / "src").mkdir(parents=True, exist_ok=True)

    sdk_path = str(SDK_DIR.resolve())
    cargo_toml = (
        (TEMPLATE_DIR / "Cargo.toml.tmpl")
        .read_text(encoding="utf-8")
        .replace("__APP_NAME__", name)
        .replace("__RUSTIC_SDK_PATH__", sdk_path)
    )
    (dest / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")

    cargo_cfg = (TEMPLATE_DIR / ".cargo/config.toml.tmpl").read_text(encoding="utf-8")
    (dest / ".cargo/config.toml").write_text(cargo_cfg, encoding="utf-8")

    shutil.copyfile(TEMPLATE_DIR / "rustic-app.ld", dest / "linker.ld")

    main_rs = (
        (TEMPLATE_DIR / "src/main.rs.tmpl")
        .read_text(encoding="utf-8")
        .replace("__APP_NAME__", name)
    )
    (dest / "src/main.rs").write_text(main_rs, encoding="utf-8")
    # Copy workspace Cargo.lock and rust-toolchain.toml so offline external builds use the exact pinned toolchain.
    for pinned in ("Cargo.lock", "rust-toolchain.toml"):
        src = ROOT / pinned
        if src.is_file():
            shutil.copyfile(src, dest / pinned)
    return dest


def _parse_project_name(project_dir):
    text = (Path(project_dir) / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'^name\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not m:
        raise ValueError("could not find package name in Cargo.toml")
    return m.group(1)


def cmd_build(project_dir, *, offline=True):
    proj = Path(project_dir).resolve()
    name = _parse_project_name(proj)
    env = os.environ.copy()
    cargo_bin = str(Path.home() / ".cargo/bin")
    if cargo_bin not in env.get("PATH", ""):
        env["PATH"] = f"{cargo_bin}:{env.get('PATH', '')}"
    cmd = ["cargo", "build", "--release", "--target", "x86_64-unknown-none"]
    if offline:
        cmd.append("--offline")
    subprocess.run(cmd, cwd=proj, env=env, check=True)
    elf = proj / "target/x86_64-unknown-none/release" / name
    header = elf.read_bytes()[:64]
    if header[:6] != ELF64_X86_64_PREFIX or header[16:20] != b"\x02\x00\x3e\x00":
        raise RuntimeError(f"built artifact is not a static x86_64 ELF64 executable: {elf}")
    return elf


def cmd_pack(project_dir, version, seed_hex, out_path, pubkey_out=None):
    proj = Path(project_dir).resolve()
    name = _parse_project_name(proj)
    elf = cmd_build(proj)
    mkfs = vfs_runner.ensure_mkfs(ROOT)
    out = Path(out_path).resolve()
    if pubkey_out is not None:
        subprocess.run(
            [str(mkfs), "pubkey", "--seed-hex", seed_hex, "--out", str(Path(pubkey_out).resolve())],
            check=True,
        )
    subprocess.run(
        [
            str(mkfs),
            "pkg-sign",
            str(out),
            "--seed-hex",
            seed_hex,
            "--name",
            name,
            "--version",
            version,
            "--exec-file",
            f"/bin/{name}.elf={elf}",
        ],
        check=True,
    )
    return out


WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"


def cmd_pack_wasm(name, wasm_path, version, seed_hex, out_path, pubkey_out=None):
    validate_app_name(name)
    src = Path(wasm_path).resolve()
    if not src.read_bytes().startswith(WASM_MAGIC):
        raise ValueError(f"not a valid WebAssembly 1.0 binary: {src}")
    mkfs = vfs_runner.ensure_mkfs(ROOT)
    out = Path(out_path).resolve()
    if pubkey_out is not None:
        subprocess.run(
            [str(mkfs), "pubkey", "--seed-hex", seed_hex, "--out", str(Path(pubkey_out).resolve())],
            check=True,
        )
    subprocess.run(
        [
            str(mkfs),
            "pkg-sign",
            str(out),
            "--seed-hex",
            seed_hex,
            "--name",
            name,
            "--version",
            version,
            "--file",
            f"/opt/wasm/{name}.wasm={src}",
        ],
        check=True,
    )
    return out


def cmd_verify(pkg_path, pubkey_path):
    mkfs = vfs_runner.ensure_mkfs(ROOT)
    res = subprocess.run(
        [
            str(mkfs),
            "pkg-verify",
            str(Path(pkg_path).resolve()),
            "--pubkey",
            str(Path(pubkey_path).resolve()),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or res.stdout.strip() or "pkg-verify failed")
    return res.stdout.strip()


def main(argv=None):
    parser = argparse.ArgumentParser(description="RusticOS External App SDK CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_new = sub.add_parser("new", help="Scaffold a standalone external RusticOS app project")
    p_new.add_argument("name", help="App identifier (e.g. hello-ext)")
    p_new.add_argument("--dir", required=True, help="Destination directory outside the monorepo")

    p_build = sub.add_parser("build", help="Compile an external RusticOS app to static ELF64")
    p_build.add_argument("--project", required=True, help="External app project directory")

    p_pack = sub.add_parser("pack", help="Build and Ed25519-sign an external app into a .rpkg")
    p_pack.add_argument("--project", required=True, help="External app project directory")
    p_pack.add_argument("--version", default="0.1.0", help="Package version string")
    p_pack.add_argument("--seed-hex", required=True, help="64-hex Ed25519 signing seed")
    p_pack.add_argument("--out", required=True, help="Output .rpkg path")
    p_pack.add_argument("--pubkey-out", default=None, help="Optional output 32B trusted pubkey path")

    p_pack_wasm = sub.add_parser("pack-wasm", help="Ed25519-sign a compiled .wasm module into a .rpkg")
    p_pack_wasm.add_argument("name", help="WASM app identifier (e.g. calc-wasm)")
    p_pack_wasm.add_argument("--wasm", required=True, help="Compiled .wasm binary path")
    p_pack_wasm.add_argument("--version", default="0.1.0", help="Package version string")
    p_pack_wasm.add_argument("--seed-hex", required=True, help="64-hex Ed25519 signing seed")
    p_pack_wasm.add_argument("--out", required=True, help="Output .rpkg path")
    p_pack_wasm.add_argument("--pubkey-out", default=None, help="Optional output 32B trusted pubkey path")

    p_verify = sub.add_parser("verify", help="Verify an Ed25519-signed .rpkg archive")
    p_verify.add_argument("--pkg", required=True, help="Signed .rpkg archive path")
    p_verify.add_argument("--pubkey", required=True, help="32-byte trusted Ed25519 pubkey path")

    args = parser.parse_args(argv)
    if args.cmd == "new":
        print(cmd_new(args.name, args.dir))
    elif args.cmd == "build":
        print(cmd_build(args.project))
    elif args.cmd == "pack":
        print(cmd_pack(args.project, args.version, args.seed_hex, args.out, args.pubkey_out))
    elif args.cmd == "pack-wasm":
        print(
            cmd_pack_wasm(
                args.name, args.wasm, args.version, args.seed_hex, args.out, args.pubkey_out
            )
        )
    elif args.cmd == "verify":
        print(cmd_verify(args.pkg, args.pubkey))


if __name__ == "__main__":
    main()
