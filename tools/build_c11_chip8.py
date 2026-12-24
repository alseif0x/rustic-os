#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the freestanding C11 CHIP-8 Virtual Machine & playable retro game (`c11-chip8.elf`)
linked strictly against `crates/rustic-libc`, and optionally package & Ed25519-sign it as `.rpkg`."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def find_rust_lld() -> Path:
    sysroot = Path(
        subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    )
    for cand in sysroot.rglob("rust-lld"):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    lld = shutil.which("ld.lld") or shutil.which("lld")
    if lld:
        return Path(lld)
    raise RuntimeError("neither rust-lld nor ld.lld found in PATH/sysroot")


def build_c11_chip8(out_elf: Path | None = None) -> Path:
    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if not cc:
        raise RuntimeError("no C11 compiler (gcc/clang/cc) found")
    lld = find_rust_lld()

    # 1. Build freestanding `librustic_libc.a` staticlib with Ring-3 C CRT0 (`_start` -> `main`).
    subprocess.run(
        [
            "cargo",
            "rustc",
            "-p",
            "rustic-libc",
            "--features",
            "c-crt",
            "--crate-type",
            "staticlib",
            "--target",
            "x86_64-unknown-none",
            "--release",
            "--locked",
        ],
        cwd=ROOT,
        check=True,
    )
    staticlib = ROOT / "target/x86_64-unknown-none/release/librustic_libc.a"
    if not staticlib.is_file():
        raise RuntimeError(f"missing staticlib: {staticlib}")

    # 2. Compile genuine freestanding C11 CHIP-8 VM with zero glibc/host headers.
    build_dir = ROOT / "target/c11-chip8"
    build_dir.mkdir(parents=True, exist_ok=True)
    obj = build_dir / "main.o"
    src = ROOT / "examples/c11-chip8/main.c"
    inc = ROOT / "crates/rustic-libc/include"
    subprocess.run(
        [
            cc,
            "-std=c11",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pic",
            "-fno-pie",
            "-mno-red-zone",
            "-mcmodel=small",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{inc}",
            "-c",
            str(src),
            "-o",
            str(obj),
        ],
        cwd=ROOT,
        check=True,
    )

    # 3. Link into a standalone W^X Ring-3 ELF64 executable using rustic-libc's linker script.
    if out_elf is None:
        out_elf = ROOT / "target/native/c11-chip8.elf"
    out_elf.parent.mkdir(parents=True, exist_ok=True)
    linker_ld = ROOT / "crates/rustic-libc/linker.ld"
    cmd = [str(lld)]
    if lld.name == "rust-lld":
        cmd.extend(["-flavor", "gnu"])
    cmd.extend(
        [
            f"-T{linker_ld}",
            "--no-pie",
            "--build-id=none",
            "--gc-sections",
            "--strip-debug",
            str(obj),
            str(staticlib),
            "-o",
            str(out_elf),
        ]
    )
    subprocess.run(cmd, cwd=ROOT, check=True)
    return out_elf.resolve()


def sign_c11_chip8_rpkg(
    elf_path: Path,
    out_rpkg: Path,
    seed_hex: str,
    dest_path: str = "/apps/c11-chip8.elf",
    version: str = "1.2.0",
    pubkey_out: Path | None = None,
) -> Path:
    """Signs `elf_path` + `.app` Spotlight manifest into a verified Ed25519 `.rpkg`."""
    subprocess.run(
        ["cargo", "build", "-p", "rustic-mkfs", "--locked"],
        cwd=ROOT,
        check=True,
    )
    mkfs = ROOT / "target/debug/rustic-mkfs"
    out_rpkg.parent.mkdir(parents=True, exist_ok=True)
    app_manifest_dest = dest_path.rsplit(".", 1)[0] + ".app"
    with tempfile.NamedTemporaryFile("w", suffix=".app", delete=False, encoding="utf-8") as mf:
        mf.write(
            "name=CHIP-8 Retro VM\n"
            f"exec={dest_path}\n"
            "desc=Freestanding C11 CHIP-8 Virtual Machine & Retro Game\n"
            "keywords=chip8 game retro vm c11 arcade\n"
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
                "c11-chip8",
                "--version",
                version,
                "--exec-file",
                f"{dest_path}={elf_path}",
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
        description="Build freestanding C11 CHIP-8 VM ELF64 (and optional Ed25519 .rpkg)"
    )
    parser.add_argument("out_elf", nargs="?", help="Optional output ELF path")
    parser.add_argument("--sign-rpkg", help="Optional output signed .rpkg path")
    parser.add_argument("--seed-hex", help="64-hex-char Ed25519 signing seed for --sign-rpkg")
    parser.add_argument("--pubkey-out", help="Optional Ed25519 public key output path")
    parser.add_argument("--dest", default="/apps/c11-chip8.elf", help="Install path inside .rpkg")
    args = parser.parse_args()

    elf = build_c11_chip8(Path(args.out_elf) if args.out_elf else None)
    print(elf)
    if args.sign_rpkg:
        if not args.seed_hex:
            parser.error("--sign-rpkg requires --seed-hex")
        pkg = sign_c11_chip8_rpkg(
            elf,
            Path(args.sign_rpkg),
            args.seed_hex,
            dest_path=args.dest,
            pubkey_out=Path(args.pubkey_out) if args.pubkey_out else None,
        )
        print(pkg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
