#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build a freestanding C11 Ring-3 ELF64 binary linked against `crates/rustic-libc`."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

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


def build_c11_smoke(out_elf: Path | None = None) -> Path:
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

    # 2. Compile genuine freestanding C11 source with zero host headers/glibc!
    build_dir = ROOT / "target/c11-smoke"
    build_dir.mkdir(parents=True, exist_ok=True)
    obj = build_dir / "main.o"
    src = ROOT / "examples/c11-smoke/main.c"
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
        out_elf = ROOT / "target/native/c11-smoke.elf"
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


if __name__ == "__main__":
    dest = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    print(build_c11_smoke(dest))
