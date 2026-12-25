#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build RusticDOOM 3D — freestanding C11 textured 3D raycaster & PCM audio showcase
(`rustic-doom3d.elf`) linked strictly against `crates/rustic-libc` v3, and optionally
package & Ed25519-sign it as `rustic-doom3d.rpkg` installable from App Store."""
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


def build_c11_doom(out_elf: Path | None = None) -> Path:
    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if not cc:
        raise RuntimeError("no C11 compiler (gcc/clang/cc) found")
    lld = find_rust_lld()
    gcc_inc = subprocess.check_output([cc, "-print-file-name=include"], text=True).strip()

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

    build_dir = ROOT / "target/c11-raycast-doom"
    build_dir.mkdir(parents=True, exist_ok=True)
    sysroot_inc = ROOT / "crates/rustic-libc/include/sysroot"
    rustic_inc = ROOT / "crates/rustic-libc/include"

    base_cflags = [
        cc,
        "-std=c11",
        "-O2",
        "-ffreestanding",
        "-nostdinc",
        f"-I{sysroot_inc}",
        f"-I{rustic_inc}",
        "-isystem",
        gcc_inc,
        "-fno-builtin",
        "-fno-stack-protector",
        "-fno-pic",
        "-fno-pie",
        "-mno-red-zone",
        "-mcmodel=small",
        "-ffunction-sections",
        "-fdata-sections",
        "-Wall",
        "-Wextra",
        "-Werror",
    ]

    variadic_obj = build_dir / "variadic.o"
    fp_abi_obj = build_dir / "fp_abi.o"
    main_obj = build_dir / "main.o"
    for src, obj in [
        (ROOT / "crates/rustic-libc/c_src/variadic.c", variadic_obj),
        (ROOT / "crates/rustic-libc/c_src/fp_abi.c", fp_abi_obj),
        (ROOT / "examples/c11-raycast-doom/main.c", main_obj),
    ]:
        subprocess.run(base_cflags + ["-c", str(src), "-o", str(obj)], cwd=ROOT, check=True)

    if out_elf is None:
        out_elf = ROOT / "target/native/rustic-doom3d.elf"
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
            str(main_obj),
            str(variadic_obj),
            str(fp_abi_obj),
            str(staticlib),
            "-o",
            str(out_elf),
        ]
    )
    subprocess.run(cmd, cwd=ROOT, check=True)
    return out_elf.resolve()


def sign_doom_rpkg(
    elf_path: Path,
    out_rpkg: Path,
    seed_hex: str,
    dest_path: str = "/apps/rustic-doom3d.elf",
    version: str = "1.0.0",
    pubkey_out: Path | None = None,
) -> Path:
    """Signs `rustic-doom3d.elf` + `.app` Spotlight/Store manifest into `.rpkg`."""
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
            "name=RusticDOOM 3D\n"
            f"exec={dest_path}\n"
            "desc=Freestanding C11 Textured 3D Raycaster & PCM Audio Arena\n"
            "keywords=doom 3d raycaster fps game c11 audio graphics\n"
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
                "rustic-doom3d",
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
            [str(mkfs), "pubkey", "--seed-hex", seed_hex, "--out", str(pubkey_out)],
            cwd=ROOT,
            check=True,
        )
    return out_rpkg.resolve()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=None, help="Output ELF path")
    ap.add_argument("--rpkg-out", type=Path, default=None, help="Output signed .rpkg path")
    ap.add_argument(
        "--seed-hex",
        default="5454545454545454545454545454545454545454545454545454545454545454",
        help="64-hex-char Ed25519 signing seed",
    )
    ap.add_argument("--pubkey-out", type=Path, default=None, help="Optional trusted pubkey output")
    args = ap.parse_args()
    elf = build_c11_doom(args.out)
    print(f"Built RusticDOOM 3D Ring-3 ELF: {elf} ({elf.stat().st_size} bytes)")
    if args.rpkg_out is not None:
        rpkg = sign_doom_rpkg(elf, args.rpkg_out, args.seed_hex, pubkey_out=args.pubkey_out)
        print(f"Signed .rpkg: {rpkg} ({rpkg.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
