#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-compile unmodified upstream QuickJS 2026-06-04 (MIT, strict W^X
bytecode interpreter, zero JIT) for RusticOS Ring-3 (`x86_64-unknown-rustic`)
strictly against `crates/rustic-libc` v3, and optionally package & Ed25519-sign
it as `quickjs.rpkg`."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]

QJS_VERSION = "2026-06-04"
QJS_ARCHIVE = f"quickjs-{QJS_VERSION}.tar.xz"
QJS_URL = f"https://bellard.org/quickjs/{QJS_ARCHIVE}"
QJS_SHA256 = "b376e839b322978313d929fd20663b11ba58b75df5a46c126dd19ea2fa70ad2a"

QJS_CORE_SOURCES = [
    "quickjs.c",
    "dtoa.c",
    "libregexp.c",
    "libunicode.c",
    "cutils.c",
]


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


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_quickjs_source() -> Path:
    cache_dir = ROOT / ".cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    archive = cache_dir / QJS_ARCHIVE
    if not archive.is_file():
        print(f"Downloading {QJS_URL} ...")
        urllib.request.urlretrieve(QJS_URL, archive)
    digest = sha256_file(archive)
    if digest != QJS_SHA256:
        raise RuntimeError(
            f"SHA-256 mismatch for {archive}: got {digest}, expected {QJS_SHA256}"
        )

    extract_root = ROOT / "target/c11-quickjs/src"
    src_dir = extract_root / f"quickjs-{QJS_VERSION}"
    if not (src_dir / "quickjs.c").is_file():
        extract_root.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive, "r:xz") as tf:
            tf.extractall(extract_root, filter="data")
    return src_dir


def build_c11_quickjs(out_elf: Path | None = None) -> Path:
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

    # 2. Extract SHA-256-verified upstream QuickJS sources.
    qjs_src = ensure_quickjs_source()
    obj_dir = ROOT / "target/c11-quickjs/obj"
    obj_dir.mkdir(parents=True, exist_ok=True)
    sysroot_inc = ROOT / "crates/rustic-libc/include/sysroot"

    base_cflags = [
        cc,
        "-std=gnu11",
        "-Os",
        "-ffreestanding",
        "-nostdinc",
        f"-I{sysroot_inc}",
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
    ]

    # 3. Compile `crates/rustic-libc/c_src/{variadic,fp_abi}.c`.
    variadic_obj = obj_dir / "variadic.o"
    fp_abi_obj = obj_dir / "fp_abi.o"
    for c_name, out_obj in [("variadic.c", variadic_obj), ("fp_abi.c", fp_abi_obj)]:
        subprocess.run(
            base_cflags
            + [
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(ROOT / "crates/rustic-libc/c_src" / c_name),
                "-o",
                str(out_obj),
            ],
            cwd=ROOT,
            check=True,
        )

    # 4. Compile all 5 unmodified upstream QuickJS C files (cached across rebuilds).
    qjs_defs = [
        f'-DCONFIG_VERSION="{QJS_VERSION}"',
        "-D_GNU_SOURCE",
        f"-I{qjs_src}",
    ]
    objs = [variadic_obj, fp_abi_obj]
    for name in QJS_CORE_SOURCES:
        src = qjs_src / name
        obj = obj_dir / (name[:-2] + ".o")
        if not obj.is_file() or obj.stat().st_mtime < src.stat().st_mtime:
            subprocess.run(
                base_cflags + qjs_defs + ["-c", str(src), "-o", str(obj)],
                cwd=ROOT,
                check=True,
            )
        objs.append(obj)

    # 5. Compile RusticOS QuickJS CLI wrapper.
    main_obj = obj_dir / "rustic_qjs_main.o"
    subprocess.run(
        base_cflags
        + [
            f'-DCONFIG_VERSION="{QJS_VERSION}"',
            "-D_GNU_SOURCE",
            "-isystem",
            str(qjs_src),
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
            str(ROOT / "examples/c11-quickjs/rustic_qjs_main.c"),
            "-o",
            str(main_obj),
        ],
        cwd=ROOT,
        check=True,
    )
    objs.insert(0, main_obj)

    # 6. Link into a standalone W^X Ring-3 ELF64 executable.
    if out_elf is None:
        out_elf = ROOT / "target/native/qjs.elf"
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
        ]
        + [str(o) for o in objs]
        + [str(staticlib), "-o", str(out_elf)]
    )
    subprocess.run(cmd, cwd=ROOT, check=True)
    return out_elf.resolve()


def sign_quickjs_rpkg(
    elf_path: Path,
    out_rpkg: Path,
    seed_hex: str,
    dest_path: str = "/apps/qjs.elf",
    version: str = QJS_VERSION,
    pubkey_out: Path | None = None,
) -> Path:
    """Signs `qjs.elf` + `.app` Spotlight manifest + MIT notice into `quickjs.rpkg`."""
    subprocess.run(
        ["cargo", "build", "-p", "rustic-mkfs", "--locked"],
        cwd=ROOT,
        check=True,
    )
    mkfs = ROOT / "target/debug/rustic-mkfs"
    out_rpkg.parent.mkdir(parents=True, exist_ok=True)
    app_manifest_dest = dest_path.rsplit(".", 1)[0] + ".app"
    license_src = ROOT / "licenses/quickjs-MIT.txt"
    with tempfile.NamedTemporaryFile("w", suffix=".app", delete=False, encoding="utf-8") as mf:
        mf.write(
            f"name=QuickJS {QJS_VERSION}\n"
            f"exec={dest_path}\n"
            "desc=Upstream QuickJS ES2023+ Interpreter (MIT, W^X zero-JIT)\n"
            "keywords=javascript js quickjs es2023 interpreter c11\n"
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
                "quickjs",
                "--version",
                version,
                "--exec-file",
                f"{dest_path}={elf_path}",
                "--file",
                f"{app_manifest_dest}={manifest_host}",
                "--file",
                f"/licenses/quickjs-MIT.txt={license_src}",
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
    elf = build_c11_quickjs(args.out)
    print(f"Built upstream QuickJS {QJS_VERSION} Ring-3 ELF: {elf} ({elf.stat().st_size} bytes)")
    if args.rpkg_out is not None:
        rpkg = sign_quickjs_rpkg(elf, args.rpkg_out, args.seed_hex, pubkey_out=args.pubkey_out)
        print(f"Signed .rpkg: {rpkg} ({rpkg.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
