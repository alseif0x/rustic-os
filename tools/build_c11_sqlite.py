#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-compile unmodified upstream SQLite 3.49.1 amalgamation (Public Domain)
for RusticOS Ring-3 (`x86_64-unknown-rustic`) with `-DSQLITE_OS_OTHER=1` over
`crates/rustic-libc` v3, and optionally package & Ed25519-sign as `sqlite3.rpkg`."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]

SQLITE_VERSION = "3.49.1"
SQLITE_ZIP_NAME = "sqlite-amalgamation-3490100.zip"
SQLITE_URL = f"https://www.sqlite.org/2025/{SQLITE_ZIP_NAME}"
SQLITE_SHA256 = "6cebd1d8403fc58c30e93939b246f3e6e58d0765a5cd50546f16c00fd805d2c3"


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


def ensure_sqlite_source() -> Path:
    cache_dir = ROOT / ".cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    archive = cache_dir / SQLITE_ZIP_NAME
    if not archive.is_file():
        print(f"Downloading {SQLITE_URL} ...")
        urllib.request.urlretrieve(SQLITE_URL, archive)
    digest = sha256_file(archive)
    if digest != SQLITE_SHA256:
        raise RuntimeError(
            f"SHA-256 mismatch for {archive}: got {digest}, expected {SQLITE_SHA256}"
        )

    extract_root = ROOT / "target/c11-sqlite3/src"
    src_dir = extract_root / "sqlite-amalgamation-3490100"
    if not (src_dir / "sqlite3.c").is_file():
        extract_root.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive, "r") as zf:
            zf.extractall(extract_root)
    return src_dir


def build_c11_sqlite(out_elf: Path | None = None) -> Path:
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

    # 2. Extract SHA-256-verified upstream SQLite amalgamation.
    sqlite_src = ensure_sqlite_source()
    obj_dir = ROOT / "target/c11-sqlite3/obj"
    obj_dir.mkdir(parents=True, exist_ok=True)
    sysroot_inc = ROOT / "crates/rustic-libc/include/sysroot"

    base_cflags = [
        cc,
        "-std=c11",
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

    # 4. Compile unmodified upstream `sqlite3.c` with SQLITE_OS_OTHER=1 (cached across rebuilds).
    sqlite_c = sqlite_src / "sqlite3.c"
    sqlite_obj = obj_dir / "sqlite3.o"
    if not sqlite_obj.is_file() or sqlite_obj.stat().st_mtime < sqlite_c.stat().st_mtime:
        subprocess.run(
            base_cflags
            + [
                "-DSQLITE_OS_OTHER=1",
                "-DSQLITE_THREADSAFE=0",
                "-DSQLITE_OMIT_LOAD_EXTENSION=1",
                "-DSQLITE_OMIT_WAL=1",
                "-DSQLITE_TEMP_STORE=3",
                "-DSQLITE_DISABLE_LFS=1",
                "-DSQLITE_DEFAULT_MEMSTATUS=0",
                "-DSQLITE_DQS=0",
                f"-I{sqlite_src}",
                "-c",
                str(sqlite_c),
                "-o",
                str(sqlite_obj),
            ],
            cwd=ROOT,
            check=True,
        )

    # 5. Compile RusticOS `rusticfs` VFS + CLI wrapper.
    main_obj = obj_dir / "rustic_sqlite_main.o"
    subprocess.run(
        base_cflags
        + [
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{sqlite_src}",
            "-c",
            str(ROOT / "examples/c11-sqlite3/rustic_sqlite_main.c"),
            "-o",
            str(main_obj),
        ],
        cwd=ROOT,
        check=True,
    )

    # 6. Link into a standalone W^X Ring-3 ELF64 executable.
    if out_elf is None:
        out_elf = ROOT / "target/native/sqlite3.elf"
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
            str(sqlite_obj),
            str(variadic_obj),
            str(fp_abi_obj),
            str(staticlib),
            "-o",
            str(out_elf),
        ]
    )
    subprocess.run(cmd, cwd=ROOT, check=True)
    return out_elf.resolve()


def sign_sqlite_rpkg(
    elf_path: Path,
    out_rpkg: Path,
    seed_hex: str,
    dest_path: str = "/apps/sqlite3.elf",
    version: str = SQLITE_VERSION,
    pubkey_out: Path | None = None,
) -> Path:
    """Signs `sqlite3.elf` + `.app` Spotlight manifest + Public Domain notice into `.rpkg`."""
    subprocess.run(
        ["cargo", "build", "-p", "rustic-mkfs", "--locked"],
        cwd=ROOT,
        check=True,
    )
    mkfs = ROOT / "target/debug/rustic-mkfs"
    out_rpkg.parent.mkdir(parents=True, exist_ok=True)
    app_manifest_dest = dest_path.rsplit(".", 1)[0] + ".app"
    license_src = ROOT / "licenses/sqlite3-PublicDomain.txt"
    with tempfile.NamedTemporaryFile("w", suffix=".app", delete=False, encoding="utf-8") as mf:
        mf.write(
            "name=SQLite 3.49.1\n"
            f"exec={dest_path}\n"
            "desc=Upstream SQLite 3.49.1 Relational Database Engine (rusticfs VFS)\n"
            "keywords=sqlite sql database storage c11\n"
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
                "sqlite3",
                "--version",
                version,
                "--exec-file",
                f"{dest_path}={elf_path}",
                "--file",
                f"{app_manifest_dest}={manifest_host}",
                "--file",
                f"/licenses/sqlite3-PublicDomain.txt={license_src}",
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
    elf = build_c11_sqlite(args.out)
    print(f"Built upstream SQLite {SQLITE_VERSION} Ring-3 ELF: {elf} ({elf.stat().st_size} bytes)")
    if args.rpkg_out is not None:
        rpkg = sign_sqlite_rpkg(elf, args.rpkg_out, args.seed_hex, pubkey_out=args.pubkey_out)
        print(f"Signed .rpkg: {rpkg} ({rpkg.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
