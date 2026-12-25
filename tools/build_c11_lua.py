#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-compile unmodified upstream Lua 5.4.7 (MIT) for RusticOS Ring-3
(`x86_64-unknown-rustic`) strictly against `crates/rustic-libc` v3, and
optionally package & Ed25519-sign it as `lua-5.4.rpkg`."""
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

LUA_VERSION = "5.4.7"
LUA_URL = f"https://www.lua.org/ftp/lua-{LUA_VERSION}.tar.gz"
LUA_SHA256 = "9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30"

# All upstream Lua 5.4.7 core, stdlib, and CLI source files (excluding `luac.c`).
LUA_CORE_SOURCES = [
    "lapi.c",
    "lauxlib.c",
    "lbaselib.c",
    "lcode.c",
    "lcorolib.c",
    "lctype.c",
    "ldblib.c",
    "ldebug.c",
    "ldo.c",
    "ldump.c",
    "lfunc.c",
    "lgc.c",
    "linit.c",
    "liolib.c",
    "llex.c",
    "lmathlib.c",
    "lmem.c",
    "loadlib.c",
    "lobject.c",
    "lopcodes.c",
    "loslib.c",
    "lparser.c",
    "lstate.c",
    "lstring.c",
    "lstrlib.c",
    "ltable.c",
    "ltablib.c",
    "ltm.c",
    "lua.c",
    "lundump.c",
    "lutf8lib.c",
    "lvm.c",
    "lzio.c",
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


def ensure_lua_source() -> Path:
    cache_dir = ROOT / ".cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    archive = cache_dir / f"lua-{LUA_VERSION}.tar.gz"
    if not archive.is_file():
        print(f"Downloading {LUA_URL} ...")
        urllib.request.urlretrieve(LUA_URL, archive)
    digest = sha256_file(archive)
    if digest != LUA_SHA256:
        raise RuntimeError(
            f"SHA-256 mismatch for {archive}: got {digest}, expected {LUA_SHA256}"
        )

    extract_root = ROOT / "target/c11-lua/src"
    src_dir = extract_root / f"lua-{LUA_VERSION}/src"
    if not (src_dir / "lua.c").is_file():
        extract_root.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive, "r:gz") as tf:
            tf.extractall(extract_root, filter="data")
    return src_dir


def build_c11_lua(out_elf: Path | None = None) -> Path:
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

    # 2. Extract SHA-256-verified upstream Lua 5.4.7 sources.
    lua_src = ensure_lua_source()
    obj_dir = ROOT / "target/c11-lua/obj"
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

    # 4. Compile all 33 unmodified upstream Lua 5.4.7 C files.
    objs = [variadic_obj, fp_abi_obj]
    for name in LUA_CORE_SOURCES:
        src = lua_src / name
        if not src.is_file():
            raise RuntimeError(f"missing upstream Lua source: {src}")
        obj = obj_dir / (name[:-2] + ".o")
        subprocess.run(
            base_cflags
            + [
                "-DLUA_32BITS=0",
                "-D_RUSTIC_OS=1",
                f"-I{lua_src}",
                "-c",
                str(src),
                "-o",
                str(obj),
            ],
            cwd=ROOT,
            check=True,
        )
        objs.append(obj)

    # 5. Link into a standalone W^X Ring-3 ELF64 executable using rustic-libc's linker script.
    if out_elf is None:
        out_elf = ROOT / "target/native/lua.elf"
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


def sign_lua_rpkg(
    elf_path: Path,
    out_rpkg: Path,
    seed_hex: str,
    dest_path: str = "/apps/lua.elf",
    version: str = LUA_VERSION,
    pubkey_out: Path | None = None,
) -> Path:
    """Signs `lua.elf` + `.app` Spotlight manifest + MIT license into a verified `.rpkg`."""
    subprocess.run(
        ["cargo", "build", "-p", "rustic-mkfs", "--locked"],
        cwd=ROOT,
        check=True,
    )
    mkfs = ROOT / "target/debug/rustic-mkfs"
    out_rpkg.parent.mkdir(parents=True, exist_ok=True)
    app_manifest_dest = dest_path.rsplit(".", 1)[0] + ".app"
    license_src = ROOT / "licenses/lua-5.4.7-MIT.txt"
    with tempfile.NamedTemporaryFile("w", suffix=".app", delete=False, encoding="utf-8") as mf:
        mf.write(
            "name=Lua 5.4.7\n"
            f"exec={dest_path}\n"
            "desc=Upstream Lua 5.4.7 Interpreter (MIT, rustic-libc v3)\n"
            "keywords=lua scripting interpreter c11 language\n"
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
                "lua-5.4",
                "--version",
                version,
                "--exec-file",
                f"{dest_path}={elf_path}",
                "--file",
                f"{app_manifest_dest}={manifest_host}",
                "--file",
                f"/licenses/lua-5.4.7-MIT.txt={license_src}",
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
    elf = build_c11_lua(args.out)
    print(f"Built upstream Lua {LUA_VERSION} Ring-3 ELF: {elf} ({elf.stat().st_size} bytes)")
    if args.rpkg_out is not None:
        rpkg = sign_lua_rpkg(elf, args.rpkg_out, args.seed_hex, pubkey_out=args.pubkey_out)
        print(f"Signed .rpkg: {rpkg} ({rpkg.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
