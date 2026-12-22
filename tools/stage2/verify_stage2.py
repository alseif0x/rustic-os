#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify Stage 2 C-to-RusticOS PIE cross-compilation and `rustic_libc` ABI parity."""
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
LIBC_INCLUDE = ROOT / "crates/rustic-libc/include"
LIBC_SRC = ROOT / "crates/rustic-libc/src/lib.rs"
STAGE2_C = ROOT / "tools/stage2/test_c_abi.c"

# Standard freestanding compiler-builtins intrinsics supplied by Rust `core` / `compiler_builtins`.
COMPILER_BUILTINS = {"memcpy", "memmove", "memset", "memcmp"}

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_REL = 1
EM_X86_64 = 62
SHT_SYMTAB = 2
SHN_UNDEF = 0
STB_GLOBAL = 1


def exported_rustic_libc_symbols(src_path=LIBC_SRC):
    """Extract all `#[unsafe(no_mangle)] pub [unsafe] extern "C" fn <name>` symbols."""
    text = Path(src_path).read_text(encoding="utf-8")
    pattern = re.compile(
        r"#\[unsafe\(no_mangle\)\]\s+pub\s+(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+([A-Za-z0-9_]+)\s*\("
    )
    return set(pattern.findall(text))


def parse_elf64_rel_symbols(obj_bytes):
    """Parse an ELF64 little-endian x86_64 relocatable object and return (defined, undefined)."""
    if len(obj_bytes) < 64 or obj_bytes[:4] != ELF_MAGIC:
        raise ValueError("not an ELF binary")
    if obj_bytes[4] != ELFCLASS64 or obj_bytes[5] != ELFDATA2LSB:
        raise ValueError("expected ELF64 little-endian object")
    e_type, e_machine = struct.unpack_from("<HH", obj_bytes, 16)
    if e_type != ET_REL or e_machine != EM_X86_64:
        raise ValueError(f"expected ET_REL EM_X86_64, got type={e_type} machine={e_machine}")

    e_shoff = struct.unpack_from("<Q", obj_bytes, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", obj_bytes, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        raise ValueError("missing ELF section headers")

    sections = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        sh_name, sh_type, _flags, _addr, sh_offset, sh_size, sh_link, _info, _align, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", obj_bytes, off)
        )
        sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))

    defined = set()
    undefined = set()
    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type != SHT_SYMTAB or sh_entsize < 24:
            continue
        str_off, str_size = sections[sh_link][1], sections[sh_link][2]
        strtab = obj_bytes[str_off : str_off + str_size]
        count = sh_size // sh_entsize
        for i in range(count):
            entry_off = sh_offset + i * sh_entsize
            st_name, st_info, _st_other, st_shndx, _st_value, _st_size = struct.unpack_from(
                "<IBBHQQ", obj_bytes, entry_off
            )
            if st_name == 0 or st_name >= len(strtab):
                continue
            end = strtab.find(b"\x00", st_name)
            name = strtab[st_name : end if end != -1 else len(strtab)].decode("utf-8", "replace")
            if not name:
                continue
            bind = st_info >> 4
            if st_shndx == SHN_UNDEF:
                undefined.add(name)
            elif bind == STB_GLOBAL:
                defined.add(name)
    return defined, undefined


def select_c_compiler():
    """Choose clang (preferred for explicit `--target=x86_64-unknown-none-elf`) or gcc."""
    if shutil.which("clang"):
        return (
            "clang",
            [
                "clang",
                "--target=x86_64-unknown-none-elf",
                "-std=c11",
                "-ffreestanding",
                "-fPIC",
                "-fno-stack-protector",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
                str(LIBC_INCLUDE),
            ],
        )
    if shutil.which("gcc"):
        return (
            "gcc",
            [
                "gcc",
                "-std=c11",
                "-ffreestanding",
                "-fPIC",
                "-fno-stack-protector",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
                str(LIBC_INCLUDE),
            ],
        )
    return None, None


def verify():
    """Compile `test_c_abi.c` for freestanding x86_64 PIE and verify ABI parity with `rustic-libc`."""
    compiler, base_cmd = select_c_compiler()
    if not compiler:
        raise RuntimeError("neither clang nor gcc found for Stage 2 C verification")

    exported = exported_rustic_libc_symbols()
    allowed = exported | COMPILER_BUILTINS

    with tempfile.TemporaryDirectory(prefix="rustic-stage2-") as tmp:
        obj_path = Path(tmp) / "test_c_abi.o"
        cmd = [*base_cmd, "-c", str(STAGE2_C), "-o", str(obj_path)]
        subprocess.run(cmd, check=True)
        defined, undefined = parse_elf64_rel_symbols(obj_path.read_bytes())

    if "rustic_stage2_c_smoke" not in defined:
        raise AssertionError(f"expected exported C function rustic_stage2_c_smoke, got {defined}")
    unresolved = sorted(sym for sym in undefined if sym not in allowed)
    if unresolved:
        raise AssertionError(
            f"C object references symbols not exported by crates/rustic-libc: {unresolved}"
        )

    return {
        "compiler": compiler,
        "defined": sorted(defined),
        "undefined_verified": sorted(undefined),
        "exported_count": len(exported),
    }


if __name__ == "__main__":
    print(verify())
