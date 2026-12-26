#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and W^X-verify standalone `x86_64-unknown-rustic` Rust `std`-style apps."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
TARGET_SPEC = ROOT / "targets/x86_64-unknown-rustic.json"

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EM_X86_64 = 62
PT_LOAD = 1
PF_X = 1
PF_W = 2
PF_R = 4


def _format_flags(p_flags: int) -> str:
    return (
        ("R" if p_flags & PF_R else "")
        + ("W" if p_flags & PF_W else "")
        + ("X" if p_flags & PF_X else "")
    ) or "---"


def validate_target_spec(spec_path: Path = TARGET_SPEC) -> dict:
    """Validate `targets/x86_64-unknown-rustic.json` target contract fields."""
    spec = json.loads(Path(spec_path).read_text(encoding="utf-8"))
    if not isinstance(spec, dict):
        raise ValueError("target spec must be a JSON object")
    expected = {
        "arch": "x86_64",
        "os": "rustic",
        "linker": "rust-lld",
        "target-endian": "little",
    }
    for key, want in expected.items():
        got = spec.get(key)
        if got != want:
            raise ValueError(f"target spec mismatch for {key!r}: expected {want!r}, got {got!r}")
    if int(spec.get("target-pointer-width", 0)) != 64:
        raise ValueError("target spec must declare 64-bit pointer width")
    return spec


def validate_elf64_wx(elf_bytes: bytes) -> dict:
    """Verify an x86_64 ELF64 binary enforces strict W^X across all PT_LOAD segments."""
    if len(elf_bytes) < 64 or elf_bytes[:4] != ELF_MAGIC:
        raise ValueError("invalid ELF magic or truncated ELF64 header")
    if elf_bytes[4] != ELFCLASS64 or elf_bytes[5] != ELFDATA2LSB:
        raise ValueError("binary must be little-endian ELF64")

    (
        _e_type,
        e_machine,
        _e_version,
        e_entry,
        e_phoff,
        _e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
    ) = struct.unpack_from("<HHIQQQIHHH", elf_bytes, 16)
    if e_machine != EM_X86_64:
        raise ValueError(f"unsupported ELF e_machine: expected {EM_X86_64}, got {e_machine}")
    if e_phentsize < 56 or e_phnum == 0:
        raise ValueError("ELF64 image has no valid program headers")
    if e_phoff + e_phentsize * e_phnum > len(elf_bytes):
        raise ValueError("ELF64 program header table extends past EOF")

    load_segments = []
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
            struct.unpack_from("<IIQQQQQQ", elf_bytes, off)
        )
        if p_type != PT_LOAD:
            continue
        if (p_flags & PF_W) and (p_flags & PF_X):
            raise ValueError(
                f"W^X violation in PT_LOAD[{idx}] at 0x{p_vaddr:x}: flags=0x{p_flags:x}"
            )
        if p_filesz > p_memsz or p_offset + p_filesz > len(elf_bytes):
            raise ValueError(f"PT_LOAD[{idx}] file bounds exceed ELF image")
        load_segments.append(
            {
                "index": idx,
                "vaddr": p_vaddr,
                "filesz": p_filesz,
                "memsz": p_memsz,
                "p_flags": p_flags,
                "flags": _format_flags(p_flags),
            }
        )

    if not load_segments:
        raise ValueError("ELF64 image contains zero PT_LOAD segments")
    if not any(seg["p_flags"] & PF_X for seg in load_segments):
        raise ValueError("ELF64 image contains no executable PT_LOAD segment")
    return {"entry": e_entry, "load_segments": load_segments, "wx_strict": True}


def _cargo_env(env: dict | None) -> dict:
    run_env = (os.environ if env is None else env).copy()
    cargo_bin = str(Path.home() / ".cargo/bin")
    path_parts = run_env.get("PATH", "").split(os.pathsep) if run_env.get("PATH") else []
    if shutil.which("cargo", path=run_env.get("PATH")) is None and Path(cargo_bin).is_dir():
        run_env["PATH"] = os.pathsep.join([cargo_bin, *path_parts])
    return run_env


def build_rust_std_app(
    package: str,
    bin_name: str,
    out_path: Path | None = None,
    *,
    root: Path = ROOT,
    spec_path: Path = TARGET_SPEC,
    env: dict | None = None,
) -> dict:
    """Validate target spec, compile `package`, verify W^X ELF64, and optionally copy to `out_path`."""
    validate_target_spec(spec_path)
    run_env = _cargo_env(env)
    cmd = [
        "cargo",
        "build",
        "-p",
        package,
        "--features",
        "native",
        "--target",
        "x86_64-unknown-none",
        "--release",
        "--locked",
    ]
    subprocess.run(cmd, cwd=root, env=run_env, check=True)

    target_dir = Path(run_env.get("CARGO_TARGET_DIR", root / "target"))
    if not target_dir.is_absolute():
        target_dir = root / target_dir
    built_elf = target_dir / "x86_64-unknown-none/release" / bin_name
    elf_bytes = built_elf.read_bytes()
    elf_info = validate_elf64_wx(elf_bytes)
    digest = hashlib.sha256(elf_bytes).hexdigest()

    dest = built_elf
    if out_path is not None:
        dest = Path(out_path).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(elf_bytes)

    return {
        "package": package,
        "bin": bin_name,
        "elf_path": str(dest),
        "bytes": len(elf_bytes),
        "sha256": digest,
        **elf_info,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", required=True, help="Cargo package name (e.g. rustic-std-smoke)")
    parser.add_argument("--bin", dest="bin_name", required=True, help="Binary name (e.g. std-smoke)")
    parser.add_argument("--out", type=Path, default=None, help="Optional destination path for ELF64")
    parser.add_argument("--target-spec", type=Path, default=TARGET_SPEC)
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args()

    report = build_rust_std_app(
        args.package,
        args.bin_name,
        args.out,
        spec_path=args.target_spec,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        segs = ",".join(f"{s['flags']}@0x{s['vaddr']:x}" for s in report["load_segments"])
        print(
            f"elf={report['elf_path']} bytes={report['bytes']} "
            f"sha256={report['sha256']} entry=0x{report['entry']:x} segments={segs}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
