#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""RusticOS External App SDK v2 (`rustic-pkg-sdk`):
Scaffolds, builds (`wasm32-wasip1` Rust, `rustic-libc` v3 C11 CLI/GUI, and native
`x86_64-unknown-none` Rust), generates `.app` manifests, Ed25519-signs `.rpkg`
archives, builds self-hosted signed remote package catalogs (`repo-index`), and
runs one-command live UEFI QEMU verification (`qemu-verify`) completely outside
the RusticOS monorepo using only the Python standard library.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_DIR = ROOT / "sdk-template"
sys.path.insert(0, str(ROOT / "tools"))

import environment  # noqa: E402
import rustic_sdk_cli  # noqa: E402
from boot_support import image as boot_image, iso_builder, rbus_runner, vfs_runner  # noqa: E402

APP_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
ELF64_X86_64_PREFIX = b"\x7fELF\x02\x01"
WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"
RPKG_MAGIC = b"RUSTPKG1"
VALID_TEMPLATES = ("wasm-rust", "c11", "c11-gui", "rust-native")


def validate_app_name(name: str) -> None:
    if not APP_NAME_RE.match(name):
        raise ValueError(
            f"invalid app name '{name}': must match ^[a-z][a-z0-9_-]{{0,31}}$"
        )


def _pinned_toolchain() -> str | None:
    tc = ROOT / "rust-toolchain.toml"
    if tc.is_file():
        data = tomllib.loads(tc.read_text(encoding="utf-8"))
        ch = data.get("toolchain", {}).get("channel")
        if ch:
            return str(ch)
    return None


def _cargo_env() -> dict[str, str]:
    env = os.environ.copy()
    cargo_bin = str(Path.home() / ".cargo/bin")
    if cargo_bin not in env.get("PATH", ""):
        env["PATH"] = f"{cargo_bin}:{env.get('PATH', '')}"
    tc = _pinned_toolchain()
    if tc and not env.get("RUSTUP_TOOLCHAIN"):
        env["RUSTUP_TOOLCHAIN"] = tc
    return env


def cmd_verify(pkg_path: Path, pubkey_path: Path) -> str:
    """Verify an Ed25519-signed `.rpkg` archive using `rustic-mkfs`."""
    mkfs = vfs_runner.ensure_mkfs(ROOT, env=_cargo_env())
    proc = subprocess.run(
        [str(mkfs), "pkg-verify", str(Path(pkg_path).resolve()), "--pubkey", str(Path(pubkey_path).resolve())],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"package verification failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout.strip()


def _find_rust_lld() -> Path:
    sysroot = Path(
        subprocess.check_output(
            ["rustc", "--print", "sysroot"], cwd=ROOT, env=_cargo_env(), text=True
        ).strip()
    )
    for cand in sysroot.rglob("rust-lld"):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    lld = shutil.which("ld.lld") or shutil.which("lld")
    if lld:
        return Path(lld)
    raise RuntimeError("neither rust-lld nor ld.lld found in PATH/sysroot")


def _ensure_rustic_libc_staticlib() -> Path:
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
        env=_cargo_env(),
        check=True,
    )
    lib = ROOT / "target/x86_64-unknown-none/release/librustic_libc.a"
    if not lib.is_file():
        raise RuntimeError(f"missing staticlib: {lib}")
    return lib


def render_app_manifest(
    *,
    title: str,
    exec_path: str,
    description: str,
    keywords: str,
) -> str:
    if not exec_path.startswith("/") or ".." in exec_path:
        raise ValueError(f"invalid guest exec path: {exec_path!r}")
    return (
        f"name={title.strip()}\n"
        f"exec={exec_path.strip()}\n"
        f"desc={description.strip()}\n"
        f"keywords={keywords.strip()}\n"
    )


def load_project_meta(project_dir: Path) -> dict[str, str]:
    proj = Path(project_dir).resolve()
    meta_file = proj / "rustic-app.toml"
    if meta_file.is_file():
        raw = tomllib.loads(meta_file.read_text(encoding="utf-8"))
        name = str(raw["name"])
        validate_app_name(name)
        kind = str(raw.get("kind", "rust-native"))
        if kind not in VALID_TEMPLATES:
            raise ValueError(f"unsupported rustic-app.toml kind: {kind!r}")
        ext = "wasm" if kind == "wasm-rust" else "elf"
        return {
            "name": name,
            "title": str(raw.get("title", name)),
            "version": str(raw.get("version", "0.1.0")),
            "kind": kind,
            "exec": str(raw.get("exec", f"/apps/{name}.{ext}")),
            "description": str(raw.get("description", f"External RusticOS app {name}")),
            "keywords": str(raw.get("keywords", f"external {kind} {name}")),
        }
    # Legacy rust-native fallback without rustic-app.toml.
    cargo_toml = proj / "Cargo.toml"
    if cargo_toml.is_file():
        text = cargo_toml.read_text(encoding="utf-8")
        m = re.search(r'^name\s*=\s*"([^"]+)"', text, re.MULTILINE)
        if not m:
            raise ValueError(f"missing package name in {cargo_toml}")
        name = m.group(1)
        return {
            "name": name,
            "title": name,
            "version": "0.1.0",
            "kind": "rust-native",
            "exec": f"/apps/{name}.elf",
            "description": f"Native RusticOS Ring-3 app {name}",
            "keywords": f"rust native {name}",
        }
    raise ValueError(f"no rustic-app.toml or Cargo.toml found in {proj}")


def cmd_new(
    name: str,
    dest_dir: Path,
    *,
    template: str = "wasm-rust",
    title: str | None = None,
    version: str = "0.1.0",
    description: str | None = None,
) -> Path:
    validate_app_name(name)
    if template not in VALID_TEMPLATES:
        raise ValueError(f"unknown template '{template}'; choose from {VALID_TEMPLATES}")
    dest = Path(dest_dir).resolve()
    if template == "rust-native":
        rustic_sdk_cli.cmd_new(name, dest)
        app_title = title or name.replace("-", " ").replace("_", " ").title()
        app_desc = description or f"Standalone native RusticOS app ({name})"
        (dest / "rustic-app.toml").write_text(
            f'# SPDX-License-Identifier: Apache-2.0\n'
            f'name = "{name}"\n'
            f'title = "{app_title}"\n'
            f'version = "{version}"\n'
            f'kind = "rust-native"\n'
            f'exec = "/apps/{name}.elf"\n'
            f'description = "{app_desc}"\n'
            f'keywords = "rust native external sdk {name}"\n',
            encoding="utf-8",
        )
        return dest

    if dest.exists() and any(dest.iterdir()):
        raise ValueError(f"destination directory is not empty: {dest}")
    dest.mkdir(parents=True, exist_ok=True)

    app_title = title or name.replace("-", " ").replace("_", " ").title()
    app_desc = description or f"Standalone external {template} RusticOS app ({name})"
    src_tmpl = TEMPLATE_DIR / ("c11-app" if template == "c11" else template)
    subs = {
        "__APP_NAME__": name,
        "__APP_TITLE__": app_title,
        "__APP_VERSION__": version,
        "__APP_DESC__": app_desc,
    }
    for tmpl_file in sorted(src_tmpl.rglob("*.tmpl")):
        rel = tmpl_file.relative_to(src_tmpl)
        out_path = dest / str(rel)[:-5]
        out_path.parent.mkdir(parents=True, exist_ok=True)
        content = tmpl_file.read_text(encoding="utf-8")
        for k, v in subs.items():
            content = content.replace(k, v)
        out_path.write_text(content, encoding="utf-8")

    # Copy rust-toolchain.toml for deterministic wasm32-wasip1 builds outside the monorepo.
    if template == "wasm-rust":
        tc = ROOT / "rust-toolchain.toml"
        if tc.is_file():
            shutil.copyfile(tc, dest / "rust-toolchain.toml")
    return dest


def _build_wasm_rust(proj: Path, name: str) -> Path:
    subprocess.run(
        ["cargo", "build", "--target", "wasm32-wasip1", "--release"],
        cwd=proj,
        env=_cargo_env(),
        check=True,
    )
    wasm_name = name.replace("-", "_") + ".wasm"
    cand = proj / "target/wasm32-wasip1/release" / wasm_name
    if not cand.is_file():
        cand = proj / "target/wasm32-wasip1/release" / f"{name}.wasm"
    if not cand.is_file() or not cand.read_bytes().startswith(WASM_MAGIC):
        raise RuntimeError(f"built artifact is not a valid WebAssembly 1.0 module: {cand}")
    return cand.resolve()


def _build_c11(proj: Path, name: str) -> Path:
    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if not cc:
        raise RuntimeError("no C11 compiler (gcc/clang/cc) found")
    lld = _find_rust_lld()
    gcc_inc = subprocess.check_output([cc, "-print-file-name=include"], text=True).strip()
    staticlib = _ensure_rustic_libc_staticlib()

    sysroot_inc = ROOT / "crates/rustic-libc/include/sysroot"
    c_sources = sorted(proj.glob("*.c"))
    if not c_sources:
        raise RuntimeError(f"no .c source files found in {proj}")

    build_dir = proj / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    cflags = [
        cc,
        "-std=c11",
        "-O2",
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
        "-Wall",
        "-Wextra",
        "-Werror",
    ]

    objs: list[Path] = []
    for helper in ("variadic.c", "fp_abi.c"):
        obj = build_dir / (helper[:-2] + ".o")
        subprocess.run(
            cflags + ["-c", str(ROOT / "crates/rustic-libc/c_src" / helper), "-o", str(obj)],
            cwd=proj,
            check=True,
        )
        objs.append(obj)

    for src in c_sources:
        obj = build_dir / (src.stem + ".o")
        subprocess.run(
            cflags + [f"-I{proj}", "-c", str(src), "-o", str(obj)],
            cwd=proj,
            check=True,
        )
        objs.append(obj)

    out_elf = build_dir / f"{name}.elf"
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
    subprocess.run(cmd, cwd=proj, check=True)
    header = out_elf.read_bytes()[:64]
    if header[:6] != ELF64_X86_64_PREFIX or header[16:20] != b"\x02\x00\x3e\x00":
        raise RuntimeError(f"built C11 artifact is not a static x86_64 ELF64: {out_elf}")
    return out_elf.resolve()


def cmd_build(project_dir: Path) -> Path:
    proj = Path(project_dir).resolve()
    meta = load_project_meta(proj)
    kind = meta["kind"]
    if kind == "wasm-rust":
        return _build_wasm_rust(proj, meta["name"])
    if kind in ("c11", "c11-gui"):
        return _build_c11(proj, meta["name"])
    prev_path = os.environ.get("PATH", "")
    prev_tc = os.environ.get("RUSTUP_TOOLCHAIN")
    cenv = _cargo_env()
    try:
        os.environ["PATH"] = cenv["PATH"]
        if "RUSTUP_TOOLCHAIN" in cenv:
            os.environ["RUSTUP_TOOLCHAIN"] = cenv["RUSTUP_TOOLCHAIN"]
        return rustic_sdk_cli.cmd_build(proj)
    finally:
        os.environ["PATH"] = prev_path
        if prev_tc is None:
            os.environ.pop("RUSTUP_TOOLCHAIN", None)
        else:
            os.environ["RUSTUP_TOOLCHAIN"] = prev_tc


def _validate_seed_hex(seed_hex: str) -> str:
    cleaned = seed_hex.strip().lower()
    if len(cleaned) != 64:
        raise ValueError("seed_hex must be exactly 64 hexadecimal characters")
    int(cleaned, 16)
    return cleaned


def _write_private_seed(path: Path, seed_hex: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, f"{seed_hex}\n".encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return path


def _resolve_signing_seed(
    seed_hex: str | None,
    seed_file: Path | str | None,
    ephemeral_path: Path,
) -> tuple[str, Path | None]:
    if seed_hex is not None and seed_file is not None:
        raise ValueError("specify either --seed-hex or --seed-file, not both")
    if seed_file is not None:
        return _validate_seed_hex(Path(seed_file).resolve().read_text(encoding="utf-8")), None
    if seed_hex is not None:
        return _validate_seed_hex(seed_hex), None
    fresh = secrets.token_hex(32)
    seed_path = _write_private_seed(ephemeral_path, fresh)
    return fresh, seed_path


def cmd_pack(
    project_dir: Path,
    *,
    seed_hex: str | None = None,
    seed_file: Path | str | None = None,
    out_path: Path,
    version: str | None = None,
    pubkey_out: Path | None = None,
) -> Path:
    proj = Path(project_dir).resolve()
    meta = load_project_meta(proj)
    pkg_version = version or meta["version"]
    artifact = cmd_build(proj)
    mkfs = vfs_runner.ensure_mkfs(ROOT, env=_cargo_env())

    out = Path(out_path).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    resolved_seed, generated_seed_path = _resolve_signing_seed(
        seed_hex, seed_file, out.parent / f".{out.stem}-signing.key"
    )
    if generated_seed_path is not None and pubkey_out is None:
        pubkey_out = out.parent / f"{out.stem}.pub"
    if generated_seed_path is not None:
        print(
            f"[rustic-pkg-sdk] generated ephemeral Ed25519 signing seed: "
            f"{generated_seed_path} (mode 0600, pubkey={pubkey_out})",
            file=sys.stderr,
        )
    if pubkey_out is not None:
        pub = Path(pubkey_out).resolve()
        pub.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [str(mkfs), "pubkey", "--seed-hex", resolved_seed, "--out", str(pub)],
            check=True,
            stdout=subprocess.DEVNULL,
        )

    exec_dest = meta["exec"]
    app_manifest_dest = exec_dest.rsplit(".", 1)[0] + ".app"
    manifest_text = render_app_manifest(
        title=meta["title"],
        exec_path=exec_dest,
        description=meta["description"],
        keywords=meta["keywords"],
    )
    with tempfile.NamedTemporaryFile("w", suffix=".app", delete=False, encoding="utf-8") as mf:
        mf.write(manifest_text)
        manifest_host = Path(mf.name)
    try:
        flag = "--file" if meta["kind"] == "wasm-rust" else "--exec-file"
        subprocess.run(
            [
                str(mkfs),
                "pkg-sign",
                str(out),
                "--seed-hex",
                resolved_seed,
                "--name",
                meta["name"],
                "--version",
                pkg_version,
                flag,
                f"{exec_dest}={artifact}",
                "--file",
                f"{app_manifest_dest}={manifest_host}",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
    finally:
        manifest_host.unlink(missing_ok=True)
    return out


def inspect_rpkg(pkg_path: Path) -> dict:
    raw = Path(pkg_path).read_bytes()
    if len(raw) < 12 or raw[:8] != RPKG_MAGIC:
        raise ValueError(f"not a RUSTPKG1 archive: {pkg_path}")
    pos = 8
    (fmt_ver,) = struct.unpack_from("<I", raw, pos)
    pos += 4
    if fmt_ver != 1:
        raise ValueError(f"unsupported RUSTPKG1 format version {fmt_ver}")
    (name_len,) = struct.unpack_from("<H", raw, pos)
    pos += 2
    name = raw[pos : pos + name_len].decode("utf-8")
    pos += name_len
    (ver_len,) = struct.unpack_from("<H", raw, pos)
    pos += 2
    version = raw[pos : pos + ver_len].decode("utf-8")
    pos += ver_len
    pubkey = raw[pos : pos + 32].hex()
    pos += 32
    (file_count,) = struct.unpack_from("<I", raw, pos)
    pos += 4
    payload_sha256 = raw[pos : pos + 32].hex()
    pos += 32
    pos += 64  # Ed25519 signature

    files: list[dict] = []
    for _ in range(file_count):
        (plen,) = struct.unpack_from("<H", raw, pos)
        pos += 2
        fpath = raw[pos : pos + plen].decode("utf-8")
        pos += plen
        flags = raw[pos]
        pos += 1
        (dlen,) = struct.unpack_from("<I", raw, pos)
        pos += 4
        pos += dlen
        files.append({"path": fpath, "executable": bool(flags & 1), "size_bytes": dlen})

    return {
        "name": name,
        "version": version,
        "pubkey_hex": pubkey,
        "payload_sha256": payload_sha256,
        "archive_sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
        "files": files,
    }


def cmd_repo_index(
    repo_dir: Path,
    *,
    seed_hex: str | None = None,
    seed_file: Path | str | None = None,
    channel: str = "stable",
    url_prefix: str = "/repo",
    out_index: Path | None = None,
    catalog_json: Path | None = None,
    pubkey_out: Path | None = None,
) -> Path:
    rdir = Path(repo_dir).resolve()
    pkgs = sorted(p for p in rdir.glob("*.rpkg") if p.is_file())
    if not pkgs:
        raise ValueError(f"no .rpkg files found in {rdir}")

    mkfs = vfs_runner.ensure_mkfs(ROOT, env=_cargo_env())
    index_path = Path(out_index).resolve() if out_index else (rdir / "index.sig")
    index_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_seed, generated_seed_path = _resolve_signing_seed(
        seed_hex, seed_file, rdir / ".repo-signing.key"
    )
    if generated_seed_path is not None and pubkey_out is None:
        pubkey_out = rdir / "trusted.pub"
    if generated_seed_path is not None:
        print(
            f"[rustic-pkg-sdk] generated ephemeral Ed25519 repo signing seed: "
            f"{generated_seed_path} (mode 0600, pubkey={pubkey_out})",
            file=sys.stderr,
        )
    prefix = "/" + url_prefix.strip("/") if url_prefix.strip("/") else ""

    cmd = [
        str(mkfs),
        "repo-sign",
        str(index_path),
        "--seed-hex",
        resolved_seed,
        "--channel",
        channel,
    ]
    entries = []
    for pkg in pkgs:
        info = inspect_rpkg(pkg)
        url_path = f"{prefix}/{pkg.name}"
        cmd.extend(["--entry", f"{info['name']}|{info['version']}|{url_path}|{pkg}"])
        entries.append(
            {
                "name": info["name"],
                "version": info["version"],
                "url_path": url_path,
                "filename": pkg.name,
                "size_bytes": info["size_bytes"],
                "sha256": info["archive_sha256"],
                "files": [f["path"] for f in info["files"]],
            }
        )
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)

    if pubkey_out is not None:
        pub = Path(pubkey_out).resolve()
        pub.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [str(mkfs), "pubkey", "--seed-hex", resolved_seed, "--out", str(pub)],
            check=True,
            stdout=subprocess.DEVNULL,
        )

    cat_path = Path(catalog_json).resolve() if catalog_json else (rdir / "catalog.json")
    cat_path.write_text(
        json.dumps(
            {
                "schema": "rustic-pkg-catalog/v1",
                "channel": channel,
                "index_file": index_path.name,
                "packages": entries,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return index_path


def cmd_qemu_verify(
    pkg_path: Path,
    pubkey_path: Path,
    *,
    scope: str = "/work",
    allow_write: bool = True,
    app_args: str = "",
    expect: str | None = None,
    timeout: float = 45.0,
) -> str:
    """One-command live `-smp 2` UEFI QEMU verification for any external `.rpkg`."""
    pkg = Path(pkg_path).resolve()
    pub = Path(pubkey_path).resolve()
    cmd_verify(pkg, pub)
    info = inspect_rpkg(pkg)

    wasm_files = [f["path"] for f in info["files"] if f["path"].endswith(".wasm")]
    elf_files = [f["path"] for f in info["files"] if f["path"].endswith(".elf")]
    if wasm_files:
        guest_bin = wasm_files[0]
        is_wasm = True
    elif elf_files:
        guest_bin = elf_files[0]
        is_wasm = False
    else:
        raise RuntimeError(f"no .wasm or .elf executable found inside {pkg}")

    prev_cwd = Path.cwd()
    prev_path = os.environ.get("PATH", "")
    prev_tc = os.environ.get("RUSTUP_TOOLCHAIN")
    cenv = _cargo_env()
    try:
        os.chdir(ROOT)
        os.environ["PATH"] = cenv["PATH"]
        if "RUSTUP_TOOLCHAIN" in cenv:
            os.environ["RUSTUP_TOOLCHAIN"] = cenv["RUSTUP_TOOLCHAIN"]
        uefi_image = Path(boot_image.build("desktop")).resolve()
        mkfs_bin = vfs_runner.ensure_mkfs(ROOT, env=cenv)
        standalone = iso_builder._locate_standalone_bins()
    finally:
        os.chdir(prev_cwd)
        os.environ["PATH"] = prev_path
        if prev_tc is None:
            os.environ.pop("RUSTUP_TOOLCHAIN", None)
        else:
            os.environ["RUSTUP_TOOLCHAIN"] = prev_tc

    with tempfile.TemporaryDirectory(prefix="rusticos-sdk-verify-") as tmp:
        tmp_root = Path(tmp)
        ovmf_vars = tmp_root / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf_vars)
        disk = tmp_root / "rusticfs-sdk.raw"
        seed = tmp_root / "seed"
        for rel, bin_path in standalone.items():
            dst = seed / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(bin_path, dst)

        for d in ("work", "apps", "home/user", "etc/pkg", "packages"):
            (seed / d).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(pub, seed / "etc/pkg/trusted.pub")
        shutil.copyfile(pkg, seed / f"packages/{pkg.name}")

        subprocess.run(
            [str(mkfs_bin), "format", str(disk), "--size-mib", "64"],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [str(mkfs_bin), "populate", str(disk), "--src", str(seed)],
            check=True,
            capture_output=True,
        )

        cfg = environment.CONFIG
        cmd = [
            "qemu-system-x86_64",
            "-machine", cfg["machine"],
            "-accel", cfg["accelerator"],
            "-cpu", cfg["cpu"],
            "-smp", "2",
            "-m", "384M",
            "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
            "-drive", f"if=pflash,format=raw,file={ovmf_vars}",
            "-drive", f"if=virtio,format=raw,readonly=on,file={uefi_image}",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-display", "none",
            "-serial", "stdio",
            "-monitor", "none",
            "-no-reboot",
            *vfs_runner.virtio_storage_args(disk),
        ]

        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            shell = rbus_runner.SerialShellDriver(proc.stdin, proc.stdout.fileno())
            shell.wait_for("rustic> ", deadline=time.monotonic() + timeout)

            inst_out = shell.run_command(
                f"pkg install /packages/{pkg.name}",
                deadline=time.monotonic() + timeout,
            )
            if info["name"] not in inst_out or "error" in inst_out.lower():
                raise RuntimeError(f"pkg install failed:\n{inst_out}")

            write_flag = " --write" if allow_write else ""
            tail_args = f" {app_args.strip()}" if app_args.strip() else ""
            if is_wasm:
                exec_cmd = f"wasm run {guest_bin} --scope {scope}{write_flag}{tail_args}"
            else:
                exec_cmd = f"run {guest_bin} --scope {scope}{write_flag}{tail_args}"
            run_out = shell.run_command(exec_cmd, deadline=time.monotonic() + timeout)
            if "code=0" not in run_out:
                raise RuntimeError(f"guest execution did not exit cleanly:\n{run_out}")
            if expect and expect not in run_out:
                raise RuntimeError(
                    f"expected substring {expect!r} not found in guest output:\n{run_out}"
                )

            proc.stdin.write(b"poweroff\r")
            proc.stdin.flush()
            tail = shell.wait_for("reclaimed=1", deadline=time.monotonic() + 25.0)
            rc = proc.wait(timeout=15.0)
            if rc != 0 or "reclaimed=1" not in tail:
                raise RuntimeError(f"clean ACPI S5 poweroff failed (rc={rc}):\n{tail}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)

        subprocess.run(
            [str(mkfs_bin), "fsck", str(disk)],
            check=True,
            capture_output=True,
            text=True,
        )
    return run_out.strip()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_new = sub.add_parser("new", help="Scaffold an external RusticOS app outside the monorepo")
    p_new.add_argument("name", help="Package/app identifier (e.g. notes-app)")
    p_new.add_argument("--dir", required=True, type=Path, help="Destination directory")
    p_new.add_argument(
        "--template",
        choices=VALID_TEMPLATES,
        default="wasm-rust",
        help="App template (default: wasm-rust)",
    )
    p_new.add_argument("--title", default=None, help="Display title for .app manifest")
    p_new.add_argument("--version", default="0.1.0", help="Initial semantic version")
    p_new.add_argument("--desc", default=None, help="Short description for .app manifest")

    p_build = sub.add_parser("build", help="Compile an external RusticOS app project")
    p_build.add_argument("--project", required=True, type=Path, help="Project directory")

    p_pack = sub.add_parser("pack", help="Build, generate .app manifest, and Ed25519-sign .rpkg")
    p_pack.add_argument("--project", required=True, type=Path, help="Project directory")
    p_pack.add_argument("--version", default=None, help="Override package version")
    p_pack.add_argument(
        "--seed-hex",
        default=None,
        help="64-hex Ed25519 signing seed (omit to generate a fresh CSPRNG keypair)",
    )
    p_pack.add_argument(
        "--seed-file",
        type=Path,
        default=None,
        help="Path to file containing 64-hex Ed25519 signing seed",
    )
    p_pack.add_argument("--out", required=True, type=Path, help="Output .rpkg archive path")
    p_pack.add_argument("--pubkey-out", type=Path, default=None, help="Optional 32B pubkey output")

    p_man = sub.add_parser("manifest", help="Generate a standalone Spotlight/Store .app manifest")
    p_man.add_argument("--title", required=True, help="App display title")
    p_man.add_argument("--exec", dest="exec_path", required=True, help="Guest path (/apps/x.elf)")
    p_man.add_argument("--desc", required=True, help="Short app description")
    p_man.add_argument("--keywords", default="app rustic", help="Space-separated search keywords")
    p_man.add_argument("--out", required=True, type=Path, help="Output .app file path")

    p_ver = sub.add_parser("verify", help="Verify an Ed25519-signed .rpkg archive")
    p_ver.add_argument("--pkg", required=True, type=Path, help="Signed .rpkg archive")
    p_ver.add_argument("--pubkey", required=True, type=Path, help="32B trusted Ed25519 pubkey")

    p_repo = sub.add_parser("repo-index", help="Sign a self-hosted remote package catalog index")
    p_repo.add_argument("--dir", required=True, type=Path, help="Directory holding *.rpkg files")
    p_repo.add_argument(
        "--seed-hex",
        default=None,
        help="64-hex Ed25519 repository signing seed (omit to generate a fresh CSPRNG keypair)",
    )
    p_repo.add_argument(
        "--seed-file",
        type=Path,
        default=None,
        help="Path to file containing 64-hex Ed25519 repository signing seed",
    )
    p_repo.add_argument("--channel", default="stable", help="Repository channel name")
    p_repo.add_argument("--url-prefix", default="/repo", help="URL path prefix for .rpkg downloads")
    p_repo.add_argument("--out", type=Path, default=None, help="Output signed index path")
    p_repo.add_argument("--catalog-json", type=Path, default=None, help="Optional catalog.json path")
    p_repo.add_argument("--pubkey-out", type=Path, default=None, help="Optional 32B pubkey output")

    p_qv = sub.add_parser("qemu-verify", help="Install & run an external .rpkg live in UEFI QEMU")
    p_qv.add_argument("--pkg", required=True, type=Path, help="Signed .rpkg archive")
    p_qv.add_argument("--pubkey", required=True, type=Path, help="32B trusted Ed25519 pubkey")
    p_qv.add_argument("--scope", default="/work", help="Scoped workspace directory")
    p_qv.add_argument("--readonly", action="store_true", help="Omit --write grant")
    p_qv.add_argument("--args", default="", help="Arguments passed to the installed app")
    p_qv.add_argument("--expect", default=None, help="Required stdout substring")
    p_qv.add_argument("--timeout", type=float, default=45.0, help="Per-step QEMU timeout (s)")

    args = ap.parse_args(argv)
    if args.cmd == "new":
        print(
            cmd_new(
                args.name,
                args.dir,
                template=args.template,
                title=args.title,
                version=args.version,
                description=args.desc,
            )
        )
    elif args.cmd == "build":
        print(cmd_build(args.project))
    elif args.cmd == "pack":
        print(
            cmd_pack(
                args.project,
                seed_hex=args.seed_hex,
                seed_file=args.seed_file,
                out_path=args.out,
                version=args.version,
                pubkey_out=args.pubkey_out,
            )
        )
    elif args.cmd == "manifest":
        text = render_app_manifest(
            title=args.title,
            exec_path=args.exec_path,
            description=args.desc,
            keywords=args.keywords,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(args.out.resolve())
    elif args.cmd == "verify":
        print(cmd_verify(args.pkg, args.pubkey))
    elif args.cmd == "repo-index":
        print(
            cmd_repo_index(
                args.dir,
                seed_hex=args.seed_hex,
                seed_file=args.seed_file,
                channel=args.channel,
                url_prefix=args.url_prefix,
                out_index=args.out,
                catalog_json=args.catalog_json,
                pubkey_out=args.pubkey_out,
            )
        )
    elif args.cmd == "qemu-verify":
        print(
            cmd_qemu_verify(
                args.pkg,
                args.pubkey,
                scope=args.scope,
                allow_write=not args.readonly,
                app_args=args.args,
                expect=args.expect,
                timeout=args.timeout,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
