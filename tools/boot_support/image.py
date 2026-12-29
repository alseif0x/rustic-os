# SPDX-License-Identifier: Apache-2.0
"""Build an ELF and a disposable FAT32 UEFI volume; never mount host disks."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

import application
import environment
import image_profiles
from .scenarios import MODES

ROOT = environment.ROOT
OUTPUT = ROOT / "artifacts/boot"
# RAM profile sizes the reference suite and the `--memory` flag accept. The
# address budget in kernel/src/arch/x86_64/memory/physical.rs is larger, and the
# manual `run` action plus the memory profile suite can use anything up to it.
MEMORY_PROFILES = (256, 512, 2048)
DEFAULT_MEMORY_MIB = 256
# The bitmap budget is 16 GiB (64 KiB of metadata per GiB).
MAX_MEMORY_MIB = 16384
IMAGE_MODES = MODES


def memory_supported(mode, memory):
    """MiB profiles from the reference up to the bitmap budget, in 256 MiB steps."""
    if mode not in IMAGE_MODES:
        return False
    return memory in MEMORY_PROFILES or (
        DEFAULT_MEMORY_MIB < memory <= MAX_MEMORY_MIB and memory % DEFAULT_MEMORY_MIB == 0
    )


def source_id(*, memory=DEFAULT_MEMORY_MIB, profile=None):
    digest = hashlib.sha256()
    digest.update(f"memory-mib={memory}\0".encode())
    profile_obj = None
    if profile is not None:
        profile_obj = image_profiles.load_profile(profile, root=ROOT)
        recipe_hash = image_profiles.profile_recipe_sha256(profile_obj)
        digest.update(f"profile={profile_obj.id}\0recipe={recipe_hash}\0".encode())
    paths = sorted((ROOT / "kernel").rglob("*.rs"))
    paths += sorted((ROOT / "kernel").rglob("*.S"))
    paths += sorted((ROOT / "crates").rglob("*.rs"))
    paths += sorted((ROOT / "crates").rglob("Cargo.toml"))
    paths += sorted(path for path in (ROOT / "apps").rglob("*") if path.is_file())
    paths += [ROOT / "tools/application.py"]
    if profile_obj is not None:
        paths += [ROOT / "tools/image_profiles.py"]
    paths += [
        ROOT / name
        for name in (
            "kernel/linker.ld",
            "Cargo.toml",
            "Cargo.lock",
            "kernel/Cargo.toml",
            "rust-toolchain.toml",
            ".cargo/config.toml",
        )
    ]
    for path in paths:
        digest.update(str(path.relative_to(ROOT)).encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
    return digest.hexdigest()[:16]


def _prepare_kernel_embed_dir(profile_obj, native_dir, staging_dir):
    """Prepare a temporary RUSTIC_APPLICATION_DIRECTORY with 0-byte disabled slots
    ONLY for non-forbidden kernel catalog entries omitted by a headless/minimal profile.
    Forbidden binaries (e.g. `mcp-adapter.elf`) are NEVER stubbed so compilation fails closed.
    """
    staging = Path(staging_dir)
    for entry in native_dir.iterdir():
        if entry.is_file():
            shutil.copyfile(entry, staging / entry.name)
    included = set(profile_obj.native_apps)
    forbidden = set(profile_obj.forbidden_binaries)
    disabled_slots = []
    for app_name, manifest_name in application.NATIVE_APPS:
        if app_name in included:
            continue
        elf_name = f"{app_name}.elf"
        if elf_name in forbidden:
            continue
        (staging / elf_name).write_bytes(b"")
        (staging / manifest_name).write_bytes(b"")
        disabled_slots.append(app_name)
    return disabled_slots


def build(mode, memory=DEFAULT_MEMORY_MIB, profile=None):
    if mode not in IMAGE_MODES:
        raise ValueError("unsupported fixture")
    if not memory_supported(mode, memory):
        raise ValueError(
            f"{mode} does not accept the {memory} MiB profile"
        )
    profile_obj = image_profiles.load_profile(profile, root=ROOT) if profile is not None else None
    environment.verify()
    environment.fetch_bootloader()
    build_id = source_id(memory=memory, profile=profile_obj)
    env = os.environ.copy()
    env["RUSTIC_BUILD_ID"] = build_id
    native_dir = Path(application.build(ROOT, env, profile=profile_obj))

    if profile_obj is None:
        env["RUSTIC_APPLICATION_DIRECTORY"] = str(native_dir)
        subprocess.run(
            [
                "cargo",
                "build",
                "-p",
                "rustic-kernel",
                "--bin",
                "rustic-os",
                "--features",
                "boot-image",
                "--target",
                "x86_64-unknown-none",
                "--release",
                "--locked",
            ],
            cwd=ROOT,
            env=env,
            check=True,
        )
        kernel = ROOT / "target/x86_64-unknown-none/release/rustic-os"
        provenance = {
            "source_commit": subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
            ).strip(),
            "source_status": subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=ROOT, text=True
            ),
            "application_elf_sha256": environment.digest(native_dir / "sdk-probe.elf"),
            "application_manifest_sha256": environment.digest(native_dir / "app.manifest"),
            "native_applications": {
                name: {
                    suffix: environment.digest(native_dir / (name + suffix))
                    for suffix in (".elf", ".manifest")
                }
                for name in (
                    "supervisor",
                    "shell",
                    "virtio-blk-drv",
                    "virtio-vsock-drv",
                    "virtio-rng-drv",
                    "virtio-net-drv",
                    "vfs-srv",
                    "rbus-broker",
                    "mcp-adapter",
                    "net-srv",
                    "nvme-drv",
                    "compositor",
                    "virtio-input-drv",
                    "ps2-drv",
                    "ahci-drv",
                    "e1000e-drv",
                    "xhci-drv",
                    "virtio-gpu-drv",
                )
            },
            "rustc": subprocess.check_output(["rustc", "--version", "--verbose"], text=True),
            "memory_mib": memory,
        }
        return package(kernel, mode, build_id, provenance)

    no_default, kernel_features = image_profiles.cargo_build_args_for(profile_obj, "rustic-kernel")
    kernel_feature_flags = image_profiles.cargo_feature_cli_flags(no_default, kernel_features)
    included_native = set(profile_obj.native_apps)
    forbidden_bins = set(profile_obj.forbidden_binaries)
    needs_disabled_slots = any(
        app_name not in included_native and f"{app_name}.elf" not in forbidden_bins
        for app_name, _ in application.NATIVE_APPS
    )
    disabled_slots = []
    if needs_disabled_slots:
        with tempfile.TemporaryDirectory(prefix=f"rustic-kembed-{profile_obj.id}-") as tmp_dir:
            disabled_slots = _prepare_kernel_embed_dir(profile_obj, native_dir, tmp_dir)
            env["RUSTIC_APPLICATION_DIRECTORY"] = str(tmp_dir)
            subprocess.run(
                [
                    "cargo",
                    "build",
                    "-p",
                    "rustic-kernel",
                    "--bin",
                    "rustic-os",
                    *kernel_feature_flags,
                    "--target",
                    "x86_64-unknown-none",
                    "--release",
                    "--locked",
                ],
                cwd=ROOT,
                env=env,
                check=True,
            )
    else:
        env["RUSTIC_APPLICATION_DIRECTORY"] = str(native_dir)
        subprocess.run(
            [
                "cargo",
                "build",
                "-p",
                "rustic-kernel",
                "--bin",
                "rustic-os",
                *kernel_feature_flags,
                "--target",
                "x86_64-unknown-none",
                "--release",
                "--locked",
            ],
            cwd=ROOT,
            env=env,
            check=True,
        )

    kernel = ROOT / "target/x86_64-unknown-none/release/rustic-os"
    absence_report = image_profiles.verify_kernel_and_native_absence(
        profile_obj, native_dir=native_dir, kernel_elf=kernel, strict=True
    )
    native_manifest_map = dict(application.NATIVE_APPS)
    provenance = {
        "profile": profile_obj.id,
        "profile_recipe_sha256": image_profiles.profile_recipe_sha256(profile_obj),
        "ai_absence_verified": absence_report["verified"],
        "source_commit": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        "source_status": subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=ROOT, text=True
        ),
        "application_elf_sha256": environment.digest(native_dir / "sdk-probe.elf"),
        "application_manifest_sha256": environment.digest(native_dir / "app.manifest"),
        "native_applications": {
            name: {
                ".elf": environment.digest(native_dir / f"{name}.elf"),
                ".manifest": environment.digest(native_dir / native_manifest_map[name]),
            }
            for name in profile_obj.native_apps
            if name != "sdk-probe"
        },
        **({"disabled_catalog_slots": disabled_slots} if disabled_slots else {}),
        "rustc": subprocess.check_output(["rustc", "--version", "--verbose"], text=True),
        "memory_mib": memory,
    }
    return package(kernel, mode, build_id, provenance, profile=profile_obj)


def image_directory(mode, memory=DEFAULT_MEMORY_MIB, profile=None):
    """One directory per fixture and RAM profile: a non-reference profile never
    overwrites the reference `artifacts/boot/<mode>/` image and metadata."""
    name = mode if memory == DEFAULT_MEMORY_MIB else f"{mode}-{memory}"
    if profile is None:
        return OUTPUT / name
    profile_id = (
        profile.id
        if isinstance(profile, image_profiles.ImageProfile)
        else image_profiles.load_profile(profile, root=ROOT).id
    )
    return OUTPUT / "profiles" / profile_id / name


def package(kernel, mode, build_id, provenance, profile=None):
    """Package a prebuilt ELF using trusted reference files, without compiling."""
    if mode not in IMAGE_MODES:
        raise ValueError("unsupported fixture")
    memory = provenance.get("memory_mib", DEFAULT_MEMORY_MIB)
    directory = image_directory(mode, memory, profile=profile)
    directory.mkdir(parents=True, exist_ok=True)
    header = kernel.read_bytes()[:64]
    if header[:6] != b"\x7fELF\x02\x01" or header[16:20] != b"\x02\x00\x3e\x00":
        raise RuntimeError("expected a static x86_64 ELF executable")
    archive = ROOT / ".cache/limine-12.8.0-binary.tar.gz"
    image = directory / "rustic-os.img"
    # Only fixed, verified members are read; no archive paths are extracted.
    with tempfile.TemporaryDirectory(prefix="rustic-image-") as temporary:
        stage = Path(temporary)
        with tarfile.open(archive, "r:gz") as bundle:
            for name, destination in [("BOOTX64.EFI", "BOOTX64.EFI"), ("LICENSE", "LIMINE.txt")]:
                member = bundle.getmember("limine-binary/" + name)
                if not member.isfile() or member.size > 16 * 1024 * 1024:
                    raise RuntimeError("unexpected bootloader archive member")
                with bundle.extractfile(member) as source:
                    (stage / destination).write_bytes(source.read())
        shutil.copyfile(kernel, stage / "kernel.elf")
        if mode in ("agent", "agent-redteam"):
            cmdline_mode = "desktop"
        elif mode == "continuum":
            cmdline_mode = "rbus"
        else:
            cmdline_mode = mode
        (stage / "limine.conf").write_text(
            "timeout: 0\nserial: yes\n/RusticOS\n    protocol: limine\n"
            f"    path: boot():/kernel.elf\n    cmdline: mode={cmdline_mode}\n"
        )
        for name in (
            "limine-rust-MIT.txt",
            "bitflags-MIT.txt",
            "rust-MIT.txt",
            "sha2-MIT.txt",
            "digest-MIT.txt",
            "block-buffer-MIT.txt",
            "crypto-common-MIT.txt",
            "hybrid-array-MIT.txt",
            "typenum-MIT.txt",
            "cpufeatures-MIT.txt",
            "cfg-if-MIT.txt",
        ):
            shutil.copyfile(ROOT / "licenses" / name, stage / name)
        shutil.copyfile(ROOT / "LICENSE", stage / "RUSTIC.txt")
        # Create a new temporary regular file; never format an existing user path.
        volume = stage / "volume.img"
        subprocess.run(
            [
                "mformat",
                "-i",
                str(volume),
                "-C",
                "-F",
                "-T",
                "131072",
                "-N",
                "0x52555354",
                "-v",
                "RUSTICOS",
                "::",
            ],
            check=True,
        )
        subprocess.run(
            ["mmd", "-i", str(volume), "::/EFI", "::/EFI/BOOT", "::/licenses"],
            check=True,
        )
        for name in ("kernel.elf", "limine.conf"):
            subprocess.run(
                ["mcopy", "-i", str(volume), str(stage / name), "::/" + name],
                check=True,
            )
        subprocess.run(
            ["mcopy", "-i", str(volume), str(stage / "BOOTX64.EFI"), "::/EFI/BOOT/BOOTX64.EFI"],
            check=True,
        )
        for license_file in stage.glob("*.txt"):
            subprocess.run(
                ["mcopy", "-i", str(volume), str(license_file), "::/licenses/" + license_file.name],
                check=True,
            )
        shutil.copyfile(volume, image)
    shutil.copyfile(kernel, directory / "kernel.elf")
    metadata = {
        "mode": mode,
        "build_id": build_id,
        **provenance,
        "kernel_sha256": environment.digest(kernel),
        "image_sha256": environment.digest(image),
        "environment": environment.CONFIG,
    }
    (directory / "image.json").write_text(json.dumps(metadata, indent=2) + "\n")
    return image
