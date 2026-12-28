# SPDX-License-Identifier: Apache-2.0
"""Build separate no_std executables and encode their bounded admission manifests."""
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
FIELDS = {"schema", "identity", "executable", "version", "process_abi", "ipc_version", "requests"}
CAPABILITIES = {"ipc": 1, "diagnostic": 2, "block": 4, "console": 8, "control": 16, "device": 32}
NATIVE_APPS = (
    ("sdk-probe", "app.manifest"),
    ("supervisor", "supervisor.manifest"),
    ("shell", "shell.manifest"),
    ("virtio-blk-drv", "virtio-blk-drv.manifest"),
    ("virtio-vsock-drv", "virtio-vsock-drv.manifest"),
    ("virtio-rng-drv", "virtio-rng-drv.manifest"),
    ("virtio-net-drv", "virtio-net-drv.manifest"),
    ("vfs-srv", "vfs-srv.manifest"),
    ("rbus-broker", "rbus-broker.manifest"),
    ("mcp-adapter", "mcp-adapter.manifest"),
    ("net-srv", "net-srv.manifest"),
    ("nvme-drv", "nvme-drv.manifest"),
    ("compositor", "compositor.manifest"),
    ("virtio-input-drv", "virtio-input-drv.manifest"),
    ("ahci-drv", "ahci-drv.manifest"),
    ("e1000e-drv", "e1000e-drv.manifest"),
    ("xhci-drv", "xhci-drv.manifest"),
    ("virtio-gpu-drv", "virtio-gpu-drv.manifest"),
    ("virtio-snd-drv", "virtio-snd-drv.manifest"),
    ("rtl8169-drv", "rtl8169-drv.manifest"),
    ("hda-drv", "hda-drv.manifest"),
    ("ramdisk-drv", "ramdisk-drv.manifest"),
    ("ps2-drv", "ps2-drv.manifest"),
    ("i2c-hid-drv", "i2c-hid-drv.manifest"),
    ("driver-vm-srv", "driver-vm-srv.manifest"),
)
STANDALONE_APPS = (
    "disk-probe",
    "edit",
    "guest-agent",
    "browser-tab",
    "desktop-term",
    "files",
    "approvals",
    "assistant",
    "sysmon",
    "settings",
    "hwdiag",
    "wasm-run",
    "installer",
    "install-gui",
    "login-gui",
    "store",
    "editor-gui",
    "viewer",
    "launcher",
    "rbus-inspector",
    "rcc",
    "ld-rustic",
    "std-smoke",
    "linux-compat",
    "demo3d",
    "sshd",
    "app-vm-srv",
    "context-srv",
    "redteam-probe",
)
MAX_ELF_BYTES = 16 * 1024 * 1024


def encode(document, artifact_sha256):
    if set(document) != FIELDS:
        raise ValueError("manifest fields must match schema 2")
    if (
        any(type(document[key]) is not int for key in ("schema", "process_abi", "ipc_version"))
        or document["schema"] != 2
        or document["process_abi"] != 65536
        or document["ipc_version"] != 1
    ):
        raise ValueError("unsupported manifest or ABI version")
    if not isinstance(artifact_sha256, bytes) or len(artifact_sha256) != 32:
        raise ValueError("artifact_sha256 must be exactly 32 bytes")

    def name(key):
        value = document[key]
        if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9._-]{0,30}", value):
            raise ValueError("invalid " + key)
        return value.encode().ljust(32, b"\0")

    identity, executable = name("identity"), name("executable")
    if not document["executable"].endswith(".elf"):
        raise ValueError("executable must be a single ELF filename")
    version = document["version"]
    if (
        not isinstance(version, list)
        or len(version) != 3
        or any(type(v) is not int or not 0 <= v <= 65535 for v in version)
    ):
        raise ValueError("version must contain three u16 integers")
    requests = document["requests"]
    if (
        not isinstance(requests, list)
        or any(not isinstance(v, str) or v not in CAPABILITIES for v in requests)
        or len(set(requests)) != len(requests)
    ):
        raise ValueError("invalid capability requests")
    bits = sum(CAPABILITIES[v] for v in requests)
    return struct.pack(
        "<8sHHIHHHHQ32s32s32s",
        b"RUSTAPP\0",
        2,
        128,
        65536,
        1,
        *version,
        bits,
        identity,
        executable,
        artifact_sha256,
    )


def build_one(root, env, offline, name, manifest_name=None, profile=None):
    env = (os.environ if env is None else env).copy()
    document = None
    if manifest_name is not None:
        descriptor = root / ("apps/" + name + "/app.toml")
        if descriptor.stat().st_size > 4096:
            raise ValueError("manifest text exceeds 4096 bytes")
        document = tomllib.loads(descriptor.read_text())
        encode(document, bytes(32))
    profile_obj = None
    feature_args = ["--features", "native"]
    if profile is not None:
        import image_profiles

        profile_obj = image_profiles.load_profile(profile, root=root)
        no_default, features = image_profiles.cargo_build_args_for(profile_obj, "rustic-" + name)
        feature_args = image_profiles.cargo_feature_cli_flags(no_default, features)
    command = [
        "cargo",
        "build",
        "-p",
        "rustic-" + name,
        *feature_args,
        "--target",
        "x86_64-unknown-none",
        "--release",
        "--locked",
    ]
    if offline:
        command.append("--offline")
    subprocess.run(command, cwd=root, env=env, check=True)
    target = Path(env.get("CARGO_TARGET_DIR", root / "target"))
    if not target.is_absolute():
        target = root / target
    elf = target / ("x86_64-unknown-none/release/" + name)
    elf_bytes = elf.read_bytes()
    if not 64 <= len(elf_bytes) <= MAX_ELF_BYTES:
        raise ValueError("application ELF exceeds loader budget")
    if profile_obj is not None:
        import image_profiles

        output = image_profiles.native_output_dir(profile_obj, target)
    else:
        output = target / "native"
    output.mkdir(parents=True, exist_ok=True)
    artifacts = []
    if manifest_name is not None:
        manifest = encode(document, hashlib.sha256(elf_bytes).digest())
        artifacts.append((document["executable"], elf_bytes))
        artifacts.append((manifest_name, manifest))
    else:
        artifacts.append((name + ".elf", elf_bytes))
    for filename, content in artifacts:
        destination = output / filename
        if not destination.is_file() or destination.read_bytes() != content:
            destination.write_bytes(content)
    return output.resolve()


def build(root=ROOT, env=None, offline=False, profile=None):
    if profile is None:
        output = None
        for name, manifest_name in NATIVE_APPS:
            output = build_one(root, env, offline, name, manifest_name)
        for name in STANDALONE_APPS:
            output = build_one(root, env, offline, name, None)
        return output

    import image_profiles

    profile_obj = image_profiles.load_profile(profile, root=root)
    native_set = set(profile_obj.native_apps)
    standalone_set = set(profile_obj.standalone_apps)
    expected_files = set()
    output = None
    for name, manifest_name in NATIVE_APPS:
        if name in native_set:
            output = build_one(root, env, offline, name, manifest_name, profile=profile_obj)
            descriptor = tomllib.loads((root / ("apps/" + name + "/app.toml")).read_text())
            expected_files.add(descriptor["executable"])
            expected_files.add(manifest_name)
    for name in STANDALONE_APPS:
        if name in standalone_set:
            output = build_one(root, env, offline, name, None, profile=profile_obj)
            expected_files.add(name + ".elf")
    if output is not None and output.is_dir():
        for existing in list(output.iterdir()):
            if existing.is_file() and existing.name not in expected_files:
                existing.unlink()
    return output


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--profile",
        default=None,
        help="optional declarative image profile name or .toml path (outputs to target/native-<id>/)",
    )
    parser.add_argument("--offline", action="store_true", help="pass --offline to Cargo")
    args = parser.parse_args()
    print(build(offline=args.offline, profile=args.profile))
