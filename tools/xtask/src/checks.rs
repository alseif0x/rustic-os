// SPDX-License-Identifier: Apache-2.0
use std::path::Path;

use crate::command;

pub(super) fn run() -> Result<(), String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("cannot locate workspace root")?;
    let commands: &[&[&str]] = &[
        &["fmt", "--all", "--", "--check"],
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
        &["test", "--workspace", "--locked"],
        &[
            "build",
            "-p",
            "rustic-kernel",
            "--target",
            "x86_64-unknown-none",
            "--locked",
        ],
        &[
            "clippy",
            "-p",
            "rustic-kernel",
            "-p",
            "rustic-std",
            "-p",
            "rustic-libc",
            "-p",
            "rustic-rusticfs",
            "-p",
            "rustic-fat32",
            "-p",
            "rustic-vfs",
            "-p",
            "rustic-rbus",
            "-p",
            "rustic-crypto",
            "-p",
            "rustic-pkg",
            "-p",
            "rustic-net",
            "-p",
            "rustic-ui",
            "-p",
            "rustic-web",
            "-p",
            "rustic-wasm",
            "-p",
            "rustic-std-pal",
            "--target",
            "x86_64-unknown-none",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
    ];
    for args in commands {
        command::cargo(root, args)?;
    }
    let application = std::process::Command::new("python3")
        .args(["tools/application.py"])
        .current_dir(root)
        .status()
        .map_err(|error| error.to_string())?;
    if !application.success() {
        return Err("native application build failed".to_owned());
    }
    command::cargo(
        root,
        &[
            "clippy",
            "-p",
            "rustic-sdk-probe",
            "-p",
            "rustic-supervisor",
            "-p",
            "rustic-shell",
            "-p",
            "rustic-virtio-blk-drv",
            "-p",
            "rustic-virtio-vsock-drv",
            "-p",
            "rustic-virtio-rng-drv",
            "-p",
            "rustic-virtio-net-drv",
            "-p",
            "rustic-vfs-srv",
            "-p",
            "rustic-rbus-broker",
            "-p",
            "rustic-mcp-adapter",
            "-p",
            "rustic-net-srv",
            "-p",
            "rustic-nvme-drv",
            "-p",
            "rustic-compositor",
            "-p",
            "rustic-virtio-input-drv",
            "-p",
            "rustic-i2c-hid-drv",
            "-p",
            "rustic-driver-vm-srv",
            "-p",
            "rustic-ps2-drv",
            "-p",
            "rustic-ahci-drv",
            "-p",
            "rustic-e1000e-drv",
            "-p",
            "rustic-rtl8169-drv",
            "-p",
            "rustic-xhci-drv",
            "-p",
            "rustic-virtio-gpu-drv",
            "-p",
            "rustic-virtio-snd-drv",
            "-p",
            "rustic-hda-drv",
            "-p",
            "rustic-ramdisk-drv",
            "-p",
            "rustic-disk-probe",
            "-p",
            "rustic-edit",
            "-p",
            "rustic-guest-agent",
            "-p",
            "rustic-browser-tab",
            "-p",
            "rustic-desktop-term",
            "-p",
            "rustic-files",
            "-p",
            "rustic-approvals",
            "-p",
            "rustic-assistant",
            "-p",
            "rustic-sysmon",
            "-p",
            "rustic-settings",
            "-p",
            "rustic-hwdiag",
            "-p",
            "rustic-wasm-run",
            "-p",
            "rustic-installer",
            "-p",
            "rustic-install-gui",
            "-p",
            "rustic-login-gui",
            "-p",
            "rustic-store",
            "-p",
            "rustic-editor-gui",
            "-p",
            "rustic-viewer",
            "-p",
            "rustic-launcher",
            "-p",
            "rustic-rbus-inspector",
            "-p",
            "rustic-rcc",
            "--features",
            "native",
            "--target",
            "x86_64-unknown-none",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| root.join("target"));
    let native = root
        .join(target)
        .join("native")
        .canonicalize()
        .map_err(|error| error.to_string())?;
    command::cargo_env(
        root,
        &[
            "clippy",
            "-p",
            "rustic-kernel",
            "--bin",
            "rustic-os",
            "--features",
            "boot-image",
            "--target",
            "x86_64-unknown-none",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
        &[("RUSTIC_APPLICATION_DIRECTORY", &native)],
    )?;
    Ok(())
}
