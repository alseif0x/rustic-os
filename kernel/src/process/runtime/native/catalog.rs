// SPDX-License-Identifier: Apache-2.0
//! Opaque trusted executable catalog. Manifests request features, never mint authority.
use super::super::{application, manager::Manager};
use crate::arch::memory::Memory;
#[cfg(feature = "mcp-adapter")]
use rustic_abi::runtime::MCP_ADAPTER;
use rustic_abi::runtime::{
    AHCI_DRV, COMPOSITOR, DRIVER_VM_SRV, E1000E_DRV, Error, HDA_DRV, I2C_HID_DRV, NET_SRV,
    NVME_DRV, PS2_DRV, RAMDISK_DRV, RBUS_BROKER, RTL8169_DRV, SHELL, SUPERVISOR, VFS_SRV,
    VIRTIO_BLK_DRV, VIRTIO_GPU_DRV, VIRTIO_INPUT_DRV, VIRTIO_NET_DRV, VIRTIO_RNG_DRV,
    VIRTIO_SND_DRV, VIRTIO_VSOCK_DRV, XHCI_DRV,
};
use rustic_kernel::process::lifecycle::Pid;

macro_rules! image {
    ($name:literal,$suffix:literal) => {
        include_bytes!(concat!(
            env!("RUSTIC_APPLICATION_DIRECTORY"),
            "/",
            $name,
            $suffix
        ))
    };
}

pub(in super::super) fn launch(
    manager: &mut Manager,
    memory: &mut Memory,
    program: u64,
) -> Result<Pid, Error> {
    let (manifest, name, elf): (&[u8], &str, &[u8]) = match program {
        SUPERVISOR => (
            image!("supervisor", ".manifest"),
            "supervisor.elf",
            image!("supervisor", ".elf"),
        ),
        SHELL => (
            image!("shell", ".manifest"),
            "shell.elf",
            image!("shell", ".elf"),
        ),
        VIRTIO_BLK_DRV => (
            image!("virtio-blk-drv", ".manifest"),
            "virtio-blk-drv.elf",
            image!("virtio-blk-drv", ".elf"),
        ),
        VFS_SRV => (
            image!("vfs-srv", ".manifest"),
            "vfs-srv.elf",
            image!("vfs-srv", ".elf"),
        ),
        VIRTIO_VSOCK_DRV => (
            image!("virtio-vsock-drv", ".manifest"),
            "virtio-vsock-drv.elf",
            image!("virtio-vsock-drv", ".elf"),
        ),
        RBUS_BROKER => (
            image!("rbus-broker", ".manifest"),
            "rbus-broker.elf",
            image!("rbus-broker", ".elf"),
        ),
        #[cfg(feature = "mcp-adapter")]
        MCP_ADAPTER => (
            image!("mcp-adapter", ".manifest"),
            "mcp-adapter.elf",
            image!("mcp-adapter", ".elf"),
        ),
        VIRTIO_RNG_DRV => (
            image!("virtio-rng-drv", ".manifest"),
            "virtio-rng-drv.elf",
            image!("virtio-rng-drv", ".elf"),
        ),
        VIRTIO_NET_DRV => (
            image!("virtio-net-drv", ".manifest"),
            "virtio-net-drv.elf",
            image!("virtio-net-drv", ".elf"),
        ),
        NET_SRV => (
            image!("net-srv", ".manifest"),
            "net-srv.elf",
            image!("net-srv", ".elf"),
        ),
        NVME_DRV => (
            image!("nvme-drv", ".manifest"),
            "nvme-drv.elf",
            image!("nvme-drv", ".elf"),
        ),
        COMPOSITOR => (
            image!("compositor", ".manifest"),
            "compositor.elf",
            image!("compositor", ".elf"),
        ),
        VIRTIO_INPUT_DRV => (
            image!("virtio-input-drv", ".manifest"),
            "virtio-input-drv.elf",
            image!("virtio-input-drv", ".elf"),
        ),
        AHCI_DRV => (
            image!("ahci-drv", ".manifest"),
            "ahci-drv.elf",
            image!("ahci-drv", ".elf"),
        ),
        E1000E_DRV => (
            image!("e1000e-drv", ".manifest"),
            "e1000e-drv.elf",
            image!("e1000e-drv", ".elf"),
        ),
        XHCI_DRV => (
            image!("xhci-drv", ".manifest"),
            "xhci-drv.elf",
            image!("xhci-drv", ".elf"),
        ),
        VIRTIO_GPU_DRV => (
            image!("virtio-gpu-drv", ".manifest"),
            "virtio-gpu-drv.elf",
            image!("virtio-gpu-drv", ".elf"),
        ),
        VIRTIO_SND_DRV => (
            image!("virtio-snd-drv", ".manifest"),
            "virtio-snd-drv.elf",
            image!("virtio-snd-drv", ".elf"),
        ),
        RTL8169_DRV => (
            image!("rtl8169-drv", ".manifest"),
            "rtl8169-drv.elf",
            image!("rtl8169-drv", ".elf"),
        ),
        HDA_DRV => (
            image!("hda-drv", ".manifest"),
            "hda-drv.elf",
            image!("hda-drv", ".elf"),
        ),
        RAMDISK_DRV => (
            image!("ramdisk-drv", ".manifest"),
            "ramdisk-drv.elf",
            image!("ramdisk-drv", ".elf"),
        ),
        PS2_DRV => (
            image!("ps2-drv", ".manifest"),
            "ps2-drv.elf",
            image!("ps2-drv", ".elf"),
        ),
        I2C_HID_DRV => (
            image!("i2c-hid-drv", ".manifest"),
            "i2c-hid-drv.elf",
            image!("i2c-hid-drv", ".elf"),
        ),
        DRIVER_VM_SRV => (
            image!("driver-vm-srv", ".manifest"),
            "driver-vm-srv.elf",
            image!("driver-vm-srv", ".elf"),
        ),
        _ => return Err(Error::Invalid),
    };
    let available = match program {
        VFS_SRV | RBUS_BROKER | NET_SRV => {
            rustic_abi::application::IPC | rustic_abi::application::DIAGNOSTIC
        }
        #[cfg(feature = "mcp-adapter")]
        MCP_ADAPTER => rustic_abi::application::IPC | rustic_abi::application::DIAGNOSTIC,
        RAMDISK_DRV => {
            rustic_abi::application::IPC
                | rustic_abi::application::DIAGNOSTIC
                | rustic_abi::application::BLOCK
        }
        _ => rustic_abi::application::KNOWN,
    };
    let pid = application::launch(manager, memory, manifest, name, elf, available)
        .map_err(|_| Error::Full)?;
    if matches!(
        program,
        VIRTIO_BLK_DRV
            | VIRTIO_VSOCK_DRV
            | VIRTIO_RNG_DRV
            | VIRTIO_NET_DRV
            | NVME_DRV
            | COMPOSITOR
            | VIRTIO_INPUT_DRV
            | AHCI_DRV
            | E1000E_DRV
            | XHCI_DRV
            | VIRTIO_GPU_DRV
            | VIRTIO_SND_DRV
            | RTL8169_DRV
            | HDA_DRV
            | PS2_DRV
            | I2C_HID_DRV
            | DRIVER_VM_SRV
    ) {
        manager.grant_device_cap(pid).map_err(|_| Error::Invalid)?;
    }
    Ok(pid)
}
