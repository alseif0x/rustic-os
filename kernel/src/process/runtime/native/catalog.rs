// SPDX-License-Identifier: Apache-2.0
//! Opaque trusted executable catalog. Manifests request features, never mint authority.
use super::super::{application, manager::Manager};
use crate::arch::memory::Memory;
use rustic_abi::runtime::{
    COMPOSITOR, Error, MCP_ADAPTER, NET_SRV, NVME_DRV, RBUS_BROKER, SHELL, SUPERVISOR, VFS_SRV,
    VIRTIO_BLK_DRV, VIRTIO_INPUT_DRV, VIRTIO_NET_DRV, VIRTIO_RNG_DRV, VIRTIO_VSOCK_DRV,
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
        _ => return Err(Error::Invalid),
    };
    let available = match program {
        VFS_SRV | RBUS_BROKER | MCP_ADAPTER | NET_SRV => {
            rustic_abi::application::IPC | rustic_abi::application::DIAGNOSTIC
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
    ) {
        manager.grant_device_cap(pid).map_err(|_| Error::Invalid)?;
    }
    Ok(pid)
}
