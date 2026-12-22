// SPDX-License-Identifier: Apache-2.0
//! Opaque trusted executable catalog. Manifests request features, never mint authority.
use super::super::{application, manager::Manager};
use crate::arch::memory::Memory;
use rustic_abi::runtime::{Error, SHELL, SUPERVISOR, VIRTIO_BLK_DRV};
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

pub(super) fn launch(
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
        _ => return Err(Error::Invalid),
    };
    let pid = application::launch(
        manager,
        memory,
        manifest,
        name,
        elf,
        rustic_abi::application::KNOWN,
    )
    .map_err(|_| Error::Full)?;
    if program == VIRTIO_BLK_DRV {
        manager.grant_device_cap(pid).map_err(|_| Error::Invalid)?;
    }
    Ok(pid)
}
