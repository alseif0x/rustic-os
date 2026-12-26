// SPDX-License-Identifier: Apache-2.0
//! Standalone Ring-3 RusticOS UEFI GPT bare-metal / VM disk installer (`/bin/installer.elf`).
//!
//! Runs with zero `CAP_DEVICE` authority under `#![forbid(unsafe_code)]`: reads
//! the Live OS tree over a VFS client channel and writes Protective MBR, UEFI
//! GPT headers, a 64 MiB FAT32 EFI System Partition (with Limine + dual-slot
//! A/B kernels), and a populated `RusticFS` root partition through an isolated
//! Ring-3 block driver endpoint (`virtio-blk-drv`, `nvme-drv`, or `ahci-drv`).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod dualboot;
pub mod install;
pub mod target_blk;
