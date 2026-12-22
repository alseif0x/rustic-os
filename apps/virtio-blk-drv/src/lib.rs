// SPDX-License-Identifier: Apache-2.0
//! Pure modern VirtIO 1.0 block driver protocol, split-virtqueue descriptor math,
//! and IPC wire codec. All hardware/MMIO/DMA execution stays in the Ring-3 binary.
#![no_std]
#![forbid(unsafe_code)]

pub mod protocol;
