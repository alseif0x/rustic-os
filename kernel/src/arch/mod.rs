// SPDX-License-Identifier: Apache-2.0
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::{
    Serial, apic, entropy, fpu, halt, interrupts, iommu, memory, msr, panic_bytes, pci, pcie,
    percpu, power, ps2_read_u8, ps2_write_u8, rtc, smp, svm, test_exit, tpm2, vmx,
};

#[cfg(not(target_arch = "x86_64"))]
compile_error!("The boot binary currently supports x86_64 only.");
