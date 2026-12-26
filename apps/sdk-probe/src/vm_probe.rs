// SPDX-License-Identifier: Apache-2.0
//! Ring-3 Intel VT-x hypervisor capability & EPT execution probe (`M71`).

use rustic_sdk::{
    abi::runtime::Error,
    process,
    vm::{
        CAP_EPT, CAP_VMX, EPT_RWX, EXIT_EXTERNAL_INTERRUPT, EXIT_HLT, EXIT_IO, EXIT_VMCALL, Vm,
        VmVcpuState, write_identity_long_mode_tables,
    },
    vmo::Vmo,
};

/// Verifies an unprivileged Ring-3 process without `allow_device` is strictly denied
/// access to `VM_CAPS` and `VM_CREATE` (ADR-0002).
pub(crate) fn run_unprivileged() -> Result<(), u64> {
    if Vm::caps() != Err(Error::Denied) {
        return Err(70);
    }
    if Vm::create().err() != Some(Error::Denied) {
        return Err(71);
    }
    Ok(())
}

/// Runs inside a privileged Ring-3 VMM process (`allow_device == true`) to exercise
/// `VM_CAPS`, `VM_CREATE`, zero-copy VMO `VM_MAP_EPT` (including early VMO close),
/// `VM_RUN` (`IO` + `VMCALL` + `HLT`), and `VM_DESTROY`.
pub(crate) fn run_privileged() -> u64 {
    let Ok(caps) = Vm::caps() else {
        return 80;
    };
    if (caps & (CAP_VMX | CAP_EPT)) != (CAP_VMX | CAP_EPT) {
        if Vm::create().err() != Some(Error::NotFound) {
            return 81;
        }
        return if process::report(0x5600_0000).is_ok() {
            0
        } else {
            82
        };
    }

    let Ok(vm) = Vm::create() else {
        return 83;
    };
    let Ok(vmo) = Vmo::create(6) else {
        return 84;
    };
    let Ok(mut mapping) = vmo.map(true) else {
        let _ = vmo.close();
        return 85;
    };
    let Some(ram) = mapping.as_mut_slice() else {
        let _ = mapping.unmap();
        let _ = vmo.close();
        return 86;
    };

    // Place 4-level 64-bit identity page tables at GPA 0x1000..0x4000 covering 0..2 MiB.
    let Some(cr3) = write_identity_long_mode_tables(&mut ram[0x1000..0x4000], 0x1000, 1) else {
        let _ = mapping.unmap();
        let _ = vmo.close();
        return 87;
    };

    // 64-bit guest code at GPA 0x4000:
    //   mov eax, 0x56 ('V'); mov edx, 0x3f8; out dx, al
    //   mov eax, 0xCAFE; vmcall
    //   hlt
    let code: [u8; 20] = [
        0xB8, 0x56, 0x00, 0x00, 0x00, 0xBA, 0xF8, 0x03, 0x00, 0x00, 0xEE, 0xB8, 0xFE, 0xCA, 0x00,
        0x00, 0x0F, 0x01, 0xC1, 0xF4,
    ];
    ram[0x4000..0x4000 + code.len()].copy_from_slice(&code);

    if vm.map_ept(0x0000, &vmo, EPT_RWX).is_err() {
        let _ = mapping.unmap();
        let _ = vmo.close();
        return 88;
    }

    // Unmap and close the Ring-3 VMO handle BEFORE VM_RUN to prove EPT frame pinning prevents UAF!
    if mapping.unmap().is_err() || vmo.close().is_err() {
        return 89;
    }

    let mut vcpu = VmVcpuState::new_long_mode(0x4000, 0x5FF0, cr3);
    let run_step = |vm: &Vm, vcpu: &mut VmVcpuState| -> Result<u32, u64> {
        for _ in 0..8 {
            let exit = vm.run(vcpu).map_err(|_| 90u64)?;
            if exit != EXIT_EXTERNAL_INTERRUPT {
                return Ok(exit);
            }
        }
        Err(91)
    };

    let Ok(e1) = run_step(&vm, &mut vcpu) else {
        return 92;
    };
    if e1 != EXIT_IO || vcpu.io_port != 0x3F8 || (vcpu.io_data & 0xFF) != 0x56 {
        return 93;
    }
    vcpu.rip = vcpu.rip.wrapping_add(u64::from(vcpu.exit_instr_len));

    let Ok(e2) = run_step(&vm, &mut vcpu) else {
        return 94;
    };
    if e2 != EXIT_VMCALL || vcpu.rax != 0xCAFE {
        return 95;
    }
    vcpu.rip = vcpu.rip.wrapping_add(u64::from(vcpu.exit_instr_len));

    let Ok(e3) = run_step(&vm, &mut vcpu) else {
        return 96;
    };
    if e3 != EXIT_HLT {
        return 97;
    }

    if vm.destroy().is_err() {
        return 98;
    }
    if process::report(0x56_CAFE).is_err() {
        return 99;
    }
    0
}
