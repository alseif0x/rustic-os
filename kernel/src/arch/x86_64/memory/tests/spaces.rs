// SPDX-License-Identifier: Apache-2.0
use super::super::{Error, bootstrap, hardening_status};
use super::{Memory, page, read, write};
use crate::arch::interrupts::Mask;
use rustic_kernel::memory::PagePermissions;

fn read_user_test(address: u64, smap: bool) -> u64 {
    if !smap {
        return read(address);
    }
    let value: u64;
    // SAFETY: Acceptance fixture intentionally reads a mapped Ring-3 test page
    // from Ring 0 with IF=0 to prove CR3 isolation across spaces. `smap` was
    // confirmed via CPUID leaf 7 EBX[20] so `stac`/`clac` are valid, and `clac`
    // immediately restores SMAP enforcement right after the single load.
    unsafe {
        core::arch::asm!(
            "stac",
            "mov {}, qword ptr [{}]",
            "clac",
            out(reg) value,
            in(reg) address,
            options(nostack, readonly),
        );
    }
    value
}

fn write_user_test(address: u64, value: u64, smap: bool) {
    if !smap {
        write(address, value);
        return;
    }
    // SAFETY: Acceptance fixture intentionally writes a mapped writable Ring-3
    // test page from Ring 0 with IF=0 to prove CR3 isolation across spaces.
    // `smap` was confirmed via CPUID leaf 7 EBX[20], and `clac` immediately
    // restores SMAP enforcement right after the single store.
    unsafe {
        core::arch::asm!(
            "stac",
            "mov qword ptr [{}], {}",
            "clac",
            in(reg) address,
            in(reg) value,
            options(nostack),
        );
    }
}

pub(super) fn verify(memory: &mut Memory) {
    let before = memory.physical.frames.free_count();
    let mut first = memory.kernel.child(&mut memory.physical).unwrap();
    let mut second = memory.kernel.child(&mut memory.physical).unwrap();
    let access = PagePermissions {
        user: true,
        ..PagePermissions::READ_WRITE
    };
    first
        .map_zeroed(&mut memory.physical, page(), access)
        .unwrap();
    second
        .map_zeroed(&mut memory.physical, page(), access)
        .unwrap();
    let one = first.lookup(&memory.physical, page().address()).unwrap();
    let two = second.lookup(&memory.physical, page().address()).unwrap();
    assert_ne!(one.physical, two.physical);
    assert!(one.user && one.writable && !one.executable);
    assert!(
        !first
            .lookup(&memory.physical, bootstrap::text_start())
            .unwrap()
            .user
    );
    let smap = hardening_status().smap;
    {
        let _mask = Mask::acquire();
        // SAFETY: Both roots share identical upper kernel, stack and IRQ mappings.
        // IF=0 prevents any IRQ from observing temporary `RFLAGS.AC=1` or an active
        // child space; only scalar values survive switches.
        unsafe {
            first.activate().unwrap();
            assert_eq!(read_user_test(page().address(), smap), 0);
            write_user_test(page().address(), 0xaaaa, smap);
            assert_eq!(first.destroy(&mut memory.physical), Err(Error::ActiveSpace));
            second.activate().unwrap();
            assert_eq!(read_user_test(page().address(), smap), 0);
            write_user_test(page().address(), 0xbbbb, smap);
            first.activate().unwrap();
            assert_eq!(read_user_test(page().address(), smap), 0xaaaa);
            second.activate().unwrap();
            assert_eq!(read_user_test(page().address(), smap), 0xbbbb);
            memory.kernel.activate().unwrap();
        }
    }
    first.destroy(&mut memory.physical).unwrap();
    second.destroy(&mut memory.physical).unwrap();
    assert_eq!(
        first.destroy(&mut memory.physical),
        Err(Error::InvalidAddress)
    );
    assert_eq!(memory.physical.frames.free_count(), before);
}
