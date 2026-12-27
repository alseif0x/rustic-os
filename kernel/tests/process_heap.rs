// SPDX-License-Identifier: Apache-2.0
use rustic_kernel::memory::{PAGE_SIZE, vmo};
use rustic_kernel::process::heap::{
    Error, MAX_SCALED_PROCESS_PAGES, PROCESS_PAGES, Region, WINDOW_BASE, WINDOW_END, WINDOW_PAGES,
    process_pages_for_ram,
};

fn page(index: u64) -> u64 {
    WINDOW_BASE + index * PAGE_SIZE
}

#[test]
fn automatic_placement_takes_the_lowest_run_that_fits() {
    let mut region = Region::new();
    assert_eq!(region.reserve(None, 1), Ok(page(0)));
    assert_eq!(region.reserve(None, 4), Ok(page(1)));
    assert_eq!(region.reserve(None, 2), Ok(page(5)));
    assert_eq!(region.used(), 7);
    // Freeing the middle run leaves a hole the next request reuses first.
    assert_eq!(region.release(page(1), 4), Ok(()));
    assert_eq!(region.used(), 3);
    assert_eq!(region.reserve(None, 2), Ok(page(1)));
    assert_eq!(region.reserve(None, 3), Ok(page(7)));
    assert_eq!(region.reserve(None, 2), Ok(page(3)));
    assert_eq!(region.used(), 10);
}

#[test]
fn fragmentation_refuses_a_run_that_does_not_fit_contiguously() {
    let mut region = Region::new();
    // Own every `stride`-th page so no free run reaches `stride` pages while
    // total owned pages stay strictly below `PROCESS_PAGES`.
    let stride = WINDOW_PAGES / PROCESS_PAGES + 1;
    let owned = (0..WINDOW_PAGES).step_by(stride as usize).count() as u64;
    for index in (0..WINDOW_PAGES).step_by(stride as usize) {
        assert_eq!(region.reserve(Some(page(index)), 1), Ok(page(index)));
    }
    assert_eq!(region.used(), owned);
    assert!(owned < PROCESS_PAGES, "budget must remain available");
    // Budget and free pages remain, yet no run of `stride` pages exists.
    assert_eq!(region.reserve(None, stride), Err(Error::Address));
    assert_eq!(region.reserve(Some(page(1)), stride), Err(Error::Address));
    assert_eq!(region.reserve(None, stride - 1), Ok(page(1)));
    assert_eq!(region.release(page(stride), 1), Ok(()));
    // The released page joins its free neighbours into a run of `stride`.
    assert_eq!(region.reserve(None, stride), Ok(page(stride)));
    assert_eq!(region.used(), owned + 2 * stride - 2);
}

#[test]
fn explicit_addresses_must_be_aligned_inside_the_window_and_free() {
    let mut region = Region::new();
    assert_eq!(region.reserve(Some(page(8)), 4), Ok(page(8)));
    for (address, pages) in [
        (page(8), 1),
        (page(11), 1),
        (page(7), 2),
        (page(6), 8),
        (page(8), 4),
    ] {
        assert_eq!(region.reserve(Some(address), pages), Err(Error::Address));
    }
    for address in [
        0,
        PAGE_SIZE,
        WINDOW_BASE - PAGE_SIZE,
        WINDOW_BASE + 1,
        page(1) + 8,
        WINDOW_END,
        u64::MAX - (PAGE_SIZE - 1),
    ] {
        assert_eq!(region.reserve(Some(address), 1), Err(Error::Address));
    }
    // A range leaving the window is refused even when its start is valid.
    assert_eq!(
        region.reserve(Some(page(WINDOW_PAGES - 2)), 4),
        Err(Error::Address)
    );
    assert_eq!(region.used(), 4);
    assert_eq!(region.reserve(Some(page(12)), 4), Ok(page(12)));
    assert!(region.owns(page(8), 8));
}

#[test]
fn partial_and_repeated_releases_change_nothing() {
    let mut region = Region::new();
    assert_eq!(region.reserve(Some(page(4)), 4), Ok(page(4)));
    assert_eq!(region.release(page(2), 4), Err(Error::Invalid));
    assert_eq!(region.release(page(6), 4), Err(Error::Invalid));
    assert_eq!(region.release(page(4), 8), Err(Error::Invalid));
    assert_eq!(region.release(page(4), 0), Err(Error::Size));
    assert_eq!(region.release(page(4) + 1, 1), Err(Error::Address));
    assert_eq!(region.release(WINDOW_END, 1), Err(Error::Address));
    assert_eq!(region.used(), 4);
    assert!(region.owns(page(4), 4));
    // Releasing part of an owned run is allowed; the rest stays owned.
    assert_eq!(region.release(page(4), 2), Ok(()));
    assert_eq!(region.release(page(4), 2), Err(Error::Invalid));
    assert_eq!(region.release(page(6), 2), Ok(()));
    assert_eq!(region.release(page(6), 2), Err(Error::Invalid));
    assert_eq!(region.used(), 0);
    assert!(!region.owns(page(4), 1));
}

#[test]
fn the_per_process_limit_bounds_every_request_and_accounting_returns_to_zero() {
    let mut region = Region::new();
    assert_eq!(region.reserve(None, 0), Err(Error::Size));
    assert_eq!(region.reserve(None, PROCESS_PAGES + 1), Err(Error::Size));
    assert_eq!(region.reserve(None, WINDOW_PAGES), Err(Error::Size));
    assert_eq!(region.reserve(Some(page(0)), u64::MAX), Err(Error::Size));
    assert_eq!(region.reserve(None, PROCESS_PAGES), Ok(page(0)));
    assert_eq!(region.used(), PROCESS_PAGES);
    assert_eq!(region.reserve(None, 1), Err(Error::Full));
    assert_eq!(
        region.reserve(Some(page(PROCESS_PAGES)), 1),
        Err(Error::Full)
    );
    assert_eq!(region.release(page(0), PROCESS_PAGES), Ok(()));
    assert_eq!(region.used(), 0);
    // The whole budget is available again after the release.
    assert_eq!(region.reserve(None, PROCESS_PAGES), Ok(page(0)));
    assert_eq!(region.used(), PROCESS_PAGES);
}

#[test]
fn the_window_stays_between_the_image_and_the_stack_guard() {
    use rustic_kernel::process::elf::{STACK_GUARD, STACK_TOP};
    assert_eq!(WINDOW_BASE, 0x1000_0000);
    assert_eq!(WINDOW_PAGES, 49_152);
    assert_eq!(PROCESS_PAGES, 8_192);
    assert_eq!(MAX_SCALED_PROCESS_PAGES, 32_768);
    assert_eq!(WINDOW_END, WINDOW_BASE + WINDOW_PAGES * PAGE_SIZE);
    assert_eq!(WINDOW_END, 0x1C00_0000);
    // The policy constants are checked at compile time as well as here.
    const { assert!(PROCESS_PAGES < WINDOW_PAGES) };
    const { assert!(MAX_SCALED_PROCESS_PAGES < WINDOW_PAGES) };
    const { assert!(WINDOW_END <= vmo::WINDOW_BASE) };
    const { assert!(WINDOW_BASE > 0x40_0000 && WINDOW_END < STACK_GUARD) };
    const { assert!(STACK_GUARD < STACK_TOP) };
}

#[test]
fn aslr_offset_randomizes_initial_heap_address_and_preserves_full_capacity() {
    let mut r1 = Region::new_with_aslr_offset(137);
    let mut r2 = Region::new_with_aslr_offset(911);
    assert_eq!(r1.aslr_base(), WINDOW_BASE + 137 * PAGE_SIZE);
    assert_eq!(r2.aslr_base(), WINDOW_BASE + 911 * PAGE_SIZE);
    assert_ne!(r1.aslr_base(), r2.aslr_base());

    let a1 = r1.reserve(None, 4).unwrap();
    let a2 = r2.reserve(None, 4).unwrap();
    assert_eq!(a1, r1.aslr_base());
    assert_eq!(a2, r2.aslr_base());
    assert_eq!(r1.release(a1, 4), Ok(()));
    // Full PROCESS_PAGES run still succeeds even with non-zero ASLR hint.
    assert!(r1.reserve(None, PROCESS_PAGES).is_ok());
}

#[test]
fn process_pages_for_ram_preserves_small_vm_defaults_and_scales_proportionally() {
    // <= 1 GiB keeps legacy 32 MiB baseline for small-VM OOM containment tests.
    assert_eq!(process_pages_for_ram(0), PROCESS_PAGES);
    assert_eq!(process_pages_for_ram(256 << 20), 8_192);
    assert_eq!(process_pages_for_ram(512 << 20), 8_192);
    assert_eq!(process_pages_for_ram(1 << 30), 8_192);

    // > 1 GiB scales proportionally (`total_pages / 32`) up to 128 MiB ceiling,
    // remaining strictly within MemoryQuotas::max_proc_memory_pages / 2.
    assert_eq!(process_pages_for_ram(1536 << 20), 12_288);
    assert_eq!(process_pages_for_ram(2 << 30), 16_384);
    assert_eq!(process_pages_for_ram(4 << 30), 32_768);
    assert_eq!(process_pages_for_ram(16 << 30), 32_768);
    assert_eq!(process_pages_for_ram(u64::MAX), MAX_SCALED_PROCESS_PAGES);

    for ram in [
        256u64 << 20,
        1 << 30,
        1536 << 20,
        2 << 30,
        4 << 30,
        16 << 30,
        64 << 30,
    ] {
        let heap_limit = process_pages_for_ram(ram);
        let quotas = vmo::MemoryQuotas::for_ram_bytes(ram);
        assert!(heap_limit <= quotas.max_proc_memory_pages);
        if ram > (1 << 30) {
            assert!(heap_limit <= quotas.max_proc_memory_pages / 2);
        }
    }
}

#[test]
fn scaled_heap_limit_handles_hidpi_and_4k_workloads_with_ceiling_and_zero_leak_reclaim() {
    let limit_16g = process_pages_for_ram(16 << 30);
    assert_eq!(limit_16g, MAX_SCALED_PROCESS_PAGES);

    let mut region = Region::new_with_aslr_offset(4_096);

    // 45 MiB (11_520 pages): 2880x1800 OLED compositor backbuffer + wallpaper cache.
    let hidpi_base = region
        .reserve_with_limit(None, 11_520, limit_16g)
        .expect("45 MiB workload fits under 128 MiB limit");
    assert_eq!(region.used(), 11_520);
    assert!(region.owns(hidpi_base, 11_520));

    // Additional 80 MiB (20_480 pages): 4K surface / large loader buffer -> total 125 MiB.
    let uhd_base = region
        .reserve_with_limit(None, 20_480, limit_16g)
        .expect("45 MiB + 80 MiB = 125 MiB fits under 128 MiB limit");
    assert_eq!(region.used(), 32_000);
    assert!(region.owns(uhd_base, 20_480));

    // Remaining headroom is 768 pages (3 MiB); 769 pages exceeds 128 MiB ceiling.
    assert_eq!(
        region.reserve_with_limit(None, 769, limit_16g),
        Err(Error::Full)
    );
    let tail_base = region
        .reserve_with_limit(None, 768, limit_16g)
        .expect("exact 128 MiB ceiling succeeds");
    assert_eq!(region.used(), limit_16g);
    assert_eq!(
        region.reserve_with_limit(None, 1, limit_16g),
        Err(Error::Full)
    );

    // Request larger than limit or window is rejected with Error::Size, and limits > WINDOW_PAGES
    // are safely capped at WINDOW_PAGES without overflow.
    assert_eq!(
        region.reserve_with_limit(None, limit_16g + 1, limit_16g),
        Err(Error::Size)
    );
    assert_eq!(
        region.reserve_with_limit(None, WINDOW_PAGES + 1, u64::MAX),
        Err(Error::Size)
    );
    assert_eq!(
        region.reserve_with_limit(None, 0, limit_16g),
        Err(Error::Size)
    );

    // Unmapping everything reclaims 100% of accounting back to zero and permits fresh 80 MiB run.
    assert_eq!(region.release(hidpi_base, 11_520), Ok(()));
    assert_eq!(region.release(uhd_base, 20_480), Ok(()));
    assert_eq!(region.release(tail_base, 768), Ok(()));
    assert_eq!(region.used(), 0);
    assert!(!region.owns(hidpi_base, 1));
    assert!(!region.owns(uhd_base, 1));

    let fresh = region
        .reserve_with_limit(None, 20_480, limit_16g)
        .expect("80 MiB allocation succeeds after full reclaim");
    assert_eq!(region.used(), 20_480);
    assert_eq!(region.release(fresh, 20_480), Ok(()));
    assert_eq!(region.used(), 0);
}
