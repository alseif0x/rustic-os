// SPDX-License-Identifier: Apache-2.0
use rustic_kernel::process::elf::{Error, Image, PIE_LOAD_BASE};

fn field(bytes: &mut [u8], at: usize, value: u64, size: usize) {
    bytes[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
}

fn image() -> Vec<u8> {
    let mut bytes = vec![0; 8200];
    bytes[..9].copy_from_slice(b"\x7fELF\x02\x01\x01\x00\x00");
    for (at, value, size) in [
        (16, 2, 2),
        (18, 62, 2),
        (20, 1, 4),
        (24, 0x400000, 8),
        (32, 64, 8),
        (52, 64, 2),
        (54, 56, 2),
        (56, 2, 2),
        (64, 1, 4),
        (68, 5, 4),
        (72, 4096, 8),
        (80, 0x400000, 8),
        (96, 16, 8),
        (104, 16, 8),
        (112, 4096, 8),
        (120, 1, 4),
        (124, 6, 4),
        (128, 8192, 8),
        (136, 0x600000, 8),
        (152, 8, 8),
        (160, 4096, 8),
        (168, 4096, 8),
    ] {
        field(&mut bytes, at, value, size);
    }
    bytes[4096] = 0xcc;
    bytes[8192] = 0x42;
    bytes
}

#[test]
fn parses_disjoint_code_data_and_zero_fill_extent() {
    let bytes = image();
    let elf = Image::parse(&bytes).unwrap();
    assert_eq!(elf.entry(), 0x400000);
    assert_eq!(elf.segments().len(), 2);
    let data = &elf.segments()[1];
    assert_eq!((data.file_size, data.memory_size), (8, 4096));
    assert!(data.writable && !data.executable);
    assert_eq!(elf.data(data)[0], 0x42);
}

#[test]
fn rejects_malformed_and_unsupported_inputs_before_loading() {
    for (at, value, size) in [
        (4, 1, 1),
        (5, 2, 1),
        (7, 3, 1),
        (16, 4, 2),
        (18, 3, 2),
        (20, 2, 4),
        (32, u64::MAX, 8),
        (52, 63, 2),
        (54, 55, 2),
        (56, 0, 2),
        (56, 17, 2),
        (64, 2, 4),
        (64, 3, 4),
        (64, 99, 4),
        (68, 7, 4),
        (68, 0, 4),
        (72, u64::MAX, 8),
        (80, 0, 8),
        (80, u64::MAX - 8, 8),
        (96, 17, 8),
        (104, 0, 8),
        (112, 3, 8),
        (136, 0x400000, 8),
        (136, 0x400800, 8),
        (136, 0x80000000, 8),
        (160, (rustic_kernel::process::elf::MAX_PAGES + 1) * 4096, 8),
        (24, 0x600000, 8),
        (24, 0x400010, 8),
    ] {
        let mut bytes = image();
        field(&mut bytes, at, value, size);
        assert!(Image::parse(&bytes).is_err(), "accepted field {at}={value}");
    }
    let bytes = image();
    for length in [0, 8, 63, 64, 119, 175, 4096, 8199] {
        assert!(
            Image::parse(&bytes[..length]).is_err(),
            "accepted truncated {length}"
        );
    }
}

#[test]
fn supports_non_page_aligned_segments_but_rejects_shared_pages() {
    let mut bytes = image();
    field(&mut bytes, 72, 4097, 8);
    field(&mut bytes, 80, 0x400001, 8);
    field(&mut bytes, 24, 0x400001, 8);
    assert!(Image::parse(&bytes).is_ok());
    field(&mut bytes, 136, 0x400020, 8);
    field(&mut bytes, 128, 0x1020, 8);
    assert!(matches!(Image::parse(&bytes), Err(Error::Overlap)));
}

#[test]
fn rejects_segments_that_reach_into_the_heap_window() {
    use rustic_kernel::process::heap::{WINDOW_BASE, WINDOW_END};
    // The second segment is moved onto, before and after the reserved window.
    for (address, size) in [
        (WINDOW_BASE, 4096),
        (WINDOW_END - 4096, 4096),
        (WINDOW_BASE - 4096, 8192),
        (WINDOW_BASE - 4096, WINDOW_END - WINDOW_BASE + 8192),
        (WINDOW_BASE + 4096, 4096),
    ] {
        let mut bytes = image();
        field(&mut bytes, 136, address, 8);
        field(&mut bytes, 160, size, 8);
        assert!(
            matches!(Image::parse(&bytes), Err(Error::Segment)),
            "accepted segment at {address:#x}+{size:#x}"
        );
    }
    // An image that stops before the window, like every application image, loads.
    let mut bytes = image();
    field(&mut bytes, 136, WINDOW_BASE - 4096, 8);
    assert!(Image::parse(&bytes).is_ok());
    let mut bytes = image();
    field(&mut bytes, 136, WINDOW_END, 8);
    assert!(Image::parse(&bytes).is_ok());
}

#[test]
fn arbitrary_header_mutations_never_panic() {
    let original = image();
    for offset in 0..176 {
        for value in [0, 1, 127, 255] {
            let mut bytes = original.clone();
            bytes[offset] = value;
            let _ = Image::parse(&bytes);
        }
    }
}

fn pie_tls_image(reloc_offset: u64, reloc_type: u32, reloc_addend: u64) -> Vec<u8> {
    // 4 program headers:
    // 0: PT_LOAD RX code  @ vaddr 0x0000, file 0x1000, size 0x1000 (contains .rela at +0x100)
    // 1: PT_LOAD RW data  @ vaddr 0x1000, file 0x2000, size 0x1000 (reloc target + .tdata + PT_DYNAMIC)
    // 2: PT_DYNAMIC       @ vaddr 0x1100, file 0x2100, size 64
    // 3: PT_TLS           @ vaddr 0x1200, file 0x2200, filesz 16, memsz 32, align 16
    let mut bytes = vec![0u8; 0x3000];
    bytes[..9].copy_from_slice(b"\x7fELF\x02\x01\x01\x00\x00");
    for (at, value, size) in [
        (16, 3, 2),      // ET_DYN
        (18, 62, 2),     // EM_X86_64
        (20, 1, 4),      // EV_CURRENT
        (24, 0x0000, 8), // e_entry (relative to PIE_LOAD_BASE)
        (32, 64, 8),     // e_phoff
        (52, 64, 2),     // e_ehsize
        (54, 56, 2),     // e_phentsize
        (56, 4, 2),      // e_phnum
    ] {
        field(&mut bytes, at, value, size);
    }
    // Phdr 0: PT_LOAD RX
    for (at, value, size) in [
        (64, 1, 4),
        (68, 5, 4),
        (72, 0x1000, 8),
        (80, 0x0000, 8),
        (96, 0x200, 8),
        (104, 0x200, 8),
        (112, 0x1000, 8),
    ] {
        field(&mut bytes, at, value, size);
    }
    // Phdr 1: PT_LOAD RW
    let p1 = 64 + 56;
    for (at, value, size) in [
        (p1, 1, 4),
        (p1 + 4, 6, 4),
        (p1 + 8, 0x2000, 8),
        (p1 + 16, 0x1000, 8),
        (p1 + 32, 0x300, 8),
        (p1 + 40, 0x1000, 8),
        (p1 + 48, 0x1000, 8),
    ] {
        field(&mut bytes, at, value, size);
    }
    // Phdr 2: PT_DYNAMIC
    let p2 = 64 + 112;
    for (at, value, size) in [
        (p2, 2, 4),
        (p2 + 4, 6, 4),
        (p2 + 8, 0x2100, 8),
        (p2 + 16, 0x1100, 8),
        (p2 + 32, 64, 8),
        (p2 + 40, 64, 8),
        (p2 + 48, 8, 8),
    ] {
        field(&mut bytes, at, value, size);
    }
    // Phdr 3: PT_TLS
    let p3 = 64 + 168;
    for (at, value, size) in [
        (p3, 7, 4),
        (p3 + 4, 4, 4),
        (p3 + 8, 0x2200, 8),
        (p3 + 16, 0x1200, 8),
        (p3 + 32, 16, 8),
        (p3 + 40, 32, 8),
        (p3 + 48, 16, 8),
    ] {
        field(&mut bytes, at, value, size);
    }
    // Code byte at entry + single Elf64_Rela at vaddr 0x100 (file 0x1100)
    bytes[0x1000] = 0xc3;
    field(&mut bytes, 0x1100, reloc_offset, 8);
    field(&mut bytes, 0x1108, u64::from(reloc_type), 8);
    field(&mut bytes, 0x1110, reloc_addend, 8);
    // PT_DYNAMIC at file 0x2100: DT_RELA=0x100, DT_RELASZ=24, DT_RELAENT=24, DT_NULL
    field(&mut bytes, 0x2100, 7, 8);
    field(&mut bytes, 0x2108, 0x100, 8);
    field(&mut bytes, 0x2110, 8, 8);
    field(&mut bytes, 0x2118, 24, 8);
    field(&mut bytes, 0x2120, 9, 8);
    field(&mut bytes, 0x2128, 24, 8);
    field(&mut bytes, 0x2130, 0, 8);
    field(&mut bytes, 0x2138, 0, 8);
    // TLS template initial bytes at file 0x2200
    field(&mut bytes, 0x2200, 0x1122_3344_5566_7788, 8);
    field(&mut bytes, 0x2208, 0xaabb_ccdd_eeff_0011, 8);
    bytes
}

#[test]
fn parses_et_dyn_pie_relocations_and_pt_tls_and_enforces_wx() {
    let valid = pie_tls_image(0x1000, 8, 0x1008);
    let elf = Image::parse(&valid).unwrap();
    assert!(elf.is_pie());
    assert_eq!(elf.load_bias(), PIE_LOAD_BASE);
    assert_eq!(elf.entry(), PIE_LOAD_BASE);
    assert_eq!(elf.segments().len(), 2);
    assert_eq!(elf.relocations().len(), 1);
    assert_eq!(elf.relocations()[0].target_vaddr, PIE_LOAD_BASE + 0x1000);
    assert_eq!(elf.relocations()[0].value, PIE_LOAD_BASE + 0x1008);
    let tls = elf.tls().expect("PT_TLS parsed");
    assert_eq!((tls.file_size, tls.memory_size, tls.align), (16, 32, 16));
    assert_eq!(elf.tls_data().len(), 16);
    assert_eq!(
        u64::from_le_bytes(elf.tls_data()[..8].try_into().unwrap()),
        0x1122_3344_5566_7788
    );

    // Relocation into RX code segment violates W^X and MUST be rejected.
    let wx_bad = pie_tls_image(0x0010, 8, 0x1008);
    assert_eq!(Image::parse(&wx_bad).unwrap_err(), Error::Relocation);

    // Non-RELATIVE relocation type MUST be rejected.
    let sym_bad = pie_tls_image(0x1000, 7, 0x1008);
    assert_eq!(Image::parse(&sym_bad).unwrap_err(), Error::Unsupported);

    // Relocated target outside image bounds MUST be rejected.
    let oob_bad = pie_tls_image(0x1000, 8, 0x9000);
    assert_eq!(Image::parse(&oob_bad).unwrap_err(), Error::Relocation);
}
