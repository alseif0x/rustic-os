// SPDX-License-Identifier: Apache-2.0
use crate::{
    arch::{self, Serial, memory::Memory},
    diagnostic,
};
use alloc::vec::Vec;
use core::fmt::Write;
use rustic_kernel::{acpi, boot::BootMode};

#[path = "limine.rs"]
mod adapter;

pub(crate) fn run() -> ! {
    if let Some(early_fb) = adapter::framebuffer_early() {
        let _ = crate::drivers::fb_console::init_early(
            early_fb.virt_base,
            early_fb.desc.width,
            early_fb.desc.height,
            early_fb.desc.pitch,
            u16::from(early_fb.desc.bpp),
            early_fb.desc.red_shift < early_fb.desc.blue_shift,
        );
    }
    let uart_present = Serial::init();
    crate::drivers::fb_console::log_line(if uart_present {
        "[boot] 1/7 Early UEFI GOP console & COM1 UART ready"
    } else {
        "[boot] 1/7 Early UEFI GOP console ready (no COM1 UART)"
    });
    {
        let Some(mut serial) = Serial::take() else {
            arch::test_exit(0x12)
        };
        let _ = writeln!(
            serial,
            "RUSTIC START component=boot build={}",
            diagnostic::BUILD
        );
        serial.flush();
    }
    crate::drivers::fb_console::log_line("[boot] 2/7 Inspecting Limine memory map & cmdline...");
    let (summary, mode) = match adapter::inspect() {
        Ok(info) => info,
        Err(reason) => diagnostic::fatal(reason),
    };
    {
        let Some(mut serial) = Serial::take() else {
            arch::test_exit(0x12)
        };
        let _ = writeln!(
            serial,
            "RUSTIC MAP entries={} usable_bytes={}",
            summary.entries, summary.usable_bytes
        );
        serial.flush();
    }
    crate::drivers::fb_console::log_line("[boot] 3/7 Initializing GDT, IDT, interrupts & RTC...");
    let Some(mut interrupts) = arch::interrupts::initialize() else {
        diagnostic::fatal("interrupts_already_initialized")
    };
    let _ = arch::rtc::initialize();
    crate::drivers::fb_console::log_line(
        "[boot] 4/7 Initializing physical memory & page tables...",
    );
    let layout = adapter::memory_layout().unwrap_or_else(|reason| diagnostic::fatal(reason));
    let mut memory = arch::memory::Memory::initialize(layout, adapter::memory_regions())
        .unwrap_or_else(|error| panic!("memory initialization: {error:?}"));
    let fb = adapter::framebuffer(layout.hhdm);
    if let Some(fb_desc) =
        crate::drivers::fb_console::init(&mut memory, fb, diagnostic::BUILD, summary.usable_bytes)
        && let Some(mut serial) = Serial::take()
    {
        let _ = writeln!(
            serial,
            "RUSTIC FB_CONSOLE active=1 width={} height={} bpp={}",
            fb_desc.width, fb_desc.height, fb_desc.bpp
        );
        serial.flush();
    }
    match mode {
        BootMode::Shell | BootMode::Rbus | BootMode::Net | BootMode::Desktop => {
            // Scale initial kernel heap expansion cleanly from available RAM
            // (`min(avail_ram / 32, 32 MiB)`, 4 MiB floor) and arm lock-order-safe
            // out-of-lock dynamic heap growth up to 64 MiB for long-uptime workloads.
            // Kept strictly inside interactive modes so `BootMode::Ok` keeps
            // `memory.verify()`'s 2 MiB bootstrap heap capacity assertion intact.
            let grow_pages =
                rustic_kernel::memory::kheap::interactive_initial_grow_pages(memory.free_frames());
            let _ = memory.grow_kernel_heap(grow_pages);
            memory.enable_dynamic_kheap_growth();
            crate::drivers::fb_console::log_line("[boot] 5/7 Parsing ACPI tables & PCIe ECAM...");
            let (madt, mcfg_entries) = parse_acpi_tables(&mut memory);
            if let Some(ref madt) = madt {
                crate::drivers::fb_console::log_line(
                    "[boot] 6/7 Initializing APIC, 100 Hz BSP timer & SMP...",
                );
                let _ = arch::apic::initialize(&mut memory, madt);
                let _ = arch::rtc::initialize();
                if let Some(mp) = adapter::mp_response() {
                    let _ = arch::smp::bring_up(memory.kernel_root(), mp);
                    crate::drivers::fb_console::log_line(if arch::apic::is_x2apic() {
                        "[boot] 6/7 APIC (x2APIC) & SMP application processors online"
                    } else {
                        "[boot] 6/7 APIC (xAPIC) & SMP application processors online"
                    });
                }
            }
            let live_rootfs = adapter::live_rootfs(layout.hhdm);
            crate::drivers::fb_console::log_line(
                "[boot] 7/7 Starting Ring-3 Supervisor & isolated drivers...",
            );
            crate::process::shell(&mut memory, &mut interrupts, mcfg_entries, fb, live_rootfs)
        }
        BootMode::Nvme => {
            let (madt, mcfg_entries) = parse_acpi_tables(&mut memory);
            if let Some(ref madt) = madt {
                let _ = arch::apic::initialize(&mut memory, madt);
                let _ = arch::rtc::initialize();
            }
            crate::process::verify_nvme(&mut memory, mcfg_entries);
            if let Some(mut serial) = Serial::take() {
                writeln!(
                    serial,
                    "RUSTIC SUCCESS component=boot build={}",
                    diagnostic::BUILD
                )
                .unwrap();
                serial.flush();
            }
            arch::test_exit(0x10)
        }
        BootMode::Hardware => {
            let (madt, mcfg_entries) = parse_acpi_tables(&mut memory);
            if let Some(ref madt) = madt {
                let _ = arch::apic::initialize(&mut memory, madt);
                let _ = arch::rtc::initialize();
            }
            crate::process::verify_hardware(&mut memory, mcfg_entries);
            if let Some(mut serial) = Serial::take() {
                writeln!(
                    serial,
                    "RUSTIC SUCCESS component=boot build={}",
                    diagnostic::BUILD
                )
                .unwrap();
                serial.flush();
            }
            arch::test_exit(0x10)
        }
        BootMode::BlockRing3 => {
            let (madt, mcfg_entries) = parse_acpi_tables(&mut memory);
            if let Some(ref madt) = madt {
                let _ = arch::apic::initialize(&mut memory, madt);
                let _ = arch::rtc::initialize();
            }
            crate::process::verify_block_ring3(&mut memory, mcfg_entries);
            if let Some(mut serial) = Serial::take() {
                writeln!(
                    serial,
                    "RUSTIC SUCCESS component=boot build={}",
                    diagnostic::BUILD
                )
                .unwrap();
                serial.flush();
            }
            arch::test_exit(0x10)
        }
        BootMode::Vfs => {
            let (madt, mcfg_entries) = parse_acpi_tables(&mut memory);
            if let Some(ref madt) = madt {
                let _ = arch::apic::initialize(&mut memory, madt);
                let _ = arch::rtc::initialize();
            }
            crate::process::verify_vfs(&mut memory, mcfg_entries);
            if let Some(mut serial) = Serial::take() {
                writeln!(
                    serial,
                    "RUSTIC SUCCESS component=boot build={}",
                    diagnostic::BUILD
                )
                .unwrap();
                serial.flush();
            }
            arch::test_exit(0x10)
        }
        BootMode::BlockPersist
        | BootMode::BlockReadOnly
        | BootMode::BlockError
        | BootMode::BlockTimeout
        | BootMode::BlockMissing => {
            crate::drivers::block::verify(&mut memory, mode);
            if let Some(mut serial) = Serial::take() {
                writeln!(
                    serial,
                    "RUSTIC SUCCESS component=boot build={}",
                    diagnostic::BUILD
                )
                .unwrap();
                serial.flush();
            }
            arch::test_exit(0x10)
        }
        BootMode::MemoryReadOnly
        | BootMode::MemoryNx
        | BootMode::MemoryUnmapped
        | BootMode::MemoryTextAlias
        | BootMode::MemoryGuard => memory.fault(mode),
        BootMode::TimerStall => interrupts.stall(),
        BootMode::Panic => panic!("deliberate boot test"),
        BootMode::Hang => {
            crate::drivers::fb_console::log_line("[boot] Mode: Hang (deliberate halt)");
            if let Some(mut serial) = Serial::take() {
                let _ = writeln!(serial, "RUSTIC HANG deliberate=1");
                serial.flush();
            }
            arch::halt()
        }
        BootMode::Ok => {
            interrupts.verify();
            memory.verify();
            verify_platform(&mut memory);
            crate::arch::vmx::verify(&mut memory);
            crate::process::verify(&mut memory);
            if let Some(mut serial) = Serial::take() {
                let _ = writeln!(
                    serial,
                    "RUSTIC SUCCESS component=boot build={}",
                    diagnostic::BUILD
                );
                serial.flush();
            }
            arch::test_exit(0x10)
        }
        BootMode::Exception | BootMode::GeneralProtection | BootMode::DoubleFault => {
            interrupts.fault(mode)
        }
    }
}

const MAX_ACPI_TABLE_BYTES: usize = 1024 * 1024;
const MAX_RSDP_BYTES: usize = 4096;

fn read_acpi_table(memory: &mut Memory, physical: u64) -> Result<Vec<u8>, &'static str> {
    let header_bytes = memory
        .read_physical_bytes(physical, acpi::SDT_HEADER_LEN)
        .map_err(|_| "acpi_header_read")?;
    let header = acpi::sdt_header_unchecked(&header_bytes).map_err(|_| "acpi_header_invalid")?;
    let length = header.length as usize;
    if !(acpi::SDT_HEADER_LEN..=MAX_ACPI_TABLE_BYTES).contains(&length) {
        return Err("acpi_table_length");
    }
    let table = memory
        .read_physical_bytes(physical, length)
        .map_err(|_| "acpi_table_read")?;
    acpi::validate_sdt(&table).map_err(|_| "acpi_table_checksum")?;
    Ok(table)
}

fn parse_acpi_tables(memory: &mut Memory) -> (Option<acpi::Madt>, Vec<acpi::McfgEntry>) {
    let raw_rsdp = adapter::rsdp_address().expect("missing Limine RSDP response");
    let rsdp_phys = if raw_rsdp >= memory.hhdm() {
        raw_rsdp - memory.hhdm()
    } else {
        raw_rsdp
    };
    let rsdp_v1 = memory
        .read_physical_bytes(rsdp_phys, acpi::RSDP_V1_LEN)
        .expect("read ACPI RSDP v1");
    let rsdp_bytes = if rsdp_v1[15] >= 2 {
        let v2 = memory
            .read_physical_bytes(rsdp_phys, acpi::RSDP_V2_LEN)
            .expect("read ACPI RSDP v2");
        let declared = u32::from_le_bytes([v2[20], v2[21], v2[22], v2[23]]) as usize;
        if (acpi::RSDP_V2_LEN + 1..=MAX_RSDP_BYTES).contains(&declared) {
            memory
                .read_physical_bytes(rsdp_phys, declared)
                .expect("read ACPI extended RSDP")
        } else {
            v2
        }
    } else {
        rsdp_v1
    };
    let rsdp = acpi::parse_rsdp(&rsdp_bytes).expect("parse ACPI RSDP");

    let sdt_addresses = if let Some(xsdt_addr) = rsdp.xsdt_addr.filter(|&addr| addr != 0) {
        let xsdt = read_acpi_table(memory, xsdt_addr).expect("read ACPI XSDT");
        acpi::parse_xsdt_entries(&xsdt).expect("parse ACPI XSDT")
    } else {
        let rsdt = read_acpi_table(memory, rsdp.rsdt_addr).expect("read ACPI RSDT");
        acpi::parse_rsdt_entries(&rsdt).expect("parse ACPI RSDT")
    };

    let mut madt = None;
    let mut mcfg = None;
    let mut fadt = None;
    let mut dmar = None;
    let mut ivrs = None;
    let mut ecdt = None;
    let mut tpm2 = None;
    let mut aml_power = acpi::AmlPowerSummary::default();
    for addr in sdt_addresses {
        if addr == 0 {
            continue;
        }
        let Ok(header_bytes) = memory.read_physical_bytes(addr, acpi::SDT_HEADER_LEN) else {
            continue;
        };
        let Ok(header) = acpi::sdt_header_unchecked(&header_bytes) else {
            continue;
        };
        if header.signature == *b"APIC" && madt.is_none() {
            let table = read_acpi_table(memory, addr).expect("read ACPI MADT");
            madt = Some(acpi::parse_madt(&table).expect("parse ACPI MADT"));
        } else if header.signature == *b"MCFG" && mcfg.is_none() {
            let table = read_acpi_table(memory, addr).expect("read ACPI MCFG");
            mcfg = Some(acpi::parse_mcfg(&table).expect("parse ACPI MCFG"));
        } else if header.signature == *b"FACP"
            && fadt.is_none()
            && let Ok(table) = read_acpi_table(memory, addr)
            && let Ok(parsed) = acpi::parse_fadt(&table)
        {
            fadt = Some(parsed);
        } else if header.signature == *b"DMAR"
            && dmar.is_none()
            && let Ok(table) = read_acpi_table(memory, addr)
            && let Ok(parsed) = acpi::parse_dmar(&table)
        {
            dmar = Some(parsed);
        } else if header.signature == *b"IVRS"
            && ivrs.is_none()
            && let Ok(table) = read_acpi_table(memory, addr)
            && let Ok(parsed) = acpi::parse_ivrs(&table)
        {
            ivrs = Some(parsed);
        } else if header.signature == *b"ECDT"
            && ecdt.is_none()
            && let Ok(table) = read_acpi_table(memory, addr)
            && let Ok(parsed) = acpi::parse_ecdt(&table)
        {
            ecdt = Some(parsed);
        } else if header.signature == *b"TPM2"
            && tpm2.is_none()
            && let Ok(table) = read_acpi_table(memory, addr)
            && let Ok(parsed) = acpi::parse_tpm2(&table)
        {
            tpm2 = Some(parsed);
        } else if header.signature == *b"SSDT"
            && let Ok(table) = read_acpi_table(memory, addr)
            && let Ok(found) = acpi::scan_sdt_power_devices(&table)
        {
            aml_power.merge(found);
        }
    }

    if let Some(parsed_fadt) = fadt {
        let mut s5 = None;
        let mut s3 = None;
        if parsed_fadt.dsdt_addr != 0
            && let Ok(dsdt) = read_acpi_table(memory, parsed_fadt.dsdt_addr)
        {
            if let Ok(found) = acpi::scan_sdt_power_devices(&dsdt) {
                if found.s5.is_some() {
                    s5 = found.s5;
                }
                if found.s3.is_some() {
                    s3 = found.s3;
                }
                aml_power.merge(found);
            }
            if s5.is_none() {
                s5 = acpi::parse_dsdt_s5(&dsdt).ok();
            }
            if s3.is_none() {
                s3 = acpi::parse_dsdt_s3(&dsdt).ok();
            }
        }
        let s5 = s5.or(aml_power.s5);
        let s3 = s3.or(aml_power.s3);
        let power_info = acpi::AcpiPowerInfo::with_sleep_states(parsed_fadt, s5, s3);
        arch::power::initialize(power_info);
        arch::power::initialize_telemetry(acpi::AcpiPlatformTelemetry {
            fadt_present: true,
            pm_profile: parsed_fadt.preferred_pm_profile,
            pm1a_cnt_blk: parsed_fadt.pm1a_cnt_blk,
            has_s5: power_info.pm1a_s5_command().is_some(),
            has_s3: power_info.pm1a_s3_command().is_some(),
            s3_slp_typa: s3.map_or(0, |v| v.slp_typa),
            has_reset: power_info.reset_io_port.is_some(),
            ac_adapters: aml_power.ac_adapters,
            batteries: aml_power.batteries,
            thermal_zones: aml_power.thermal_zones,
            embedded_controllers: aml_power.embedded_controllers,
            ec_cmd_port: ecdt.map_or(0, |e| e.cmd_port),
            ec_data_port: ecdt.map_or(0, |e| e.data_port),
            ec_map: aml_power.ec_map,
            aml_objects: aml_power.aml_objects,
            hwp_supported: arch::power::hwp_supported(),
            power_mode: acpi::POWER_MODE_BALANCED,
        });
    }

    let boot_seed =
        rsdp.rsdt_addr ^ rsdp.xsdt_addr.unwrap_or(0) ^ (u64::from(aml_power.aml_objects) << 32);
    arch::tpm2::initialize(memory, tpm2, boot_seed);

    if let Some(parsed_dmar) = dmar {
        let _ = arch::iommu::initialize(memory, &parsed_dmar);
    }
    if let Some(parsed_ivrs) = ivrs {
        let _ = arch::iommu::init_amd_vi(memory, &parsed_ivrs);
        let (amd_status, devtab_pages) = arch::iommu::amd_vi_status();
        if let Some(mut serial) = Serial::take() {
            let _ = writeln!(
                serial,
                "RUSTIC AMD_VI units={} active_units={} ivrs={} enabled={} levels={} devtab_pages={} flushes={}",
                amd_status.units,
                amd_status.active_units,
                amd_status.ivrs_units,
                u8::from(amd_status.enabled),
                amd_status.levels,
                devtab_pages,
                amd_status.iotlb_flushes,
            );
            serial.flush();
        }
    }

    (madt, mcfg.unwrap_or_default())
}

fn verify_platform(memory: &mut Memory) {
    let (madt, mcfg_entries) = parse_acpi_tables(memory);
    let iommu_status = arch::iommu::status();
    let madt = madt.expect("missing ACPI MADT");
    let madt_cpus = madt.usable_cpu_count();
    let has_mcfg = !mcfg_entries.is_empty();

    let apic_info = arch::apic::initialize(memory, &madt).expect("APIC initialization");
    crate::drivers::fb_console::log_line(if arch::apic::is_x2apic() {
        "APIC: native x2APIC MSR mode active"
    } else {
        "APIC: xAPIC MMIO mode active"
    });
    let _ = arch::rtc::initialize();
    assert!(
        apic_info.lapic_version != 0
            && apic_info.ioapic_version != 0
            && apic_info.ioapic_redirections >= 1
            && apic_info.tsc_hz > 0,
        "unexpected APIC hardware probe: id={} ver={} redirs={}",
        apic_info.ioapic_id,
        apic_info.ioapic_version,
        apic_info.ioapic_redirections
    );

    let pci_devices = arch::pcie::enumerate(memory, &mcfg_entries);
    let mp = adapter::mp_response().expect("missing Limine MP response");
    let smp_report = arch::smp::bring_up(memory.kernel_root(), mp).expect("SMP bring-up");
    assert!(
        smp_report.verified && smp_report.concurrent_work > 0,
        "SMP verification failed: {smp_report:?}"
    );

    let (acpi_pm1a, acpi_s5, acpi_reset) = arch::power::status();
    let (acpi_s3, _, _, _) = arch::power::s3_status();
    let aml_objs = arch::power::aml_object_count();
    let hwp_sup = arch::power::hwp_supported();
    let tpm_st = arch::tpm2::status();
    let cpu_hardening = arch::memory::hardening_status();
    let fpu_caps = arch::fpu::caps();
    let phys_gib = memory.address_limit_bytes().div_ceil(1 << 30);
    if let Some(mut serial) = Serial::take() {
        let _ = writeln!(
            serial,
            "RUSTIC SMP verified={} cpus={} online={} bsp_apic={} lapic=1 x2apic={} ioapic=1 madt_cpus={} mcfg={} pci_devices={} tsc_khz={} ipi_acks={} tlb_shootdowns={} acpi_pm1a={} acpi_s5={} acpi_s3={} acpi_reset={} aml_objs={} hwp={} tpm={} iommu_units={} iommu_te={} smep={} smap={} umip={} xsave={} avx={} phys_gib={} vtd_units={} ivrs={}",
            u8::from(smp_report.verified),
            smp_report.total_cpus,
            smp_report.online,
            apic_info.bsp_apic_id,
            u8::from(apic_info.x2apic),
            madt_cpus,
            u8::from(has_mcfg),
            pci_devices.len(),
            arch::apic::tsc_khz(),
            smp_report.ping_acks,
            smp_report.tlb_shootdowns,
            acpi_pm1a,
            u8::from(acpi_s5),
            u8::from(acpi_s3),
            u8::from(acpi_reset),
            aml_objs,
            u8::from(hwp_sup),
            u8::from(tpm_st.hw_present),
            iommu_status.units,
            u8::from(iommu_status.enabled),
            u8::from(cpu_hardening.smep),
            u8::from(cpu_hardening.smap),
            u8::from(cpu_hardening.umip),
            u8::from(fpu_caps.xsave),
            u8::from(fpu_caps.avx),
            phys_gib,
            iommu_status.active_units,
            iommu_status.ivrs_units,
        );
        serial.flush();
    }
}
