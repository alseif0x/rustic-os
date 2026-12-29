// SPDX-License-Identifier: Apache-2.0
//! Shared deterministic fixtures for `#274` Compatibility Doctor & `#275` Community Recipes.

use rustic_continuum::migration_doctor::{
    AppEvidenceRecord, AppExecutionPath, COMMUNITY_RECIPE_SCHEMA_VERSION,
    COMPAT_DOCTOR_SCHEMA_VERSION, CapabilitySupport, DeclarativeFixOperation,
    DeclarativeRollbackStep, EvidenceEnvironmentKind, EvidenceStatus, HardwareComponentKind,
    HardwareEvidenceRecord, HardwareFixRecipe, HardwareIdentifier, OfflineEvidenceManifest,
    PciResetMethod, RawAppEntry, RawHardwareComponent, RawMachineInventory, RecipeCheckSpec,
    RecipeLifecycleState, RecipeNegativeTest, RecipePrerequisite, RecipeProvenance, sign_recipe,
};
use rustic_crypto::sha256;

pub const OS_BUILD_CURRENT: &str = "rusticos-2026.4.0-b134";
pub const OS_BUILD_OLD: &str = "rusticos-2026.3.0-b120";

pub fn seed_key(tag: u8) -> [u8; 32] {
    sha256(&[0xC4, tag, 0x27, 0x5A])
}

#[allow(clippy::too_many_arguments)]
fn raw_hw(
    kind: HardwareComponentKind,
    label: &str,
    vid: &str,
    did: &str,
    rev: &str,
    sub: Option<(&str, &str)>,
    fw: &str,
    serial: Option<&str>,
    features: &[&str],
) -> RawHardwareComponent {
    RawHardwareComponent {
        kind,
        label: label.into(),
        vendor_id: vid.into(),
        device_id: did.into(),
        revision: rev.into(),
        subsystem_vendor_id: sub.map(|(v, _)| v.into()),
        subsystem_device_id: sub.map(|(_, d)| d.into()),
        firmware_version: fw.into(),
        driver_hint: Some("rustic-drv".into()),
        features: features.iter().map(|s| (*s).into()).collect(),
        bus_path: Some("pci:0000:00:01.0".into()),
        serial_number: serial.map(Into::into),
        raw_notes: serial.map(|s| format!("owner=alice.smith@example.com serial={s}")),
    }
}

fn hw_rec(
    id: &str,
    kind: HardwareComponentKind,
    ident: HardwareIdentifier,
    env: EvidenceEnvironmentKind,
    status: EvidenceStatus,
    summary: &str,
) -> HardwareEvidenceRecord {
    HardwareEvidenceRecord {
        record_id: id.into(),
        kind,
        identity: ident,
        environment: env,
        model_family_hint: Some("ThinkPad-X1-Carbon-Gen11".into()),
        status,
        verified_capabilities: vec!["core".into()],
        limitations: vec![],
        summary: summary.into(),
        evidence_date: "2026-12-25".into(),
        test_count: 8,
    }
}

pub fn full_nine_subsystem_raw_inventory(env: EvidenceEnvironmentKind) -> RawMachineInventory {
    use HardwareComponentKind as K;
    RawMachineInventory {
        source_os: "Windows 11 Pro 24H2".into(),
        target_rusticos_build: OS_BUILD_CURRENT.into(),
        environment: env,
        machine_model_family: "ThinkPad-X1-Carbon-Gen11".into(),
        account_name: Some("CORP\\alice.smith".into()),
        hostname: Some("ALICE-WORKSTATION-99".into()),
        machine_serial: Some("PF4X987654321".into()),
        private_document_paths: vec![
            "C:\\Users\\alice.smith\\Documents\\taxes-2026.pdf".into(),
            "/home/alice/secrets/roadmap.md".into(),
        ],
        components: vec![
            raw_hw(
                K::Cpu,
                "Intel Core i7-1365U",
                "0x8086",
                "0xA708",
                "0x04",
                None,
                "microcode-0x411c",
                Some("CPU-SN-00112233"),
                &["avx2", "aes", "vmx"],
            ),
            raw_hw(
                K::Memory,
                "32GiB LPDDR5-6400",
                "jedec-micron",
                "lpddr5-6400",
                "rev-a",
                None,
                "spd-1.2",
                Some("DIMM-SN-88997766"),
                &["32768MiB"],
            ),
            raw_hw(
                K::Firmware,
                "Lenovo UEFI N3XET52W",
                "lenovo",
                "n3xet",
                "1.52",
                None,
                "1.52",
                Some("BIOS-SN-445566"),
                &["uefi-2.8", "tpm2"],
            ),
            raw_hw(
                K::StorageController,
                "Samsung PM9A1 NVMe",
                "144d",
                "a80a",
                "00",
                Some(("144d", "a801")),
                "GXA7601Q",
                Some("S64GNE0R998877"),
                &["nvme-1.4"],
            ),
            raw_hw(
                K::Graphics,
                "Intel Iris Xe Graphics",
                "8086",
                "a7a1",
                "04",
                Some(("17aa", "2315")),
                "guc-70.13.1",
                None,
                &["vulkan-1.3"],
            ),
            raw_hw(
                K::Network,
                "Intel Wi-Fi 6E AX211",
                "8086",
                "51f1",
                "01",
                Some(("8086", "0094")),
                "iwlwifi-so-a0-86",
                Some("MAC-AA:BB:CC:DD:EE:FF"),
                &["wifi-6e"],
            ),
            raw_hw(
                K::Bluetooth,
                "Intel Bluetooth AX211",
                "8087",
                "0033",
                "00",
                None,
                "ibt-0040-0041",
                None,
                &["ble-5.3"],
            ),
            raw_hw(
                K::Audio,
                "Realtek ALC287 HDA",
                "10ec",
                "0287",
                "01",
                Some(("17aa", "2315")),
                "hda-1.0",
                None,
                &["stereo-48khz"],
            ),
            raw_hw(
                K::Input,
                "Synaptics I2C Touchpad",
                "06cb",
                "ce78",
                "02",
                None,
                "tp-3.4.1",
                None,
                &["multitouch"],
            ),
        ],
        apps: vec![
            RawAppEntry {
                app_id: "blender".into(),
                display_name: "Blender".into(),
                version: "4.2.1".into(),
                needs_gpu_acceleration: true,
                needs_plugins: true,
                needs_low_latency_audio: false,
                needs_peripherals: vec!["wacom-tablet".into()],
                install_path: Some("C:\\Users\\alice.smith\\Apps\\Blender".into()),
                user_profile_path: Some("C:\\Users\\alice.smith\\AppData\\Blender".into()),
            },
            RawAppEntry {
                app_id: "daw-studio".into(),
                display_name: "DAW Studio".into(),
                version: "12.0.3".into(),
                needs_gpu_acceleration: false,
                needs_plugins: true,
                needs_low_latency_audio: true,
                needs_peripherals: vec!["midi-usb".into()],
                install_path: Some("/home/alice/audio/daw".into()),
                user_profile_path: Some("/home/alice/.config/daw".into()),
            },
        ],
    }
}

pub fn curated_manifest() -> OfflineEvidenceManifest {
    use EvidenceEnvironmentKind as E;
    use EvidenceStatus as S;
    use HardwareComponentKind as K;
    OfflineEvidenceManifest {
        schema_version: COMPAT_DOCTOR_SCHEMA_VERSION.into(),
        manifest_id: "rusticos-offline-curated-2026.4".into(),
        target_os_build: OS_BUILD_CURRENT.into(),
        published_date: "2026-12-28".into(),
        hardware_records: vec![
            hw_rec(
                "hw-cpu-ok",
                K::Cpu,
                HardwareIdentifier::new("8086", "a708", "04", "microcode-0x411c", OS_BUILD_CURRENT),
                E::PhysicalHardware,
                S::Verified,
                "Verified CPU",
            ),
            hw_rec(
                "hw-mem-ok",
                K::Memory,
                HardwareIdentifier::new(
                    "jedec-micron",
                    "lpddr5-6400",
                    "rev-a",
                    "spd-1.2",
                    OS_BUILD_CURRENT,
                ),
                E::PhysicalHardware,
                S::Verified,
                "Verified RAM",
            ),
            hw_rec(
                "hw-fw-old",
                K::Firmware,
                HardwareIdentifier::new("lenovo", "n3xet", "1.52", "1.48", OS_BUILD_CURRENT),
                E::PhysicalHardware,
                S::Verified,
                "Old BIOS 1.48",
            ),
            hw_rec(
                "hw-nvme-ok",
                K::StorageController,
                HardwareIdentifier::new("144d", "a80a", "00", "GXA7601Q", OS_BUILD_CURRENT)
                    .with_subsystem("144d", "a801"),
                E::PhysicalHardware,
                S::Verified,
                "Verified NVMe",
            ),
            hw_rec(
                "hw-gpu-part",
                K::Graphics,
                HardwareIdentifier::new("8086", "a7a1", "04", "guc-70.13.1", OS_BUILD_CURRENT)
                    .with_subsystem("17aa", "2315"),
                E::PhysicalHardware,
                S::Partial,
                "Partial GPU",
            ),
            hw_rec(
                "hw-wifi-exp",
                K::Network,
                HardwareIdentifier::new("8086", "51f1", "01", "iwlwifi-so-a0-86", OS_BUILD_CURRENT)
                    .with_subsystem("8086", "0094"),
                E::PhysicalHardware,
                S::Experimental,
                "Experimental Wi-Fi",
            ),
            hw_rec(
                "hw-bt-bad",
                K::Bluetooth,
                HardwareIdentifier::new("8087", "0033", "00", "ibt-0040-0041", OS_BUILD_CURRENT),
                E::PhysicalHardware,
                S::KnownIncompatible,
                "Incompatible BT",
            ),
            hw_rec(
                "hw-audio-vm-only",
                K::Audio,
                HardwareIdentifier::new("10ec", "0287", "01", "hda-1.0", OS_BUILD_CURRENT)
                    .with_subsystem("17aa", "2315"),
                E::VirtualMachine,
                S::Verified,
                "VM-only HDA",
            ),
            hw_rec(
                "hw-input-near",
                K::Input,
                HardwareIdentifier::new("06cb", "ce79", "02", "tp-3.4.1", OS_BUILD_CURRENT),
                E::PhysicalHardware,
                S::Verified,
                "Near-model ce79",
            ),
        ],
        app_records: vec![
            AppEvidenceRecord {
                record_id: "app-blender-linux-guest".into(),
                app_id: "blender".into(),
                app_version: "4.2.1".into(),
                os_build: OS_BUILD_CURRENT.into(),
                path: AppExecutionPath::LinuxGuest,
                alternative_app_name: None,
                environment: E::PhysicalHardware,
                launch_status: S::Verified,
                gpu_acceleration: CapabilitySupport::Unsupported,
                plugins: CapabilitySupport::Verified,
                low_latency_audio: CapabilitySupport::NotRequired,
                peripherals: CapabilitySupport::Verified,
                supported_peripherals: vec!["wacom-tablet".into()],
                notes: "Launches cleanly; CPU render only.".into(),
            },
            AppEvidenceRecord {
                record_id: "app-blender-alt".into(),
                app_id: "blender".into(),
                app_version: "4.2.1".into(),
                os_build: OS_BUILD_CURRENT.into(),
                path: AppExecutionPath::Alternative,
                alternative_app_name: Some("RusticMesh Native".into()),
                environment: E::PhysicalHardware,
                launch_status: S::Verified,
                gpu_acceleration: CapabilitySupport::Verified,
                plugins: CapabilitySupport::Partial,
                low_latency_audio: CapabilitySupport::NotRequired,
                peripherals: CapabilitySupport::Verified,
                supported_peripherals: vec!["wacom-tablet".into()],
                notes: "Native alternative with GPU.".into(),
            },
            AppEvidenceRecord {
                record_id: "app-daw-win-stale".into(),
                app_id: "daw-studio".into(),
                app_version: "11.5.0".into(),
                os_build: OS_BUILD_CURRENT.into(),
                path: AppExecutionPath::WindowsCompatible,
                alternative_app_name: None,
                environment: E::PhysicalHardware,
                launch_status: S::Verified,
                gpu_acceleration: CapabilitySupport::NotRequired,
                plugins: CapabilitySupport::Partial,
                low_latency_audio: CapabilitySupport::Experimental,
                peripherals: CapabilitySupport::Verified,
                supported_peripherals: vec!["midi-usb".into()],
                notes: "Prior version 11.5.0 only.".into(),
            },
        ],
    }
}

pub fn sample_signed_recipe(publisher_seed: &[u8; 32]) -> HardwareFixRecipe {
    let mut recipe = HardwareFixRecipe {
        schema_version: COMMUNITY_RECIPE_SCHEMA_VERSION.into(),
        recipe_id: "fix-ax211-pci-flr-001".into(),
        title: "Intel AX211 PCI FLR and runtime PM quirk".into(),
        target_component_kind: HardwareComponentKind::Network,
        min_hardware: HardwareIdentifier::new(
            "8086",
            "51f1",
            "01",
            "iwlwifi-so-a0-86",
            OS_BUILD_CURRENT,
        )
        .with_subsystem("8086", "0094"),
        affected_os_builds: vec![OS_BUILD_CURRENT.into()],
        affected_firmware_versions: vec!["iwlwifi-so-a0-86".into()],
        symptoms: vec!["Wi-Fi 6E card fails to re-associate after S0ix wake".into()],
        prerequisites: vec![
            RecipePrerequisite::RequiredDriver("wifi-drv".into()),
            RecipePrerequisite::RollbackBackupPresent("backup-wifi-drv-default".into()),
        ],
        operations: vec![
            DeclarativeFixOperation::DriverPolicyOverride {
                driver_name: "wifi-drv".into(),
                parameter: "power_save".into(),
                value: "off".into(),
            },
            DeclarativeFixOperation::PciResetQuirk {
                vendor_id: "8086".into(),
                device_id: "51f1".into(),
                reset_method: PciResetMethod::NoD3Cold,
            },
            DeclarativeFixOperation::QuirksKeyValue {
                subsystem: HardwareComponentKind::Network,
                key: "scan_retry_ms".into(),
                value: "250".into(),
            },
            DeclarativeFixOperation::PowerManagementQuirk {
                subsystem: HardwareComponentKind::Network,
                disable_runtime_pm: true,
                max_cstate: Some(3),
            },
        ],
        expected_results: vec![
            RecipeCheckSpec {
                state_key: "driver.wifi-drv.power_save".into(),
                expected_value: "off".into(),
                description: "Driver policy override active".into(),
            },
            RecipeCheckSpec {
                state_key: "pci_reset.8086.51f1".into(),
                expected_value: "no_d3cold".into(),
                description: "PCI D3cold disabled".into(),
            },
        ],
        negative_tests: vec![
            RecipeNegativeTest {
                test_id: "neg-wrong-device".into(),
                scenario: "Apply against Intel 8086:51f0".into(),
                expected_rejection: "NearMatchRejected".into(),
            },
            RecipeNegativeTest {
                test_id: "neg-missing-backup".into(),
                scenario: "Apply without backup-wifi-drv-default".into(),
                expected_rejection: "RollbackPreconditionFailed".into(),
            },
        ],
        rollback_instructions: vec![
            DeclarativeRollbackStep {
                state_key: "driver.wifi-drv.power_save".into(),
                required_backup_key: "backup-wifi-drv-default".into(),
                restore_value: Some("auto".into()),
                description: "Restore driver power_save".into(),
            },
            DeclarativeRollbackStep {
                state_key: "pci_reset.8086.51f1".into(),
                required_backup_key: "backup-wifi-drv-default".into(),
                restore_value: None,
                description: "Remove PCI reset quirk".into(),
            },
        ],
        provenance: RecipeProvenance {
            publisher_id: "community:hwlab-publisher".into(),
            publisher_pubkey: [0u8; 32],
            published_at: "2026-12-28T10:00:00Z".into(),
            source_environment: EvidenceEnvironmentKind::PhysicalHardware,
            source_os_build: OS_BUILD_CURRENT.into(),
            source_firmware_version: "iwlwifi-so-a0-86".into(),
            content_sha256: [0u8; 32],
            ed25519_signature: [0u8; 64],
        },
        lifecycle: RecipeLifecycleState::Submitted,
        superseded_by: None,
        withdrawal_reason: None,
        independent_verifications: Vec::new(),
    };
    sign_recipe(&mut recipe, publisher_seed).expect("sign valid declarative recipe");
    recipe
}
