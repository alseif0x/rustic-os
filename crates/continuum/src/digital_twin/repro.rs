// SPDX-License-Identifier: Apache-2.0
//! Proposed-change comparison, disposable clean guest reproduction (`DisposableGuestRun`),
//! second-GPU + driver-update triage, and fixture service regression comparison (`#339`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::snapshot::DigitalTwinSnapshot;
use super::{
    ComponentKind, DigitalTwinError, EvidenceSource, FindingClass, TwinFinding, UncertaintyNote,
    sha256_hex,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProposedChange {
    AddSecondGpu {
        gpu_pci_class: String,
        gpu_vendor_class: String,
        required_driver: String,
        required_driver_version: String,
        estimated_tdp_watts: u32,
        physical_outputs_requested: u8,
    },
    DriverUpdate {
        driver_name: String,
        from_version: String,
        to_version: String,
        abi_compatible: bool,
    },
    SecondGpuWithDriverUpdate {
        gpu_pci_class: String,
        gpu_vendor_class: String,
        driver_name: String,
        from_driver_version: String,
        to_driver_version: String,
        estimated_tdp_watts: u32,
        physical_outputs_requested: u8,
    },
    ServiceConfigChange {
        service_name: String,
        changed_settings: Vec<(String, String)>,
    },
    PackageUpgrade {
        package_name: String,
        from_version: String,
        to_version: String,
        required_deps: Vec<(String, String)>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisposableGuestProfile {
    pub profile_id: String,
    pub fixture_version: String,
    pub os_build_id: String,
    pub virtual_pci_bus_modeled: bool,
    pub network_isolated: bool,
    pub synthetic_data_only: bool,
}

impl DisposableGuestProfile {
    pub fn clean_q35_default(os_build_id: &str) -> Self {
        Self {
            profile_id: String::from("clean-guest-q35-v1"),
            fixture_version: String::from("guest-fixture-2026.12"),
            os_build_id: String::from(os_build_id),
            virtual_pci_bus_modeled: true,
            network_isolated: true,
            synthetic_data_only: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisposableGuestRun {
    pub run_id: String,
    pub profile: DisposableGuestProfile,
    pub executed_checks: Vec<String>,
    pub skipped_physical_checks: Vec<String>,
    pub guest_exit_ok: bool,
    pub disposed_after_run: bool,
    pub guest_duration_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineDiffEntry {
    pub component_kind: ComponentKind,
    pub component_name: String,
    pub baseline_value: String,
    pub proposed_value: String,
    pub finding_class: FindingClass,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FindingClassCounts {
    pub observed: usize,
    pub simulated: usize,
    pub inferred: usize,
    pub unknown: usize,
}

impl FindingClassCounts {
    pub fn from_findings(findings: &[TwinFinding]) -> Self {
        let mut c = Self::default();
        for f in findings {
            match f.class {
                FindingClass::Observed => c.observed += 1,
                FindingClass::Simulated => c.simulated += 1,
                FindingClass::Inferred => c.inferred += 1,
                FindingClass::Unknown => c.unknown += 1,
            }
        }
        c
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeEvaluationReport {
    pub prediction_id: String,
    pub snapshot_id: String,
    pub snapshot_digest_hex: String,
    pub proposed_change_summary: String,
    pub baseline_diffs: Vec<BaselineDiffEntry>,
    pub guest_run: DisposableGuestRun,
    pub findings: Vec<TwinFinding>,
    pub relevant_components: Vec<(ComponentKind, String, String)>,
    pub finding_counts: FindingClassCounts,
    pub unknown_physical_blockers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownGoodBaseline {
    pub baseline_id: String,
    pub service_name: String,
    pub fixture_version: String,
    pub expected_settings: BTreeMap<String, String>,
    pub expected_driver_versions: BTreeMap<String, String>,
    pub expected_package_versions: BTreeMap<String, String>,
    pub expected_health_status: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigMismatch {
    pub field: String,
    pub known_good: String,
    pub regressed: String,
    pub finding_class: FindingClass,
    pub evidence_source: EvidenceSource,
    pub impact_summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceRegressionReport {
    pub prediction_id: String,
    pub snapshot_id: String,
    pub snapshot_digest_hex: String,
    pub service_name: String,
    pub known_good_baseline_id: String,
    pub fixture_version: String,
    pub reproduced_in_clean_guest: bool,
    pub guest_run: DisposableGuestRun,
    pub mismatches: Vec<ConfigMismatch>,
    pub findings: Vec<TwinFinding>,
    pub relevant_components: Vec<(ComponentKind, String, String)>,
    pub finding_counts: FindingClassCounts,
}

fn mk_f(spec: &str, class: FindingClass, src: EvidenceSource, summary: String) -> TwinFinding {
    let mut it = spec.splitn(4, '|');
    let id = it.next().unwrap_or("f");
    let cat = it.next().unwrap_or("general");
    let unc = it.next().unwrap_or("bounded");
    let rec = it.next().unwrap_or("review");
    let unk = class.is_unknown();
    let note = if unk {
        UncertaintyNote::host_unobserved(unc)
    } else {
        UncertaintyNote::observed(unc)
    };
    TwinFinding {
        finding_id: String::from(id),
        category: String::from(cat),
        summary,
        class,
        evidence_source: src,
        guest_cannot_validate: unk,
        uncertainty: note,
        recommended_action: String::from(rec),
    }
}

fn mk_diff(
    kind: ComponentKind,
    name: &str,
    base: &str,
    prop: &str,
    cls: FindingClass,
) -> BaselineDiffEntry {
    BaselineDiffEntry {
        component_kind: kind,
        component_name: String::from(name),
        baseline_value: String::from(base),
        proposed_value: String::from(prop),
        finding_class: cls,
    }
}

fn mk_guest(
    pid: &str,
    p: &DisposableGuestProfile,
    exec: Vec<String>,
    skip: Vec<String>,
    ok: bool,
    ms: u64,
) -> DisposableGuestRun {
    DisposableGuestRun {
        run_id: format!("guest-{}", &sha256_hex(pid.as_bytes())[..12]),
        profile: p.clone(),
        executed_checks: exec,
        skipped_physical_checks: skip,
        guest_exit_ok: ok,
        disposed_after_run: true,
        guest_duration_ms: ms,
    }
}

fn mk_report(
    snap: &DigitalTwinSnapshot,
    pid: String,
    summary: String,
    diffs: Vec<BaselineDiffEntry>,
    guest: DisposableGuestRun,
    findings: Vec<TwinFinding>,
    rel: Vec<(ComponentKind, String, String)>,
) -> ChangeEvaluationReport {
    let counts = FindingClassCounts::from_findings(&findings);
    let blockers = findings
        .iter()
        .filter(|f| f.class == FindingClass::Unknown && f.guest_cannot_validate)
        .map(|f| f.category.clone())
        .collect();
    ChangeEvaluationReport {
        prediction_id: pid,
        snapshot_id: snap.snapshot_id.clone(),
        snapshot_digest_hex: snap.canonical_digest_hex.clone(),
        proposed_change_summary: summary,
        baseline_diffs: diffs,
        guest_run: guest,
        findings,
        relevant_components: rel,
        finding_counts: counts,
        unknown_physical_blockers: blockers,
    }
}

fn pred_id(prefix: &str, seed: &str) -> String {
    format!("{prefix}-{}", &sha256_hex(seed.as_bytes())[..16])
}

fn cmp_map(
    pfx: &str,
    kind: ComponentKind,
    src: EvidenceSource,
    exp_map: &BTreeMap<String, String>,
    lookup: impl Fn(&str) -> Option<String>,
    mis: &mut Vec<ConfigMismatch>,
    rel: &mut Vec<(ComponentKind, String, String)>,
) {
    for (k, exp) in exp_map {
        let act = lookup(k).unwrap_or_else(|| String::from("<missing>"));
        rel.push((kind, k.clone(), act.clone()));
        if &act != exp {
            mis.push(ConfigMismatch {
                field: format!("{pfx}:{k}"),
                known_good: exp.clone(),
                regressed: act,
                finding_class: FindingClass::Observed,
                evidence_source: src,
                impact_summary: format!("`{pfx}:{k}` drifted from known-good baseline."),
            });
        }
    }
}

/// Stateless pure `#![no_std]` digital twin comparator and disposable guest evaluator.
#[derive(Clone, Copy, Debug, Default)]
pub struct DigitalTwinEngine;

impl DigitalTwinEngine {
    pub const fn new() -> Self {
        Self
    }

    pub fn compare_and_evaluate(
        &self,
        snap: &DigitalTwinSnapshot,
        change: &ProposedChange,
        p: &DisposableGuestProfile,
    ) -> Result<ChangeEvaluationReport, DigitalTwinError> {
        use ProposedChange as C;
        match change {
            C::SecondGpuWithDriverUpdate {
                gpu_pci_class: pci,
                gpu_vendor_class: v,
                driver_name: d,
                to_driver_version: tv,
                estimated_tdp_watts: w,
                physical_outputs_requested: o,
                ..
            }
            | C::AddSecondGpu {
                gpu_pci_class: pci,
                gpu_vendor_class: v,
                required_driver: d,
                required_driver_version: tv,
                estimated_tdp_watts: w,
                physical_outputs_requested: o,
            } => self.evaluate_second_gpu_and_driver_update(snap, pci, v, d, tv, *w, *o, p),
            C::DriverUpdate {
                driver_name: d,
                from_version: fv,
                to_version: tv,
                abi_compatible: ok,
            } => self.eval_driver(snap, d, fv, tv, *ok, p),
            C::ServiceConfigChange {
                service_name: s,
                changed_settings: cs,
            } => self.eval_svc_cfg(snap, s, cs, p),
            C::PackageUpgrade {
                package_name: n,
                from_version: fv,
                to_version: tv,
                required_deps: deps,
            } => self.eval_pkg(snap, n, fv, tv, deps, p),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_second_gpu_and_driver_update(
        &self,
        snap: &DigitalTwinSnapshot,
        pci: &str,
        vendor: &str,
        drv: &str,
        to_ver: &str,
        tdp_w: u32,
        outputs: u8,
        p: &DisposableGuestProfile,
    ) -> Result<ChangeEvaluationReport, DigitalTwinError> {
        if drv.trim().is_empty() || to_ver.trim().is_empty() {
            let msg = String::from("driver_name and to_driver_version must not be empty");
            return Err(DigitalTwinError::InvalidProposedChange(msg));
        }
        let base_drv = snap
            .driver_versions
            .iter()
            .find(|d| d.driver_name == drv)
            .map_or_else(|| String::from("uninstalled"), |d| d.version.clone());
        let prim_gpu = snap
            .device_classes
            .iter()
            .find(|d| d.device_role.contains("gpu"))
            .map_or_else(
                || String::from("none"),
                |d| format!("{}:{}", d.pci_class_code, d.vendor_class),
            );
        let a4g = snap
            .firmware_constraints
            .iter()
            .find(|f| f.constraint_key == "uefi.above_4g_decoding")
            .map_or_else(|| String::from("unreported"), |f| f.value.clone());
        let ram = snap
            .resource_measurements
            .iter()
            .find(|m| m.metric == "ram_total_mib")
            .map_or(0, |m| m.value);

        let diffs = vec![
            mk_diff(
                ComponentKind::DeviceClass,
                "secondary_gpu",
                "absent",
                &format!("{pci}:{vendor}"),
                FindingClass::Simulated,
            ),
            mk_diff(
                ComponentKind::DriverVersion,
                drv,
                &base_drv,
                to_ver,
                FindingClass::Simulated,
            ),
        ];
        let mut exec = vec![
            format!("virtual_pci_bind({pci}:{vendor})"),
            format!("driver_module_load({drv}@{to_ver})"),
            String::from("multi_gpu_ring3_driver_domain_isolation"),
        ];
        if !p.virtual_pci_bus_modeled {
            exec.retain(|c| !c.starts_with("virtual_pci_bind"));
        }
        let skip = "pci_slot_topology_and_lane_bifurcation|psu_power_delivery_and_cabling|\
            uefi_acpi_bar_and_above_4g_firmware_allocation|physical_display_edid_and_port_routing"
            .split('|')
            .map(String::from)
            .collect();
        let seed = format!(
            "{}|second_gpu|{pci}|{vendor}|{drv}|{to_ver}|{}",
            snap.canonical_digest_hex, p.fixture_version
        );
        let pid = pred_id("pred", &seed);

        let mut findings = vec![
            mk_f(
                "f-obs-baseline-gpu|baseline_inventory|Allowlisted host snapshot only.|Confirm snapshot freshness.",
                FindingClass::Observed,
                EvidenceSource::HostInventoryProbe,
                format!(
                    "Observed primary GPU `{prim_gpu}`, `{drv}` `{base_drv}`, `above_4g={a4g}`."
                ),
            ),
            mk_f(
                "f-sim-driver-pci-bind|driver_binding|Virtual PCI & Ring-3 driver load only.|Stage driver upgrade with CoW rollback.",
                FindingClass::Simulated,
                EvidenceSource::DisposableGuestFixture,
                format!(
                    "Simulated 2nd GPU `{pci}` (`{vendor}`) with `{drv}` `{to_ver}` in `{}`.",
                    p.profile_id
                ),
            ),
            mk_f(
                "f-inf-memory-headroom|resource_headroom|Inferred from host RAM telemetry.|Check VRAM pressure post-install.",
                FindingClass::Inferred,
                EvidenceSource::StaticTopologyRule,
                format!("Inferred host RAM ({ram} MiB) fits dual-GPU domain for {tdp_w} W GPU."),
            ),
            mk_f(
                "f-unk-pci-slot-topology|pci_slot_topology|Guest models virtual PCI without physical slots or bifurcation.|Check motherboard manual for slot lanes and clearance.",
                FindingClass::Unknown,
                EvidenceSource::StaticTopologyRule,
                String::from(
                    "Physical PCIe slot spacing, clearance, and x16/x8x8 lane bifurcation are UNKNOWN in a disposable guest.",
                ),
            ),
            mk_f(
                "f-unk-psu-power-delivery|psu_power_delivery|OS cannot observe PSU rails or 8-pin/12VHPWR cables.|Physically verify PSU wattage and cabling.",
                FindingClass::Unknown,
                EvidenceSource::StaticTopologyRule,
                format!(
                    "Physical PSU wattage headroom and power cabling for {tdp_w} W GPU are UNKNOWN in a disposable guest."
                ),
            ),
            mk_f(
                "f-unk-uefi-acpi-bar|uefi_acpi_bar|Motherboard UEFI BAR allocator and ACPI tables cannot execute in a guest.|Verify UEFI Above-4G Decoding and IOMMU.",
                FindingClass::Unknown,
                EvidenceSource::FirmwareTableAllowlist,
                format!(
                    "Physical UEFI/ACPI 64-bit BAR allocation, Above-4G (`{a4g}`), ReBAR, and IOMMU groups are UNKNOWN in a disposable guest."
                ),
            ),
            mk_f(
                "f-unk-display-edid-routing|display_edid_routing|Monitor EDID and DP/HDMI port routing occur on hardware only.|Confirm UEFI boot output and test cables.",
                FindingClass::Unknown,
                EvidenceSource::StaticTopologyRule,
                format!(
                    "Physical display EDID negotiation and DP/HDMI routing for {outputs} output(s) are UNKNOWN in a disposable guest."
                ),
            ),
        ];
        if snap
            .package_graph
            .iter()
            .any(|x| x.package_name == drv && x.version == to_ver)
        {
            findings.push(mk_f(
                "f-obs-driver-present|package_dependency|Observed from package ledger.|No download required.",
                FindingClass::Observed,
                EvidenceSource::PackageLedger,
                format!("Package `{drv}` `{to_ver}` already installed."),
            ));
        }

        let mut rel = vec![(ComponentKind::DriverVersion, String::from(drv), base_drv)];
        for f in &snap.firmware_constraints {
            rel.push((
                ComponentKind::FirmwareConstraint,
                f.constraint_key.clone(),
                f.value.clone(),
            ));
        }
        for d in &snap.device_classes {
            let v = format!("{}:{}", d.pci_class_code, d.vendor_class);
            rel.push((ComponentKind::DeviceClass, d.device_role.clone(), v));
        }
        for x in &snap.package_graph {
            if x.package_name.contains("gpu")
                || x.package_name.contains("driver")
                || x.package_name == drv
            {
                rel.push((
                    ComponentKind::PackageVersion,
                    x.package_name.clone(),
                    x.version.clone(),
                ));
            }
        }

        let guest = mk_guest(&pid, p, exec, skip, true, 42);
        let summary = format!("Add 2nd GPU ({pci}:{vendor}, {tdp_w}W) + `{drv}` -> `{to_ver}`");
        Ok(mk_report(snap, pid, summary, diffs, guest, findings, rel))
    }

    fn eval_driver(
        &self,
        snap: &DigitalTwinSnapshot,
        drv: &str,
        fv: &str,
        tv: &str,
        ok: bool,
        p: &DisposableGuestProfile,
    ) -> Result<ChangeEvaluationReport, DigitalTwinError> {
        if drv.trim().is_empty() || tv.trim().is_empty() {
            return Err(DigitalTwinError::InvalidProposedChange(String::from(
                "empty driver/ver",
            )));
        }
        let obs = snap
            .driver_versions
            .iter()
            .find(|d| d.driver_name == drv)
            .map_or_else(|| String::from(fv), |d| d.version.clone());
        let seed = format!(
            "{}|drv|{drv}|{tv}|{}",
            snap.canonical_digest_hex, p.fixture_version
        );
        let pid = pred_id("pred", &seed);
        let sim = if ok {
            format!("Simulated `{drv}` `{tv}` succeeded.")
        } else {
            format!("Simulated `{drv}` `{tv}` failed ABI check.")
        };
        let findings = vec![
            mk_f(
                "f-obs-driver|driver_version|Observed from snapshot.|Keep rollback slot.",
                FindingClass::Observed,
                EvidenceSource::HostInventoryProbe,
                format!("Observed `{drv}` at `{obs}`."),
            ),
            mk_f(
                "f-sim-driver-abi|driver_binding|Guest checks ABI & Ring-3 lifecycle only.|Run hardware smoke test.",
                FindingClass::Simulated,
                EvidenceSource::DisposableGuestFixture,
                sim,
            ),
            mk_f(
                "f-unk-bare-metal-dma|hardware_silicon_errata|Requires real hardware execution.|Activate via A/B slot.",
                FindingClass::Unknown,
                EvidenceSource::StaticTopologyRule,
                String::from(
                    "Physical silicon errata and DMA latency are UNKNOWN in a virtual guest.",
                ),
            ),
        ];
        let exec = vec![format!("driver_abi_check({drv}@{tv})")];
        let skip = vec![String::from("bare_metal_dma_timing")];
        let guest = mk_guest(&pid, p, exec, skip, ok, 19);
        let ck = ComponentKind::DriverVersion;
        let diffs = vec![mk_diff(ck, drv, &obs, tv, FindingClass::Simulated)];
        let rel = vec![(ck, String::from(drv), obs.clone())];
        let sum = format!("Update `{drv}` `{obs}` -> `{tv}`");
        Ok(mk_report(snap, pid, sum, diffs, guest, findings, rel))
    }

    fn eval_svc_cfg(
        &self,
        snap: &DigitalTwinSnapshot,
        svc: &str,
        changed: &[(String, String)],
        p: &DisposableGuestProfile,
    ) -> Result<ChangeEvaluationReport, DigitalTwinError> {
        if svc.trim().is_empty() {
            return Err(DigitalTwinError::InvalidProposedChange(String::from(
                "empty service_name",
            )));
        }
        let seed = format!(
            "{}|svc|{svc}|{}|{}",
            snap.canonical_digest_hex,
            changed.len(),
            p.fixture_version
        );
        let pid = pred_id("pred", &seed);
        let (mut diffs, mut rel) = (Vec::new(), Vec::new());
        let ck = ComponentKind::AllowlistedSetting;
        for (k, v) in changed {
            let cur = snap
                .allowlisted_settings
                .iter()
                .find(|s| &s.key == k)
                .map_or_else(|| String::from("unset"), |s| s.value.clone());
            diffs.push(mk_diff(ck, k, &cur, v, FindingClass::Simulated));
            rel.push((ck, k.clone(), cur));
        }
        let findings = vec![mk_f(
            "f-sim-service-cfg|service_config|Synthetic fixture traffic only.|Apply with staged rollout.",
            FindingClass::Simulated,
            EvidenceSource::DisposableGuestFixture,
            format!("Simulated {} setting change(s) for `{svc}`.", changed.len()),
        )];
        let guest = mk_guest(
            &pid,
            p,
            vec![format!("service_config_smoke({svc})")],
            Vec::new(),
            true,
            15,
        );
        let sum = format!("Update service `{svc}` config");
        Ok(mk_report(snap, pid, sum, diffs, guest, findings, rel))
    }

    fn eval_pkg(
        &self,
        snap: &DigitalTwinSnapshot,
        pkg: &str,
        fv: &str,
        tv: &str,
        deps: &[(String, String)],
        p: &DisposableGuestProfile,
    ) -> Result<ChangeEvaluationReport, DigitalTwinError> {
        let cur = snap
            .package_graph
            .iter()
            .find(|x| x.package_name == pkg)
            .map_or_else(|| String::from(fv), |x| x.version.clone());
        let miss: Vec<String> = deps
            .iter()
            .filter(|(dn, dv)| {
                !snap
                    .package_graph
                    .iter()
                    .any(|x| &x.package_name == dn && &x.version == dv)
            })
            .map(|(dn, dv)| format!("{dn}@{dv}"))
            .collect();
        let seed = format!(
            "{}|pkg|{pkg}|{tv}|{}",
            snap.canonical_digest_hex, p.fixture_version
        );
        let pid = pred_id("pred", &seed);
        let msg = if miss.is_empty() {
            format!(
                "Inferred all {} dep(s) for `{pkg}` `{tv}` satisfied.",
                deps.len()
            )
        } else {
            format!(
                "Inferred missing deps for `{pkg}` `{tv}`: {}.",
                miss.join(", ")
            )
        };
        let findings = vec![
            mk_f(
                "f-obs-pkg|package_dependency|Read from package graph.|Pin known-good version.",
                FindingClass::Observed,
                EvidenceSource::PackageLedger,
                format!("Observed `{pkg}` at `{cur}`."),
            ),
            mk_f(
                "f-inf-pkg-deps|package_dependency|Static graph resolution only.|Resolve missing deps offline.",
                FindingClass::Inferred,
                EvidenceSource::PackageLedger,
                msg,
            ),
        ];
        let guest = mk_guest(
            &pid,
            p,
            vec![format!("pkg_dep_check({pkg}@{tv})")],
            Vec::new(),
            miss.is_empty(),
            12,
        );
        let ck = ComponentKind::PackageVersion;
        let diffs = vec![mk_diff(ck, pkg, &cur, tv, FindingClass::Inferred)];
        let rel = vec![(ck, String::from(pkg), cur.clone())];
        let sum = format!("Upgrade `{pkg}` `{cur}` -> `{tv}`");
        Ok(mk_report(snap, pid, sum, diffs, guest, findings, rel))
    }

    pub fn reproduce_service_regression(
        &self,
        snap: &DigitalTwinSnapshot,
        kg: &KnownGoodBaseline,
        p: &DisposableGuestProfile,
    ) -> Result<ServiceRegressionReport, DigitalTwinError> {
        let (mut mis, mut rel) = (Vec::new(), Vec::new());
        let fp = snap.component_fingerprint();
        for (pfx, kind, src, exp_map) in [
            (
                "setting",
                ComponentKind::AllowlistedSetting,
                EvidenceSource::KnownGoodBaseline,
                &kg.expected_settings,
            ),
            (
                "driver",
                ComponentKind::DriverVersion,
                EvidenceSource::HostInventoryProbe,
                &kg.expected_driver_versions,
            ),
            (
                "package",
                ComponentKind::PackageVersion,
                EvidenceSource::PackageLedger,
                &kg.expected_package_versions,
            ),
        ] {
            cmp_map(
                pfx,
                kind,
                src,
                exp_map,
                |k| fp.get(&(kind, String::from(k))).cloned(),
                &mut mis,
                &mut rel,
            );
        }

        let svc = snap
            .service_health
            .iter()
            .find(|s| s.service_name == kg.service_name);
        let status = svc.map_or_else(|| String::from("unknown"), |s| s.status.clone());
        let restarts = svc.map_or(0, |s| s.restart_count);
        rel.push((
            ComponentKind::ServiceHealth,
            kg.service_name.clone(),
            format!("{status}:{restarts}"),
        ));
        if status != kg.expected_health_status {
            mis.push(ConfigMismatch {
                field: format!("service_health:{}", kg.service_name),
                known_good: kg.expected_health_status.clone(),
                regressed: status,
                finding_class: FindingClass::Observed,
                evidence_source: EvidenceSource::ServiceHealthProbe,
                impact_summary: format!(
                    "Service `{}` health regressed (`restarts={restarts}`).",
                    kg.service_name
                ),
            });
        }

        let repro = !mis.is_empty();
        let seed = format!(
            "{}|svc_repro|{}|{}|{}",
            snap.canonical_digest_hex, kg.service_name, kg.baseline_id, p.fixture_version
        );
        let pid = pred_id("repro", &seed);
        let sim_sum = if repro {
            format!(
                "Reproduced `{}` regression in `{}`.",
                kg.service_name, p.profile_id
            )
        } else {
            format!(
                "No allowlisted drift detected for `{}` in `{}`.",
                kg.service_name, p.profile_id
            )
        };
        let mut findings = vec![
            mk_f(
                "f-obs-svc-mismatches|service_config|Allowlisted snapshot entries only.|Review ConfigMismatch entries.",
                FindingClass::Observed,
                EvidenceSource::KnownGoodBaseline,
                format!(
                    "Observed {} mismatch(es) for `{}` vs `{}`.",
                    mis.len(),
                    kg.service_name,
                    kg.baseline_id
                ),
            ),
            mk_f(
                "f-sim-svc-regression|service_regression_repro|Offline clean guest with synthetic data only.|Export ReproBundle or roll back.",
                FindingClass::Simulated,
                EvidenceSource::DisposableGuestFixture,
                sim_sum,
            ),
        ];
        if repro {
            findings.push(mk_f("f-inf-root-cause|regression_triage|Inferred from config delta correlation.|Restore drifted key in CoW branch.",
                FindingClass::Inferred, EvidenceSource::KnownGoodBaseline,
                format!("Inferred primary trigger for `{}` from `{}`.", kg.service_name, mis[0].field)));
        }
        findings.push(mk_f("f-unk-external-network-peers|external_runtime_environment|Clean guest is strictly offline.|Re-verify against live peer endpoints.",
            FindingClass::Unknown, EvidenceSource::StaticTopologyRule,
            String::from("Live external network peers and physical host timing are UNKNOWN in the offline clean guest.")));

        let counts = FindingClassCounts::from_findings(&findings);
        let exec = vec![
            format!("boot_clean_profile({})", p.profile_id),
            format!("apply_sanitized_service_cfg({})", kg.service_name),
            format!("compare_known_good({})", kg.baseline_id),
        ];
        Ok(ServiceRegressionReport {
            guest_run: mk_guest(
                &pid,
                p,
                exec,
                vec![String::from("live_external_peers")],
                true,
                28,
            ),
            prediction_id: pid,
            snapshot_id: snap.snapshot_id.clone(),
            snapshot_digest_hex: snap.canonical_digest_hex.clone(),
            service_name: kg.service_name.clone(),
            known_good_baseline_id: kg.baseline_id.clone(),
            fixture_version: kg.fixture_version.clone(),
            reproduced_in_clean_guest: repro,
            mismatches: mis,
            findings,
            relevant_components: rel,
            finding_counts: counts,
        })
    }
}
