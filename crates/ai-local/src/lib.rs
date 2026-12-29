// SPDX-License-Identifier: Apache-2.0
//! On-device `#![no_std]` `#![forbid(unsafe_code)]` quantized Q8 (`i8`/`i32`) local AI
//! inference engine for RusticOS v4.0 (`M85`).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod engine;
pub mod model;
pub mod packs;
pub mod quant;

pub use engine::{
    ENGINE_NAME, LocalAiInference, LocalAiModelInfo, LocalMissionPlan, QUANT_FORMAT, infer,
    model_info, plan_mission,
};
pub use model::{
    BIAS_B1, BIAS_B2, ForwardOutput, HIDDEN_DIM, INPUT_DIM, Intent, MACS_PER_INFER, NUM_INTENTS,
    PARAM_COUNT, WEIGHTS_W1, WEIGHTS_W2, extract_features, forward_q8,
};
pub use packs::{
    AcceleratorRequirements, CacheCleanupReport, DeterministicActionKind,
    DeterministicActionOutput, ExecutionProfile, InstalledPackRecord, LocalPackRunner,
    OFFLINE_PACKS_SCHEMA_V1, OfflinePackStore, PackCapability, PackDependency, PackError,
    PackInstallSource, PackManifest, PackProvenance, PackTaskOutput, PackVersion, PreflightReport,
    QualityMeasurement, RemovalReport, RollbackReport, RuntimeVersion, SelfTestReport,
    StagedTransferProgress, StagingId, StorageAccounting, StoreConfig,
};
pub use quant::{Q8_ACT_SHIFT, dot_i8, integer_softmax_pct, matvec_q8, relu_requantize_i8};

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    #[test]
    fn model_info_reports_exact_q8_dimensions_and_parameter_counts() {
        let info = model_info();
        assert_eq!(info.engine, "rustic-ai-local-q8");
        assert_eq!(info.quant_format, "Q8_0");
        assert_eq!(info.input_dim, 64);
        assert_eq!(info.hidden_dim, 32);
        assert_eq!(info.intents, 8);
        assert_eq!(info.macs_per_infer, 2_304);
        assert_eq!(info.params, 2_344);
        assert!(info.offline);
        assert_eq!(WEIGHTS_W1.len(), 2_048);
        assert_eq!(BIAS_B1.len(), 32);
        assert_eq!(WEIGHTS_W2.len(), 256);
        assert_eq!(BIAS_B2.len(), 8);
    }

    #[test]
    fn classifies_all_eight_rusticos_intent_domains_accurately() {
        let cases = [
            (
                "Create a CoW mission snapshot and refactor workspace branch",
                Intent::MissionPlan,
                Some("mission.create"),
            ),
            (
                "List files in /work folder and read welcome notes",
                Intent::FileInspect,
                Some("vfs.list"),
            ),
            (
                "Show live CPU RAM memory telemetry and ACPI hardware drivers",
                Intent::SystemDiag,
                Some("sys.telemetry"),
            ),
            (
                "Check ADR capability grants audit log and encrypted vault sandbox firewall",
                Intent::SecurityAudit,
                Some("audit.tail"),
            ),
            (
                "Diagnose wifi bluetooth dhcp ip network status",
                Intent::NetworkDiag,
                Some("net.wifi_status"),
            ),
            (
                "Enable high contrast accessibility screen reader and HiDPI monitor scale",
                Intent::UiAssist,
                Some("ui.a11y_status"),
            ),
            (
                "Compile C source with rcc to ELF or run wasm and dynamic linker",
                Intent::CodeBuild,
                Some("vfs.list"),
            ),
            (
                "Hello! Please help me get started with RusticOS commands",
                Intent::GeneralHelp,
                None,
            ),
        ];

        for (prompt, expected_intent, expected_tool) in cases {
            let res = infer(prompt, None);
            assert_eq!(
                res.intent, expected_intent,
                "prompt={prompt:?} got {:?} ({}%)",
                res.intent, res.confidence_pct
            );
            assert!(
                res.confidence_pct >= 65 && res.confidence_pct <= 100,
                "low confidence {}% for {prompt:?}",
                res.confidence_pct
            );
            assert_eq!(res.suggested_tool.as_deref(), expected_tool);
            assert_eq!(res.macs, MACS_PER_INFER);
            assert_eq!(res.quant_format, "Q8_0");
            assert!(res.offline);
            assert!(res.tokens_generated > 0);
            assert!(!res.reply.is_empty());
        }
    }

    #[test]
    fn mission_plan_generates_structured_cow_steps() {
        let plan = plan_mission("Refactor /work/app.c and verify diff", "/work");
        assert_eq!(plan.scope, "/work");
        assert_eq!(plan.macs, MACS_PER_INFER);
        assert!(plan.steps.len() >= 4);
        assert!(plan.summary.contains("Offline Q8 CoW plan"));
        assert!(plan.steps[0].contains("/work"));
        assert!(plan.steps.last().unwrap().contains("mission.merge"));

        // Empty scope defaults safely to /work.
        let def_scope = plan_mission("Check telemetry health", "   ");
        assert_eq!(def_scope.scope, "/work");
        assert_eq!(def_scope.intent, Intent::SystemDiag);
    }

    #[test]
    fn handles_empty_huge_and_non_ascii_prompts_safely() {
        let empty = infer("", None);
        assert_eq!(empty.intent, Intent::GeneralHelp);
        assert_eq!(empty.macs, MACS_PER_INFER);
        assert!(!empty.reply.is_empty());

        let mut huge = String::new();
        for _ in 0..4096 {
            huge.push_str("wifi tls dns ");
        }
        let huge_res = infer(&huge, Some("extra context /work"));
        assert_eq!(huge_res.intent, Intent::NetworkDiag);
        assert_eq!(huge_res.macs, MACS_PER_INFER);
        assert!(huge_res.confidence_pct <= 100);

        let non_ascii = infer("🚀 こんにちは café — check 🔒 vault grants!", None);
        assert_eq!(non_ascii.intent, Intent::SecurityAudit);
        assert_eq!(non_ascii.macs, MACS_PER_INFER);
        assert!(non_ascii.confidence_pct <= 100);
    }
}
