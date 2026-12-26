// SPDX-License-Identifier: Apache-2.0
//! Calibrated 2-layer quantized Q8 MLP (`64 -> 32 -> 8`) and deterministic UTF-8
//! domain feature extractor for on-device RusticOS intent classification.

use crate::quant::{Q8_ACT_SHIFT, integer_softmax_pct, matvec_q8, relu_requantize_i8};

/// Quantized input feature vector dimension.
pub const INPUT_DIM: usize = 64;
/// Quantized hidden layer dimension (`4` neurons per intent domain).
pub const HIDDEN_DIM: usize = 32;
/// Number of first-party OS intent classes.
pub const NUM_INTENTS: usize = 8;
/// Exact multiply-accumulate operations per forward pass (`64*32 + 32*8 = 2,304`).
pub const MACS_PER_INFER: usize = INPUT_DIM * HIDDEN_DIM + HIDDEN_DIM * NUM_INTENTS;
/// Exact trainable parameter count (`W1 + B1 + W2 + B2 = 2,048 + 32 + 256 + 8 = 2,344`).
pub const PARAM_COUNT: usize =
    INPUT_DIM * HIDDEN_DIM + HIDDEN_DIM + HIDDEN_DIM * NUM_INTENTS + NUM_INTENTS;

const MAX_PROMPT_BYTES: usize = 4096;
const MAX_TOKENS: usize = 192;
const SOFTMAX_TEMP_STEP: i64 = 512;

/// First-party RusticOS semantic intents classified by the Q8 MLP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Intent {
    MissionPlan = 0,
    FileInspect = 1,
    SystemDiag = 2,
    SecurityAudit = 3,
    NetworkDiag = 4,
    UiAssist = 5,
    CodeBuild = 6,
    GeneralHelp = 7,
}

impl Intent {
    /// Stable wire identifier used across RBus (`ai.infer`, `ai.plan_mission`) and CLI output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissionPlan => "mission_plan",
            Self::FileInspect => "file_inspect",
            Self::SystemDiag => "system_diag",
            Self::SecurityAudit => "security_audit",
            Self::NetworkDiag => "network_diag",
            Self::UiAssist => "ui_assist",
            Self::CodeBuild => "code_build",
            Self::GeneralHelp => "general_help",
        }
    }

    /// Converts a class index (`0..8`) into an [`Intent`].
    pub const fn from_index(idx: usize) -> Self {
        match idx {
            0 => Self::MissionPlan,
            1 => Self::FileInspect,
            2 => Self::SystemDiag,
            3 => Self::SecurityAudit,
            4 => Self::NetworkDiag,
            5 => Self::UiAssist,
            6 => Self::CodeBuild,
            _ => Self::GeneralHelp,
        }
    }
}

/// Raw result of running the quantized Q8 2-layer MLP forward pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardOutput {
    pub intent: Intent,
    pub confidence_pct: u8,
    pub logits: [i32; NUM_INTENTS],
    pub probs: [u8; NUM_INTENTS],
    pub macs: usize,
}

/// Calibrated layer-1 Q8 weight matrix (`32 x 64 = 2,048` weights).
pub static WEIGHTS_W1: [i8; HIDDEN_DIM * INPUT_DIM] = build_w1();
/// Calibrated layer-1 bias vector (`32` biases).
pub static BIAS_B1: [i32; HIDDEN_DIM] = build_b1();
/// Calibrated layer-2 Q8 weight matrix (`8 x 32 = 256` weights).
pub static WEIGHTS_W2: [i8; NUM_INTENTS * HIDDEN_DIM] = build_w2();
/// Calibrated layer-2 bias vector (`8` biases).
pub static BIAS_B2: [i32; NUM_INTENTS] = build_b2();

const fn build_w1() -> [i8; HIDDEN_DIM * INPUT_DIM] {
    let mut w = [0i8; HIDDEN_DIM * INPUT_DIM];
    let mut intent = 0usize;
    while intent < NUM_INTENTS {
        let base_col = intent * 6;
        let h0 = intent * 4;
        let h1 = h0 + 1;
        let h2 = h0 + 2;
        let h3 = h0 + 3;

        // Lateral inhibition across competing intent buckets keeps single-domain prompts crisp.
        let mut col = 0usize;
        while col < 48 {
            let owner = col / 6;
            if owner != intent {
                w[h0 * INPUT_DIM + col] = -14;
                w[h1 * INPUT_DIM + col] = -12;
                w[h2 * INPUT_DIM + col] = -8;
            }
            col += 1;
        }

        // Neuron 0: primary core concepts (dims 0..3 of this intent).
        w[h0 * INPUT_DIM + base_col] = 118;
        w[h0 * INPUT_DIM + base_col + 1] = 112;
        w[h0 * INPUT_DIM + base_col + 2] = 104;
        w[h0 * INPUT_DIM + base_col + 3] = 28;

        // Neuron 1: secondary concepts (dims 3..6 of this intent).
        w[h1 * INPUT_DIM + base_col + 2] = 24;
        w[h1 * INPUT_DIM + base_col + 3] = 114;
        w[h1 * INPUT_DIM + base_col + 4] = 108;
        w[h1 * INPUT_DIM + base_col + 5] = 102;

        // Neuron 2: broad intent aggregator across all 6 domain feature buckets.
        let mut k = 0usize;
        while k < 6 {
            w[h2 * INPUT_DIM + base_col + k] = 74;
            k += 1;
        }

        // Neuron 3: domain-specific structural + hashed lexical projection.
        w[h3 * INPUT_DIM + base_col] = 64;
        w[h3 * INPUT_DIM + base_col + 3] = 64;
        w[h3 * INPUT_DIM + 48 + (intent * 2) % 14] = 18;
        w[h3 * INPUT_DIM + 48 + (intent * 2 + 1) % 14] = 14;

        intent += 1;
    }

    // Structural cues (dim 62 = prompt length cue, dim 63 = path/code/url syntax cue).
    w[3 * INPUT_DIM + 63] = 20; // MissionPlan: workspace path cue
    w[7 * INPUT_DIM + 63] = 26; // FileInspect: filesystem path cue
    w[27 * INPUT_DIM + 63] = 22; // CodeBuild: source/elf suffix cue
    w[31 * INPUT_DIM + 62] = 10; // GeneralHelp: gentle length prior
    w
}

const fn build_b1() -> [i32; HIDDEN_DIM] {
    let mut b = [0i32; HIDDEN_DIM];
    // Slight negative noise gate on hashed disambiguation neurons so pure noise stays quiet.
    let mut i = 0usize;
    while i < NUM_INTENTS {
        b[i * 4 + 3] = -256;
        i += 1;
    }
    b
}

const fn build_w2() -> [i8; NUM_INTENTS * HIDDEN_DIM] {
    let mut w = [0i8; NUM_INTENTS * HIDDEN_DIM];
    let mut out = 0usize;
    while out < NUM_INTENTS {
        let mut h = 0usize;
        while h < HIDDEN_DIM {
            let owner = h / 4;
            let slot = h % 4;
            w[out * HIDDEN_DIM + h] = if owner == out {
                match slot {
                    0 => 112,
                    1 => 106,
                    2 => 88,
                    _ => 72,
                }
            } else {
                -14
            };
            h += 1;
        }
        out += 1;
    }
    w
}

const fn build_b2() -> [i32; NUM_INTENTS] {
    // Gentle prior on GeneralHelp (index 7) so empty/unmatched prompts route safely to help.
    [0, 0, 0, 0, 0, 0, 0, 960]
}

fn add_sat(slot: &mut i8, delta: i8) {
    *slot = slot.saturating_add(delta).max(0);
}

fn fnv1a_lower(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    let mut i = 0;
    while i < bytes.len() {
        h ^= u32::from(bytes[i]);
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    h
}

/// Maps a lowercase ASCII token into `(feature_index, weight)` if it matches a known OS concept.
fn domain_feature(tok: &str) -> Option<(usize, i8)> {
    let hit = match tok {
        // 0: MissionPlan (dims 0..6)
        "mission" | "missions" | "goal" | "plan" | "planning" => (0, 88),
        "cow" | "snapshot" | "snapshots" | "snap" | "rollback" | "checkpoint" => (1, 86),
        "branch" | "branches" | "merge" | "stage" | "staged" | "diff" => (2, 84),
        "refactor" | "migrate" | "rewrite" | "patch" | "edit" | "edits" | "update" => (3, 76),
        "workflow" | "workflows" | "automate" | "automation" | "pipeline" | "steps" => (4, 82),
        "workspace" | "transactional" | "batch" | "guard" => (5, 72),

        // 1: FileInspect (dims 6..12)
        "file" | "files" | "folder" | "folders" | "directory" | "directories" | "dir" | "path" => {
            (6, 86)
        }
        "work" | "etc" | "var" | "tmp" | "home" | "vfs" | "rusticfs" | "disk" => (7, 80),
        "read" | "cat" | "open" | "view" | "contents" | "inspect" => (8, 78),
        "list" | "ls" | "tree" | "stat" | "find" | "locate" => (9, 80),
        "search" | "grep" | "index" | "query" | "notes" | "document" | "documents" => (10, 82),
        "tar" | "archive" | "symlink" | "mkdir" | "rename" | "unlink" => (11, 80),

        // 2: SystemDiag (dims 12..18)
        "telemetry" | "diag" | "diagnostics" | "uptime" | "health" | "sys" | "system" => (12, 86),
        "cpu" | "ram" | "memory" | "mem" | "heap" | "frame" | "frames" | "top" | "ps"
        | "process" | "processes" => (13, 88),
        "power" | "acpi" | "battery" | "thermal" | "temp" | "temperature" | "sleep" | "hwp" => {
            (14, 88)
        }
        "tpm" | "pcr" | "hardware" | "hw" | "hwdiag" | "pci" | "nvme" | "ahci" | "usb" => (15, 86),
        "driver" | "drivers" | "kernel" | "irq" | "apic" | "smp" | "rtc" | "audio" | "sound"
        | "mic" => (16, 84),
        "gpu" | "virgl" | "3d" | "virtio" | "framebuffer" | "blk" | "snd" | "rng" => (17, 82),

        // 3: SecurityAudit (dims 18..24)
        "grant" | "grants" | "capability" | "capabilities" | "permission" | "permissions"
        | "revoke" | "scope" | "adr" => (18, 90),
        "audit" | "audits" | "auditlog" | "logs" | "log" | "compliance" | "trail" => (19, 86),
        "vault" | "encrypt" | "encrypted" | "encryption" | "chacha" | "keyring" | "secret"
        | "secrets" | "password" | "passwd" | "seal" => (20, 90),
        "sandbox" | "isolation" | "policy" | "firewall" | "egress" | "deny" | "approve"
        | "approval" | "approvals" => (21, 86),
        "security" | "secure" | "auth" | "login" | "session" | "sudo" | "admin" | "user"
        | "users" | "lock" | "unlock" => (22, 84),
        "sign" | "signed" | "signature" | "ed25519" | "verify" | "trust" | "cert"
        | "certificate" => (23, 82),

        // 4: NetworkDiag (dims 24..30)
        "wifi" | "wlan" | "ssid" | "wireless" | "rssi" | "wpa" => (24, 92),
        "bluetooth" | "bt" | "ble" | "hci" | "pair" | "pairing" => (25, 92),
        "dns" | "doh" | "resolve" | "resolver" | "domain" | "hostname" | "aaaa" => (26, 90),
        "tls" | "https" | "http" | "http2" | "h2" | "ssl" | "websocket" | "ws" | "url" => (27, 88),
        "dhcp" | "ip" | "ipv4" | "ipv6" | "ping" | "ping6" | "gateway" | "subnet" | "nic" => {
            (28, 88)
        }
        "network" | "net" | "internet" | "tcp" | "udp" | "socket" | "ntp" | "vsock" => (29, 86),

        // 5: UiAssist (dims 30..36)
        "window" | "windows" | "desktop" | "compositor" | "ui" | "gui" | "dock" | "taskbar" => {
            (30, 88)
        }
        "accessibility" | "a11y" | "wcag" | "contrast" | "highcontrast" => (31, 92),
        "screen" | "reader" | "screenreader" | "announce" | "focus" | "magnifier" | "zoom" => {
            (32, 88)
        }
        "hidpi" | "dpi" | "scale" | "scaling" | "resolution" | "display" | "monitor"
        | "monitors" => (33, 90),
        "theme" | "dark" | "light" | "keymap" | "keyboard" | "mouse" | "cursor" | "clipboard"
        | "screenshot" => (34, 84),
        "browser" | "canvas" | "css" | "layout" | "settings" | "sysmon" | "demo3d" | "font" => {
            (35, 80)
        }

        // 6: CodeBuild (dims 36..42)
        "compile" | "compiler" | "build" | "rcc" | "cc" | "clang" | "gcc" | "codegen" => (36, 92),
        "c" | "rust" | "rustc" | "cargo" | "std" | "nostd" | "crate" | "code" | "source" => {
            (37, 86)
        }
        "wasm" | "webassembly" | "wasi" | "quickjs" | "js" | "script" | "scripts" => (38, 88),
        "elf" | "elf64" | "binary" | "executable" | "pie" | "symbol" | "symbols" => (39, 88),
        "linux" | "linuxrun" | "syscall" | "syscalls" | "abi" | "posix" | "libc" | "musl" => {
            (40, 88)
        }
        "linker" | "dynamic" | "ld" | "so" | "dlopen" | "dlsym" | "library" | "shared" => (41, 88),

        // 7: GeneralHelp (dims 42..48)
        "hello" | "hi" | "hey" | "greetings" | "welcome" | "thanks" | "thank" => (42, 84),
        "help" | "usage" | "guide" | "tutorial" | "manual" | "docs" => (43, 82),
        "rusticos" | "os" | "about" | "version" | "overview" | "who" => (44, 72),
        "command" | "commands" | "shell" | "cli" | "tips" => (45, 70),
        "ai" | "copilot" | "assistant" | "local" | "model" | "quantized" | "q8" | "offline" => {
            (46, 68)
        }
        "what" | "how" | "explain" | "describe" | "please" | "start" | "summary" => (47, 32),

        _ => return None,
    };
    Some(hit)
}

fn ingest_text(text: &str, scale_div: i8, features: &mut [i8; INPUT_DIM]) {
    let bytes = text.as_bytes();
    let limit = bytes.len().min(MAX_PROMPT_BYTES);
    let mut token_buf = [0u8; 32];
    let mut token_len = 0usize;
    let mut tokens_seen = 0usize;
    let mut prev_hash: u32 = 0;

    let mut i = 0usize;
    while i <= limit && tokens_seen < MAX_TOKENS {
        let b = if i < limit { bytes[i] } else { b' ' };
        let is_word = b.is_ascii_alphanumeric() || b == b'_';
        if is_word {
            if token_len < token_buf.len() {
                token_buf[token_len] = b.to_ascii_lowercase();
                token_len += 1;
            }
        } else {
            if b == b'/' || b == b'.' {
                add_sat(&mut features[63], 24 / scale_div);
            }
            if token_len > 0 {
                if let Ok(tok) = core::str::from_utf8(&token_buf[..token_len]) {
                    if let Some((dim, weight)) = domain_feature(tok) {
                        add_sat(&mut features[dim], weight / scale_div);
                    }
                    let h = fnv1a_lower(&token_buf[..token_len]);
                    let bucket = 48 + (h as usize % 14);
                    add_sat(&mut features[bucket], 22 / scale_div);
                    if prev_hash != 0 {
                        let bi = prev_hash.rotate_left(5) ^ h;
                        let bi_bucket = 48 + (bi as usize % 14);
                        add_sat(&mut features[bi_bucket], 12 / scale_div);
                    }
                    prev_hash = h;
                }
                token_len = 0;
                tokens_seen += 1;
            }
        }
        i += 1;
    }

    if tokens_seen > 0 {
        let len_act = (tokens_seen.min(24) * 4) as i8;
        add_sat(&mut features[62], len_act / scale_div);
    }
}

/// Extracts a deterministic 64-dim quantized Q8 feature vector from `prompt` and optional `context`.
pub fn extract_features(prompt: &str, context: Option<&str>) -> [i8; INPUT_DIM] {
    let mut features = [0i8; INPUT_DIM];
    ingest_text(prompt, 1, &mut features);
    if let Some(ctx) = context
        && !ctx.trim().is_empty()
    {
        ingest_text(ctx, 3, &mut features);
    }
    features
}

/// Runs the real 2-layer quantized Q8 MLP (`64 -> 32 -> 8`) forward pass on `input`.
pub fn forward_q8(input: &[i8; INPUT_DIM]) -> ForwardOutput {
    let mut hidden_acc = [0i32; HIDDEN_DIM];
    let mut hidden_q8 = [0i8; HIDDEN_DIM];
    let mut logits = [0i32; NUM_INTENTS];
    let mut probs = [0u8; NUM_INTENTS];

    let macs1 = matvec_q8(
        &WEIGHTS_W1,
        &BIAS_B1,
        input,
        &mut hidden_acc,
        INPUT_DIM,
        HIDDEN_DIM,
    );
    relu_requantize_i8(&hidden_acc, &mut hidden_q8, Q8_ACT_SHIFT);
    let macs2 = matvec_q8(
        &WEIGHTS_W2,
        &BIAS_B2,
        &hidden_q8,
        &mut logits,
        HIDDEN_DIM,
        NUM_INTENTS,
    );

    let (best_idx, confidence_pct) = integer_softmax_pct(&logits, SOFTMAX_TEMP_STEP, &mut probs);
    ForwardOutput {
        intent: Intent::from_index(best_idx),
        confidence_pct,
        logits,
        probs,
        macs: macs1 + macs2,
    }
}
