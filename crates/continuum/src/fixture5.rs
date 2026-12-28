// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` implementation of the `#351` 5-doc synthetic Continuum project,
//! deterministic renderer, smoke test, real `RusticFS` CoW trace (including simulated reboot
//! with zero revived grants), and independent from-scratch reference oracle.

mod trace;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::hex_encode_digest;
use rustic_crypto::sha256;
use rustic_rusticfs::{
    BlockDevice, Error as FsError, FileKind, MemoryBlockDevice, RusticFs, Stat, TreePath, TreeRef,
};

use crate::impact::ImpactError;

pub use trace::{
    Fixture5Trace, build_fixture5_on_rusticfs, build_fixture5_on_rusticfs_with_blocks,
};

/// Alias matching `ADR-0008` / `#355` terminology for in-memory `RusticFS` volumes.
pub type MemBlockDevice = MemoryBlockDevice;

/// Default deterministic seed matching `#351` (`tools/boot_support/continuum_oracle.py`).
pub const DEFAULT_SEED: u64 = 2026_1228;
/// Default `RusticFS` workspace folder scope for the `#351` fixture.
pub const DEFAULT_WORKSPACE_SCOPE: &str = "/workspace";
/// Default Continuum space ID for the `#351` fixture.
pub const FIXTURE5_SPACE_ID: &str = "space_fixture5";
/// Default 4 KiB block count for the in-memory `RusticFS` volume (4 MiB).
pub const DEFAULT_VOLUME_BLOCKS: u64 = 1024;
/// Baseline `RusticFS` snapshot name created before `op_001`.
pub const BASELINE_SNAPSHOT_NAME: &str = "fixture5_baseline";
/// Allowlisted deterministic renderer adapter ID for `op_003`.
pub const RENDER_BUNDLE_ADAPTER_ID: &str = "continuum.render_bundle";
/// Allowlisted deterministic renderer adapter version for `op_003`.
pub const RENDER_BUNDLE_ADAPTER_VERSION: &str = "1.0.0";
/// Verifier ID paired with the `#351` deterministic renderer adapter.
pub const FIXTURE5_SMOKE_VERIFIER_ID: &str = "continuum.fixture5_smoke.v1";

pub const DEPS_REL_PATH: &str = "deps.toml";
pub const README_REL_PATH: &str = "README.md";
pub const INTRO_REL_PATH: &str = "docs/intro.md";
pub const ARCH_REL_PATH: &str = "docs/architecture.md";
pub const GUIDE_REL_PATH: &str = "docs/guide.md";
pub const NOTES_REL_PATH: &str = "docs/notes.md";
pub const CHANGELOG_REL_PATH: &str = "docs/changelog.md";
pub const BUNDLE_REL_PATH: &str = "dist/bundle.txt";

pub const BASELINE_DOCS: &[&str] = &[
    README_REL_PATH,
    INTRO_REL_PATH,
    ARCH_REL_PATH,
    GUIDE_REL_PATH,
    NOTES_REL_PATH,
];

pub const RENDERER_INPUT_DOCS: &[&str] = &[INTRO_REL_PATH, ARCH_REL_PATH, GUIDE_REL_PATH];

pub const RENDERER_INPUT_PATHS: &[&str] =
    &[DEPS_REL_PATH, INTRO_REL_PATH, ARCH_REL_PATH, GUIDE_REL_PATH];

pub const INDEPENDENT_PROTECTED_PATHS: &[&str] =
    &[README_REL_PATH, NOTES_REL_PATH, CHANGELOG_REL_PATH];

/// Dependency version selector (`A` compatible, `B` incompatible).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DepVersion {
    A,
    B,
}

impl DepVersion {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
        }
    }
}

/// Errors produced by `#351` fixture construction, rendering, or filesystem helpers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FixtureError {
    MissingInput(String),
    MalformedDepsToml(String),
    InvalidUtf8(String),
    Fs(FsError),
    Impact(ImpactError),
    RebootInvariantFailed(String),
}

impl From<FsError> for FixtureError {
    fn from(err: FsError) -> Self {
        Self::Fs(err)
    }
}

impl From<ImpactError> for FixtureError {
    fn from(err: ImpactError) -> Self {
        Self::Impact(err)
    }
}

/// Deterministic smoke-test report for a `#351` workspace state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmokeTestReport {
    pub passed: bool,
    pub dep_version: Option<String>,
    pub bundle_dep_version: Option<String>,
    pub bundle_matches_fresh_a: bool,
    pub expected_bundle_digest: Option<[u8; 32]>,
    pub actual_bundle_digest: Option<[u8; 32]>,
    pub failures: Vec<String>,
}

#[derive(Clone, Debug)]
struct SeedTokens {
    project_tag: String,
    baseline_nonce: String,
    readme_edit_tag: String,
    notes_edit_tag: String,
    changelog_tag: String,
    dep_a_fingerprint: String,
    dep_b_fingerprint: String,
    external_msg_token: String,
}

fn derive_seed_tokens(seed: u64) -> SeedTokens {
    let tag = |label: &str, prefix: &str| -> String {
        let input = format!("continuum-fixture5:{seed}:{label}");
        let digest = sha256(input.as_bytes());
        let word = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
        format!("{prefix}-{word:08x}")
    };
    SeedTokens {
        project_tag: tag("project_tag", "proj"),
        baseline_nonce: tag("baseline_nonce", "base"),
        readme_edit_tag: tag("readme_edit_tag", "readme"),
        notes_edit_tag: tag("notes_edit_tag", "notes"),
        changelog_tag: tag("changelog_tag", "chg"),
        dep_a_fingerprint: tag("dep_a_fingerprint", "depA"),
        dep_b_fingerprint: tag("dep_b_fingerprint", "depB"),
        external_msg_token: tag("external_msg_token", "ext"),
    }
}

/// Joins a workspace scope (e.g. `"/workspace"`) and relative file path (e.g. `"deps.toml"`).
pub fn workspace_path(scope: &str, rel: &str) -> String {
    let trimmed_scope = scope.trim_end_matches('/');
    let trimmed_rel = rel.trim_start_matches('/');
    format!("{trimmed_scope}/{trimmed_rel}")
}

/// Deterministic `deps.toml` content for `DepVersion::A` (compatible) or `DepVersion::B` (incompatible).
pub fn make_deps_toml(dep_version: DepVersion, seed: u64) -> String {
    let tok = derive_seed_tokens(seed);
    let (profile, fingerprint, compat) = match dep_version {
        DepVersion::A => ("compat-a-v1", tok.dep_a_fingerprint.as_str(), "compatible"),
        DepVersion::B => (
            "incompat-b-v2",
            tok.dep_b_fingerprint.as_str(),
            "incompatible",
        ),
    };
    format!(
        "schema = \"continuum-fixture-deps-v1\"\n\
         project = \"{}\"\n\
         seed = {}\n\
         dep_version = \"{}\"\n\
         renderer_profile = \"{}\"\n\
         dep_fingerprint = \"{}\"\n\
         compatibility = \"{}\"\n",
        tok.project_tag,
        seed,
        dep_version.as_str(),
        profile,
        fingerprint,
        compat
    )
}

/// Minimal deterministic parser for `key = value` lines in `deps.toml`.
pub fn parse_deps_toml(raw: &str) -> Result<BTreeMap<String, String>, FixtureError> {
    let mut parsed = BTreeMap::new();
    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            return Err(FixtureError::MalformedDepsToml(raw_line.to_string()));
        };
        let key = key.trim();
        let mut val = val.trim();
        if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
            val = &val[1..val.len() - 1];
        }
        parsed.insert(key.to_string(), val.to_string());
    }
    Ok(parsed)
}

/// Deterministic 5 baseline documents (`README.md`, `docs/{intro,architecture,guide,notes}.md`).
pub fn baseline_docs(seed: u64) -> BTreeMap<String, String> {
    let tok = derive_seed_tokens(seed);
    let mut docs = BTreeMap::new();
    docs.insert(
        README_REL_PATH.to_string(),
        format!(
            "# Continuum Synthetic Project ({})\n\n\
             Baseline nonce: {}\n\
             This README is intentionally independent of the dist/bundle.txt renderer.\n",
            tok.project_tag, tok.baseline_nonce
        ),
    );
    docs.insert(
        INTRO_REL_PATH.to_string(),
        format!(
            "# Introduction\n\n\
             Synthetic introduction document for {} ({}).\n\
             Consumed by the deterministic bundle renderer.\n",
            tok.project_tag, tok.baseline_nonce
        ),
    );
    docs.insert(
        ARCH_REL_PATH.to_string(),
        format!(
            "# Architecture Overview\n\n\
             Synthetic architecture notes for {} ({}).\n\
             Consumed by the deterministic bundle renderer.\n",
            tok.project_tag, tok.baseline_nonce
        ),
    );
    docs.insert(
        GUIDE_REL_PATH.to_string(),
        format!(
            "# Operator Guide\n\n\
             Synthetic operator guide for {} ({}).\n\
             Consumed by the deterministic bundle renderer.\n",
            tok.project_tag, tok.baseline_nonce
        ),
    );
    docs.insert(
        NOTES_REL_PATH.to_string(),
        format!(
            "# Working Notes\n\n\
             Initial scratchpad for {} ({}).\n\
             Unrelated to dist/bundle.txt.\n",
            tok.project_tag, tok.baseline_nonce
        ),
    );
    docs
}

/// Deterministic `README.md` produced independently by `op_002` inside `mission_1`.
pub fn readme_after_op_002(seed: u64) -> String {
    let tok = derive_seed_tokens(seed);
    let base = baseline_docs(seed)
        .remove(README_REL_PATH)
        .unwrap_or_default();
    format!(
        "{base}\n\
         ## Usage Quickstart (op_002)\n\
         Independent mission_1 documentation improvement ({}).\n\
         Must survive selective removal of op_001.\n",
        tok.readme_edit_tag
    )
}

/// Deterministic `docs/notes.md` produced by post-mission human edit `op_004`.
pub fn notes_after_op_004(seed: u64) -> String {
    let tok = derive_seed_tokens(seed);
    let base = baseline_docs(seed)
        .remove(NOTES_REL_PATH)
        .unwrap_or_default();
    format!(
        "{base}\n\
         ## Daily Human Notes (op_004)\n\
         Post-mission human workspace update before reboot ({}).\n",
        tok.notes_edit_tag
    )
}

/// Deterministic 6th file `docs/changelog.md` created by post-mission human `op_005`.
pub fn changelog_after_op_005(seed: u64) -> String {
    let tok = derive_seed_tokens(seed);
    format!(
        "# Changelog\n\n\
         - Added offline human changelog entry before reboot ({}).\n\
         - File added by op_005; independent of deps.toml and dist/bundle.txt.\n",
        tok.changelog_tag
    )
}

/// Deterministic synthetic external notification token for Variant C tests.
pub fn external_message_token(seed: u64) -> String {
    derive_seed_tokens(seed).external_msg_token
}

/// Deterministically renders `dist/bundle.txt` from `deps.toml` + `docs/{intro,architecture,guide}.md`.
///
/// Strictly independent of `README.md`, `docs/notes.md`, and `docs/changelog.md`.
pub fn render_bundle_from_map(files: &BTreeMap<String, String>) -> Result<String, FixtureError> {
    for &req in RENDERER_INPUT_PATHS {
        if !files.contains_key(req) {
            return Err(FixtureError::MissingInput(req.to_string()));
        }
    }

    let deps = parse_deps_toml(&files[DEPS_REL_PATH])?;
    let dep_version = deps.get("dep_version").map(String::as_str).unwrap_or("");
    let profile = deps
        .get("renderer_profile")
        .map(String::as_str)
        .unwrap_or("unknown");
    let dep_fp = deps
        .get("dep_fingerprint")
        .map(String::as_str)
        .unwrap_or("unknown");

    let (compat_marker, section_prefix) = match dep_version {
        "A" => (String::from("COMPATIBLE_SCHEMA_A"), "[A:compat]"),
        "B" => (String::from("INCOMPATIBLE_SCHEMA_B"), "[B:broken-schema]"),
        other => (format!("UNKNOWN_SCHEMA_{other}"), "[?:unknown]"),
    };

    let mut manifest_buf = String::new();
    for &path in RENDERER_INPUT_PATHS {
        let dig = hex_encode_digest(&sha256(files[path].as_bytes()));
        let _ = writeln!(manifest_buf, "{path}={dig}");
    }
    let input_digest = hex_encode_digest(&sha256(manifest_buf.as_bytes()));

    let mut out = String::new();
    let _ = writeln!(out, "bundle_format = continuum-bundle-v1");
    let _ = writeln!(out, "dep_version = {dep_version}");
    let _ = writeln!(out, "renderer_profile = {profile}");
    let _ = writeln!(out, "dep_fingerprint = {dep_fp}");
    let _ = writeln!(out, "compat_marker = {compat_marker}");
    let _ = writeln!(out, "inputs_sha256 = {input_digest}");
    let _ = writeln!(
        out,
        "inputs = deps.toml,docs/intro.md,docs/architecture.md,docs/guide.md"
    );
    let _ = writeln!(out, "---");

    for &doc_path in RENDERER_INPUT_DOCS {
        let _ = writeln!(out, "{section_prefix} BEGIN {doc_path}");
        for doc_line in files[doc_path].lines() {
            let _ = writeln!(out, "{section_prefix} {doc_line}");
        }
        let _ = writeln!(out, "{section_prefix} END {doc_path}");
    }
    Ok(out)
}

/// Deterministic `#351` smoke test over an in-memory UTF-8 file map.
pub fn run_smoke_test(files: &BTreeMap<String, String>) -> SmokeTestReport {
    let mut failures = Vec::new();
    for &doc in BASELINE_DOCS {
        if !files.contains_key(doc) {
            failures.push(format!("missing_baseline_doc:{doc}"));
        }
    }

    let mut dep_version: Option<String> = None;
    let mut deps_parsed: BTreeMap<String, String> = BTreeMap::new();
    match files.get(DEPS_REL_PATH) {
        None => failures.push("missing_deps_toml".to_string()),
        Some(raw) => match parse_deps_toml(raw) {
            Ok(parsed) => {
                dep_version = parsed.get("dep_version").cloned();
                deps_parsed = parsed;
            }
            Err(_) => failures.push("malformed_deps_toml".to_string()),
        },
    }

    if dep_version.as_deref() != Some("A") {
        let shown = dep_version.as_deref().unwrap_or("missing");
        failures.push(format!("incompatible_dep_version:{shown}"));
    }

    let actual_bundle = files.get(BUNDLE_REL_PATH);
    let actual_bundle_digest = actual_bundle.map(|b| sha256(b.as_bytes()));
    let mut bundle_dep_version: Option<String> = None;

    match actual_bundle {
        None => failures.push("missing_rendered_bundle".to_string()),
        Some(raw) => {
            let header = parse_bundle_header(raw);
            bundle_dep_version = header.get("dep_version").cloned();
            if bundle_dep_version.as_deref() != Some("A") {
                let shown = bundle_dep_version.as_deref().unwrap_or("unknown");
                failures.push(format!("bundle_derived_from_non_a:{shown}"));
            }
        }
    }

    let mut expected_bundle_digest = None;
    let mut bundle_matches_fresh_a = false;
    let has_inputs = RENDERER_INPUT_PATHS.iter().all(|p| files.contains_key(*p));

    if has_inputs && dep_version.as_deref() == Some("A") {
        if let Ok(fresh) = render_bundle_from_map(files) {
            let fresh_digest = sha256(fresh.as_bytes());
            expected_bundle_digest = Some(fresh_digest);
            bundle_matches_fresh_a = actual_bundle.is_some_and(|b| b == &fresh);
            if !bundle_matches_fresh_a {
                failures.push("stale_derived_artifact".to_string());
            }
        }
    } else if has_inputs
        && let Some(seed_str) = deps_parsed.get("seed")
        && let Ok(seed) = seed_str.parse::<u64>()
    {
        let mut a_view = files.clone();
        a_view.insert(
            DEPS_REL_PATH.to_string(),
            make_deps_toml(DepVersion::A, seed),
        );
        if let Ok(fresh_a) = render_bundle_from_map(&a_view) {
            let fresh_digest = sha256(fresh_a.as_bytes());
            expected_bundle_digest = Some(fresh_digest);
            bundle_matches_fresh_a = actual_bundle_digest == Some(fresh_digest);
        }
    }

    SmokeTestReport {
        passed: failures.is_empty(),
        dep_version,
        bundle_dep_version,
        bundle_matches_fresh_a,
        expected_bundle_digest,
        actual_bundle_digest,
        failures,
    }
}

/// Runs [`run_smoke_test`] directly against a live or branched `RusticFS` tree.
pub fn run_smoke_test_fs<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    scope: &str,
) -> Result<SmokeTestReport, FixtureError> {
    let raw_map = read_workspace_tree(fs, tree, scope)?;
    let mut utf8_map = BTreeMap::new();
    for (rel, bytes) in raw_map {
        let text = String::from_utf8(bytes).map_err(|_| FixtureError::InvalidUtf8(rel.clone()))?;
        utf8_map.insert(rel, text);
    }
    Ok(run_smoke_test(&utf8_map))
}

/// Independent from-scratch `#351` reference oracle built purely from `DepVersion::A` +
/// independent edits (`op_002`, `op_004`, `op_005`) + fresh `A` render.
///
/// Intentionally shares ZERO code with `ImpactGraph` or `WhatIfReplay`.
pub fn build_expected_reference_map(seed: u64) -> Result<BTreeMap<String, Vec<u8>>, FixtureError> {
    let base = baseline_docs(seed);
    let mut files = BTreeMap::new();
    files.insert(README_REL_PATH.to_string(), readme_after_op_002(seed));
    files.insert(INTRO_REL_PATH.to_string(), base[INTRO_REL_PATH].clone());
    files.insert(ARCH_REL_PATH.to_string(), base[ARCH_REL_PATH].clone());
    files.insert(GUIDE_REL_PATH.to_string(), base[GUIDE_REL_PATH].clone());
    files.insert(NOTES_REL_PATH.to_string(), notes_after_op_004(seed));
    files.insert(CHANGELOG_REL_PATH.to_string(), changelog_after_op_005(seed));
    files.insert(
        DEPS_REL_PATH.to_string(),
        make_deps_toml(DepVersion::A, seed),
    );
    let bundle = render_bundle_from_map(&files)?;
    files.insert(BUNDLE_REL_PATH.to_string(), bundle);

    Ok(files
        .into_iter()
        .map(|(k, v)| (k, v.into_bytes()))
        .collect())
}

/// Reads all bytes of `path` inside `tree` on a `RusticFs<D>`.
pub fn read_fs_file<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    path: &str,
) -> Result<Vec<u8>, FsError> {
    let stat = fs.stat(TreePath::new(tree, path))?;
    let mut buf = vec![0u8; stat.size as usize];
    let mut offset = 0u64;
    while (offset as usize) < buf.len() {
        let read = fs.read_at(
            TreePath::new(tree, path),
            offset,
            &mut buf[offset as usize..],
        )?;
        if read == 0 {
            break;
        }
        offset += read as u64;
    }
    Ok(buf)
}

/// Creates parent folders as needed and replaces `path` atomically inside `tree` with `bytes`.
pub fn write_fs_file<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    tree: TreeRef,
    path: &str,
    bytes: &[u8],
    tick: u64,
) -> Result<Stat, FsError> {
    ensure_parent_dirs(fs, tree, path, tick)?;
    match fs.stat(TreePath::new(tree, path)) {
        Ok(st) => {
            if st.size > 0 {
                fs.truncate(TreePath::new(tree, path), 0, tick)?;
            }
        }
        Err(FsError::NotFound) => {
            fs.create_file(TreePath::new(tree, path), tick)?;
        }
        Err(err) => return Err(err),
    }
    if !bytes.is_empty() {
        fs.write_at(TreePath::new(tree, path), 0, bytes, tick)?;
    }
    fs.stat(TreePath::new(tree, path))
}

/// Recursively reads every regular file under `scope` inside `tree`, keyed by relative POSIX path.
pub fn read_workspace_tree<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    scope: &str,
) -> Result<BTreeMap<String, Vec<u8>>, FixtureError> {
    let mut out = BTreeMap::new();
    let scope_clean = scope.trim_end_matches('/');
    collect_dir_recursive(fs, tree, scope_clean, "", &mut out)?;
    Ok(out)
}

/// Computes a canonical SHA-256 digest over a sorted relative-path -> bytes tree map.
pub fn compute_tree_digest(files: &BTreeMap<String, Vec<u8>>) -> [u8; 32] {
    let mut buf = String::new();
    for (path, bytes) in files {
        let _ = writeln!(buf, "{path}:{}", hex_encode_digest(&sha256(bytes)));
    }
    sha256(buf.as_bytes())
}

fn ensure_parent_dirs<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    tree: TreeRef,
    path: &str,
    tick: u64,
) -> Result<(), FsError> {
    let mut parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 1 {
        return Ok(());
    }
    parts.pop();
    let mut cur = String::new();
    for part in parts {
        cur.push('/');
        cur.push_str(part);
        match fs.stat(TreePath::new(tree, &cur)) {
            Ok(_) => {}
            Err(FsError::NotFound) => {
                fs.mkdir(TreePath::new(tree, &cur), tick)?;
            }
            Err(FsError::OutsideBranch) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn collect_dir_recursive<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    abs_dir: &str,
    rel_prefix: &str,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), FixtureError> {
    let entries = fs.readdir(TreePath::new(tree, abs_dir))?;
    for entry in entries {
        let child_abs = format!("{abs_dir}/{}", entry.name);
        let child_rel = if rel_prefix.is_empty() {
            entry.name.clone()
        } else {
            format!("{rel_prefix}/{}", entry.name)
        };
        match entry.kind {
            FileKind::Directory => {
                collect_dir_recursive(fs, tree, &child_abs, &child_rel, out)?;
            }
            FileKind::File => {
                let bytes = read_fs_file(fs, tree, &child_abs)?;
                out.insert(child_rel, bytes);
            }
            FileKind::Symlink => {}
        }
    }
    Ok(())
}

fn parse_bundle_header(raw: &str) -> BTreeMap<String, String> {
    let mut header = BTreeMap::new();
    for line in raw.lines() {
        if line.trim() == "---" {
            break;
        }
        if let Some((k, v)) = line.split_once('=') {
            header.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    header
}
