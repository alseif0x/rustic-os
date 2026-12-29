// SPDX-License-Identifier: Apache-2.0
//! Built-in deterministic Notes/Summary tutorial workflow, manual non-AI equivalent plan,
//! and facade-vs-direct SDK overhead measurement helper (`#338`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_rbus::{CallRequest, Value, normalize_workspace_path};

use super::bus::{PersonalApi, PersonalBus};
use super::types::{
    CallerIdentity, Deadline, PERSONAL_API_SCHEMA, PersonalApiError, ScopedHandle, TypedParamMap,
};

/// Input parameters for [`run_workspace_summary_workflow`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceSummaryRequest {
    pub mission_branch: String,
    pub title: String,
    pub source_files: Vec<String>,
    pub output_path: String,
    pub deadline: Option<Deadline>,
}

/// Deterministic per-file summary entry extracted during the tutorial workflow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFileSummary {
    pub path: String,
    pub bytes: usize,
    pub lines: usize,
    pub excerpt: String,
}

/// Explicit non-AI manual CLI equivalent for the workspace summary workflow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManualEquivalentPlan {
    pub steps: Vec<String>,
    pub output_path: String,
    pub requires_ai: bool,
}

/// Structured output returned by [`run_workspace_summary_workflow`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceSummaryReport {
    pub output_path: String,
    pub summary_markdown: String,
    pub files_read: Vec<SourceFileSummary>,
    pub total_bytes_read: usize,
    pub total_lines_read: usize,
    pub write_audit_seq: u64,
    pub caller: CallerIdentity,
    pub manual_equivalent: ManualEquivalentPlan,
}

/// Builds the manual non-AI equivalent CLI steps for a [`WorkspaceSummaryRequest`].
pub fn manual_workspace_summary_plan(req: &WorkspaceSummaryRequest) -> ManualEquivalentPlan {
    let mut sorted_sources = req.source_files.clone();
    sorted_sources.sort();

    let mut steps = Vec::with_capacity(sorted_sources.len() + 3);
    steps.push(format!("mission open --branch {}", req.mission_branch));
    for src in &sorted_sources {
        steps.push(format!("vfs read {src}"));
    }
    steps.push(format!(
        "edit {}  # write deterministic markdown summary inside mission branch",
        req.output_path
    ));
    steps.push(format!(
        "mission diff {} && mission submit {}",
        req.mission_branch, req.mission_branch
    ));

    ManualEquivalentPlan {
        steps,
        output_path: req.output_path.clone(),
        requires_ai: false,
    }
}

/// Renders the exact canonical markdown summary produced identically across Rust native,
/// Shell CLI, C ABI, host Python adapter, and manual human execution.
pub fn format_workspace_summary_markdown(
    title: &str,
    mission_branch: &str,
    entries: &[SourceFileSummary],
) -> String {
    let total_bytes: usize = entries.iter().map(|e| e.bytes).sum();
    let total_lines: usize = entries.iter().map(|e| e.lines).sum();

    let mut out = String::new();
    let _ = writeln!(out, "# {title}");
    let _ = writeln!(out);
    let _ = writeln!(out, "- Schema: `{PERSONAL_API_SCHEMA}`");
    let _ = writeln!(out, "- Mission Branch: `{mission_branch}`");
    let _ = writeln!(out, "- Files Summarized: {}", entries.len());
    let _ = writeln!(out, "- Total Bytes Read: {total_bytes}");
    let _ = writeln!(out, "- Total Lines Read: {total_lines}");
    let _ = writeln!(out);
    let _ = writeln!(out, "## Source Files");
    for (idx, entry) in entries.iter().enumerate() {
        let _ = writeln!(out);
        let _ = writeln!(out, "### {}. `{}`", idx + 1, entry.path);
        let _ = writeln!(out, "- Bytes: {}", entry.bytes);
        let _ = writeln!(out, "- Lines: {}", entry.lines);
        let _ = writeln!(out, "- Excerpt: {}", entry.excerpt);
    }
    out
}

/// Executes the built-in `#338` tutorial workflow:
/// reads selected files via `read_handle`, formats a byte-deterministic markdown summary,
/// and writes it into `request.output_path` inside `branch_handle`'s mission branch.
///
/// Every read and write re-validates live broker grants; if access expires after discovery
/// (or mid-workflow), this function fails closed with zero writes to `output_path`.
pub fn run_workspace_summary_workflow<B: PersonalBus>(
    api: &mut PersonalApi<B>,
    read_handle: &ScopedHandle,
    branch_handle: &ScopedHandle,
    request: &WorkspaceSummaryRequest,
) -> Result<WorkspaceSummaryReport, PersonalApiError> {
    if request.title.trim().is_empty() {
        return Err(PersonalApiError::InvalidParameter {
            field: String::from("title"),
            detail: String::from("summary title must be non-empty"),
        });
    }
    if request.source_files.is_empty() {
        return Err(PersonalApiError::InvalidParameter {
            field: String::from("source_files"),
            detail: String::from("at least one source file is required"),
        });
    }

    let norm_branch = normalize_workspace_path(&request.mission_branch).map_err(|_| {
        PersonalApiError::InvalidParameter {
            field: String::from("mission_branch"),
            detail: String::from("mission_branch must be a canonical absolute path"),
        }
    })?;
    let norm_output = branch_handle.resolve_path(&request.output_path)?;

    let mut canonical_sources = Vec::with_capacity(request.source_files.len());
    for raw in &request.source_files {
        canonical_sources.push(read_handle.resolve_path(raw)?);
    }
    canonical_sources.sort();
    canonical_sources.dedup();

    let mut summaries = Vec::with_capacity(canonical_sources.len());
    for path in &canonical_sources {
        let params = TypedParamMap::new();
        let res = api.invoke_scoped(
            read_handle,
            "vfs",
            "read",
            path,
            params,
            None,
            request.deadline,
        )?;
        let content = extract_file_content(&res.payload)?;
        summaries.push(summarize_source(path, content));
    }

    let summary_markdown =
        format_workspace_summary_markdown(request.title.trim(), &norm_branch, &summaries);
    let total_bytes_read: usize = summaries.iter().map(|s| s.bytes).sum();
    let total_lines_read: usize = summaries.iter().map(|s| s.lines).sum();

    let mut write_params = TypedParamMap::new();
    write_params.insert_str("content", summary_markdown.clone())?;
    let write_res = api.invoke_scoped(
        branch_handle,
        "vfs",
        "write",
        &norm_output,
        write_params,
        None,
        request.deadline,
    )?;

    let mut canonical_req = request.clone();
    canonical_req.mission_branch = norm_branch;
    canonical_req.source_files = canonical_sources;
    canonical_req.output_path = norm_output.clone();

    Ok(WorkspaceSummaryReport {
        output_path: norm_output,
        summary_markdown,
        files_read: summaries,
        total_bytes_read,
        total_lines_read,
        write_audit_seq: write_res.audit_seq,
        caller: api.caller().clone(),
        manual_equivalent: manual_workspace_summary_plan(&canonical_req),
    })
}

fn extract_file_content(payload: &Value) -> Result<&str, PersonalApiError> {
    if let Some(s) = payload.as_str() {
        return Ok(s);
    }
    if let Some(s) = payload.get("content").and_then(Value::as_str) {
        return Ok(s);
    }
    Err(PersonalApiError::SchemaUnsupported {
        service: String::from("vfs"),
        action: String::from("read"),
        hint: String::from("vfs.read payload missing UTF-8 'content' string field."),
    })
}

fn summarize_source(path: &str, content: &str) -> SourceFileSummary {
    let normalized = content.replace("\r\n", "\n");
    let lines = if normalized.is_empty() {
        0
    } else {
        normalized.lines().count()
    };
    let excerpt = normalized
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("(empty)")
        .to_string();
    SourceFileSummary {
        path: String::from(path),
        bytes: content.len(),
        lines,
        excerpt,
    }
}

/// Deterministic comparison of [`PersonalApi`] facade encoding/dispatch overhead against
/// direct raw [`CallRequest`] calls over the same [`PersonalBus`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FacadeOverheadReport {
    pub iterations: u32,
    pub facade_encoded_bytes: usize,
    pub direct_encoded_bytes: usize,
    pub extra_wire_bytes_per_call: isize,
    pub facade_ticks: u64,
    pub direct_ticks: u64,
    pub validation_checks_per_call: u32,
}

/// Measures `PersonalApi::invoke_scoped` against direct `CallRequest` dispatch over `iterations`.
pub fn measure_facade_overhead<B: PersonalBus>(
    api: &mut PersonalApi<B>,
    read_handle: &ScopedHandle,
    sample_path: &str,
    iterations: u32,
) -> Result<FacadeOverheadReport, PersonalApiError> {
    if iterations == 0 {
        return Err(PersonalApiError::InvalidParameter {
            field: String::from("iterations"),
            detail: String::from("iterations must be >= 1"),
        });
    }
    let canonical = read_handle.resolve_path(sample_path)?;

    let facade_start = api.bus().now_tick();
    let mut facade_encoded_bytes = 0usize;
    for _ in 0..iterations {
        let mut params = TypedParamMap::new();
        params.insert_str("path", canonical.clone())?;
        let req_preview = CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: canonical.clone(),
            args: vec![(String::from("path"), Value::Str(canonical.clone()))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        facade_encoded_bytes += req_preview
            .encode()
            .map_err(PersonalApiError::Transport)?
            .len();
        let _ = api.invoke_scoped(read_handle, "vfs", "read", &canonical, params, None, None)?;
    }
    let facade_ticks = api.bus().now_tick().saturating_sub(facade_start);

    let direct_start = api.bus().now_tick();
    let mut direct_encoded_bytes = 0usize;
    for _ in 0..iterations {
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: canonical.clone(),
            args: vec![(String::from("path"), Value::Str(canonical.clone()))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        direct_encoded_bytes += req.encode().map_err(PersonalApiError::Transport)?.len();
        let resp = api
            .bus_mut()
            .call_action(&req)
            .map_err(PersonalApiError::Transport)?;
        if let Err(err) = resp.status {
            return Err(PersonalApiError::from_rbus(err, "vfs", "read", &canonical));
        }
    }
    let direct_ticks = api.bus().now_tick().saturating_sub(direct_start);

    let extra_total = (facade_encoded_bytes as isize) - (direct_encoded_bytes as isize);
    Ok(FacadeOverheadReport {
        iterations,
        facade_encoded_bytes,
        direct_encoded_bytes,
        extra_wire_bytes_per_call: extra_total / (iterations as isize),
        facade_ticks,
        direct_ticks,
        // Surface gate + version negotiation + scope containment + schema param check + 16 KiB bound.
        validation_checks_per_call: 5,
    })
}
