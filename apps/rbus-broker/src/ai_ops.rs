// SPDX-License-Identifier: Apache-2.0
//! M19 AI-Native `RBus` service implementations:
//! - `branch`: ephemeral per-agent CoW sandbox branches with conflict detection & atomic merge
//! - `index`: live workspace full-text/relevance index strictly excluding `/vault`
//! - `llm`: zero-TCP local host LLM bridge over `virtio-vsock-drv`
//! - `workflow`: declarative path-prefix event triggers & bounded multi-step branch plans

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, SchemaRegistry,
    ServiceDesc, Value, normalize_workspace_path,
};
use rustic_sdk::vfs::{FileKind, VfsError};

use crate::branch::{StagedOp, path_within_scope};
use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, map_vfs_error,
    optional_str_arg, require_str_arg,
};
use crate::index::{MAX_DOC_BYTES, MAX_INDEXED_DOCS, is_indexable_path};
use crate::workflow::{MAX_PLAN_STEPS, PlanStep, TriggerAction, parse_plan_steps};

const MAX_WALK_DEPTH: usize = 6;
const MAX_WALK_DIRS: usize = 64;

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Registers first-party M19 services (`branch`, `index`, `llm`, `workflow`) in `registry`.
pub(crate) fn register_m19_schemas(registry: &mut SchemaRegistry) {
    registry.register(ServiceDesc {
        name: String::from("branch"),
        version: String::from("0.1.0"),
        description: String::from(
            "Ephemeral per-agent CoW sandbox branches with conflict detection and atomic merge",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("create"),
                description: String::from(
                    "Create an isolated CoW sandbox branch bound to a fresh RusticFS snapshot",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("name", ParamType::Str, true, "Branch name"),
                    p(
                        "scope",
                        ParamType::Str,
                        false,
                        "Workspace prefix (default /work)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from(
                    "List active and closed sandbox branches with conflict counts",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("read"),
                description: String::from("Read a file through a sandbox branch overlay"),
                required_action: ActionMask::READ,
                params: vec![
                    p("branch", ParamType::Str, true, "Branch name"),
                    p("path", ParamType::Str, true, "Absolute file path"),
                ],
            },
            ActionDesc {
                name: String::from("write"),
                description: String::from(
                    "Stage a file write in a sandbox branch without mutating live VFS",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("branch", ParamType::Str, true, "Branch name"),
                    p("path", ParamType::Str, true, "Absolute file path"),
                    p("content", ParamType::Str, true, "Staged UTF-8 content"),
                ],
            },
            ActionDesc {
                name: String::from("delete"),
                description: String::from("Stage a file deletion in a sandbox branch"),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("branch", ParamType::Str, true, "Branch name"),
                    p("path", ParamType::Str, true, "Absolute file path"),
                ],
            },
            ActionDesc {
                name: String::from("diff"),
                description: String::from(
                    "Inspect per-file staged diff and live version conflicts",
                ),
                required_action: ActionMask::READ,
                params: vec![p("branch", ParamType::Str, true, "Branch name")],
            },
            ActionDesc {
                name: String::from("merge"),
                description: String::from(
                    "Atomically merge a clean sandbox branch into live RusticFS (admin only)",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![p("branch", ParamType::Str, true, "Branch name")],
            },
            ActionDesc {
                name: String::from("discard"),
                description: String::from("Discard a sandbox branch without touching live files"),
                required_action: ActionMask::SNAPSHOT,
                params: vec![p("branch", ParamType::Str, true, "Branch name")],
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("index"),
        version: String::from("0.1.0"),
        description: String::from(
            "Live workspace full-text relevance indexer strictly excluding /vault",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("rebuild"),
                description: String::from("Walk and index UTF-8 workspace files under path"),
                required_action: ActionMask::READ,
                params: vec![p(
                    "path",
                    ParamType::Str,
                    false,
                    "Workspace root (default /work)",
                )],
            },
            ActionDesc {
                name: String::from("search"),
                description: String::from("Search indexed workspace files scoped by path prefix"),
                required_action: ActionMask::READ,
                params: vec![
                    p("query", ParamType::Str, true, "Search query terms"),
                    p(
                        "path",
                        ParamType::Str,
                        false,
                        "Scope prefix (default /work)",
                    ),
                    p(
                        "limit",
                        ParamType::U64,
                        false,
                        "Maximum ranked hits (default 8)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("stats"),
                description: String::from("Query indexed document/term counts and vault exclusion"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("llm"),
        version: String::from("0.1.0"),
        description: String::from(
            "Zero-TCP local host LLM inference bridge over isolated Ring-3 virtio-vsock",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("info"),
                description: String::from("Query local virtio-vsock LLM bridge transport status"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("complete"),
                description: String::from(
                    "Send one OpenAI-compatible JSON completion request over local virtio-vsock",
                ),
                required_action: ActionMask::WRITE,
                params: vec![p(
                    "body",
                    ParamType::Str,
                    true,
                    "Single-line JSON completion payload",
                )],
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("workflow"),
        version: String::from("0.1.0"),
        description: String::from(
            "Declarative workspace event triggers and bounded multi-step CoW branch plans",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("add_rule"),
                description: String::from("Register a declarative file-write trigger rule"),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("name", ParamType::Str, true, "Rule name"),
                    p("path", ParamType::Str, true, "Watched path prefix"),
                    p(
                        "action",
                        ParamType::Str,
                        true,
                        "Trigger action: log or stage",
                    ),
                    p(
                        "branch",
                        ParamType::Str,
                        false,
                        "Target branch for stage action",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("del_rule"),
                description: String::from("Delete a workflow trigger rule"),
                required_action: ActionMask::SNAPSHOT,
                params: vec![p("name", ParamType::Str, true, "Rule name")],
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from("List registered workflow trigger rules"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("events"),
                description: String::from("List recent triggered workflow and plan events"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("run_plan"),
                description: String::from(
                    "Execute a bounded multi-step tool chain inside an isolated sandbox branch",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("name", ParamType::Str, true, "Plan run name"),
                    p("branch", ParamType::Str, true, "Target sandbox branch"),
                    p(
                        "steps",
                        ParamType::Str,
                        true,
                        "JSON array of ordered plan steps",
                    ),
                    p("max_steps", ParamType::U64, false, "Step budget (1..=16)"),
                ],
            },
        ],
    });
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Reads current optimistic file version (initializing to 1 if file exists, 0 if absent).
    pub(crate) fn live_file_version(&mut self, norm_path: &str) -> u64 {
        if let Some(&ver) = self.versions.get(norm_path) {
            return ver;
        }
        match self.fs.stat(norm_path) {
            Ok(st) if st.kind == FileKind::File => {
                self.versions.insert(String::from(norm_path), 1);
                1
            }
            _ => 0,
        }
    }

    /// Hook called after `vfs.write` commits: updates the live search index and
    /// evaluates declarative workflow triggers (staging automated notes in branches only).
    pub(crate) fn on_live_file_written(
        &mut self,
        norm_path: &str,
        written_bytes: &[u8],
        appended: bool,
        tick: u64,
    ) {
        if is_indexable_path(norm_path) {
            if appended {
                if let Ok(full) = self.fs.read_file(norm_path) {
                    self.index.upsert(norm_path, &full);
                }
            } else {
                self.index.upsert(norm_path, written_bytes);
            }
        }

        let fired = self
            .workflows
            .on_file_written(norm_path, written_bytes.len(), tick);
        for (rule_name, action, target_branch, owner) in fired {
            if matches!(action, TriggerAction::StageSummary)
                && let Some(branch_name) = target_branch
            {
                if self.branches.get(&branch_name).is_none()
                    || !matches!(
                        self.branches.get(&branch_name).map(|b| &b.state),
                        Some(crate::branch::BranchState::Open)
                    )
                {
                    let seq = self.branches.next_seq();
                    let snap_name = format!("br-base-{seq}-{tick}");
                    let _ = self.fs.snap_create("/", &snap_name);
                    let _ = self
                        .branches
                        .create(&branch_name, owner, "/work", snap_name, tick);
                }
                let summary_path = format!("/work/.wf-{rule_name}.txt");
                let summary_body = format!(
                    "rule={rule_name} path={norm_path} bytes={} tick={tick}\n",
                    written_bytes.len()
                );
                let live_ver = self.live_file_version(&summary_path);
                let _ = self.branches.stage_write(
                    &branch_name,
                    owner,
                    true,
                    &summary_path,
                    summary_body.into_bytes(),
                    live_ver,
                );
            }
        }
    }

    /// Recursively walks `root_path` on `RusticFS` and populates [`WorkspaceIndex`],
    /// strictly skipping `/vault`, binaries, and non-UTF-8 files.
    pub(crate) fn rebuild_index_under(&mut self, root_path: &str) -> (usize, usize) {
        let Ok(norm_root) = normalize_workspace_path(root_path) else {
            return (0, 0);
        };
        if !is_indexable_path(&norm_root) {
            return (0, 0);
        }
        let mut stack = vec![(norm_root, 0usize)];
        let mut dirs_visited = 0usize;
        let mut files_indexed = 0usize;
        let mut files_skipped = 0usize;

        while let Some((dir, depth)) = stack.pop() {
            if depth > MAX_WALK_DEPTH || dirs_visited >= MAX_WALK_DIRS {
                break;
            }
            if !is_indexable_path(&dir) {
                continue;
            }
            dirs_visited += 1;
            let Ok(entries) = self.fs.readdir(&dir) else {
                continue;
            };
            for entry in entries {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                let child = if dir == "/" {
                    format!("/{}", entry.name)
                } else {
                    format!("{dir}/{}", entry.name)
                };
                if !is_indexable_path(&child) {
                    files_skipped += 1;
                    continue;
                }
                match entry.kind {
                    FileKind::Directory => {
                        if depth < MAX_WALK_DEPTH {
                            stack.push((child, depth + 1));
                        }
                    }
                    FileKind::File => {
                        if entry.size as usize > MAX_DOC_BYTES || files_indexed >= MAX_INDEXED_DOCS
                        {
                            files_skipped += 1;
                            continue;
                        }
                        if let Ok(bytes) = self.fs.read_file(&child) {
                            if self.index.upsert(&child, &bytes) {
                                files_indexed += 1;
                            } else {
                                files_skipped += 1;
                            }
                        } else {
                            files_skipped += 1;
                        }
                    }
                }
            }
        }
        (files_indexed, files_skipped)
    }

    pub(crate) fn exec_branch_create(
        &mut self,
        caller: CallerContext,
        raw_scope: &str,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let name = require_str_arg(req, "name")?;
        let scope = normalize_workspace_path(raw_scope).map_err(ExecFailure::from_err)?;
        let seq = self.branches.next_seq();
        let snap_name = format!("br-base-{seq}-{tick}");
        self.fs
            .snap_create("/", &snap_name)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let created = self
            .branches
            .create(name, caller.subject, &scope, snap_name.clone(), tick)
            .map_err(ExecFailure::from_err)?;
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(created.name.clone())),
            (
                String::from("scope"),
                Value::Str(created.scope_prefix.clone()),
            ),
            (String::from("base_snapshot"), Value::Str(snap_name)),
            (String::from("state"), Value::Str(String::from("open"))),
        ]);
        Ok((None, payload, scope))
    }

    pub(crate) fn exec_branch_list(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let names_and_paths: Vec<String> = self
            .branches
            .list(|_| 0)
            .into_iter()
            .map(|b| b.name)
            .collect();
        // Prime version map for all staged paths so conflict detection reflects live state.
        let mut staged_paths = Vec::new();
        for name in &names_and_paths {
            if let Some(br) = self.branches.get(name) {
                for p in br.staged.keys() {
                    staged_paths.push(p.clone());
                }
            }
        }
        for p in staged_paths {
            let _ = self.live_file_version(&p);
        }

        let versions = &self.versions;
        let summaries = self
            .branches
            .list(|p| versions.get(p).copied().unwrap_or(0));
        let items: Vec<Value> = summaries
            .into_iter()
            .map(|s| {
                Value::Map(vec![
                    (String::from("name"), Value::Str(s.name)),
                    (String::from("owner_pid"), Value::U64(s.owner_pid)),
                    (String::from("scope"), Value::Str(s.scope)),
                    (String::from("state"), Value::Str(String::from(s.state))),
                    (String::from("base_snapshot"), Value::Str(s.base_snapshot)),
                    (String::from("changes"), Value::U64(s.changes as u64)),
                    (String::from("conflicts"), Value::U64(s.conflicts as u64)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("branches"), Value::List(items))]);
        Ok((None, payload, String::from("/work")))
    }

    pub(crate) fn exec_branch_read(
        &mut self,
        caller: CallerContext,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let branch_name = require_str_arg(req, "branch")?;
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        match self
            .branches
            .read_overlay(branch_name, caller.subject, caller.is_admin, &norm)
            .map_err(ExecFailure::from_err)?
        {
            Some(Some(bytes)) => {
                let len = bytes.len() as u64;
                let content = match String::from_utf8(bytes.to_vec()) {
                    Ok(s) => Value::Str(s),
                    Err(e) => Value::Bytes(e.into_bytes()),
                };
                let payload = Value::Map(vec![
                    (
                        String::from("branch"),
                        Value::Str(String::from(branch_name)),
                    ),
                    (String::from("path"), Value::Str(norm.clone())),
                    (String::from("source"), Value::Str(String::from("staged"))),
                    (String::from("size"), Value::U64(len)),
                    (String::from("content"), content),
                ]);
                Ok((None, payload, norm))
            }
            Some(None) => Err(ExecFailure::simple(RBusError::NotFound, "staged_deleted")),
            None => {
                let bytes = self
                    .fs
                    .read_file(&norm)
                    .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
                let len = bytes.len() as u64;
                let content = match String::from_utf8(bytes) {
                    Ok(s) => Value::Str(s),
                    Err(e) => Value::Bytes(e.into_bytes()),
                };
                let payload = Value::Map(vec![
                    (
                        String::from("branch"),
                        Value::Str(String::from(branch_name)),
                    ),
                    (String::from("path"), Value::Str(norm.clone())),
                    (String::from("source"), Value::Str(String::from("live"))),
                    (String::from("size"), Value::U64(len)),
                    (String::from("content"), content),
                ]);
                Ok((None, payload, norm))
            }
        }
    }

    pub(crate) fn exec_branch_write(
        &mut self,
        caller: CallerContext,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let branch_name = require_str_arg(req, "branch")?;
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let data = match req.arg("content") {
            Some(Value::Str(s)) => s.as_bytes().to_vec(),
            Some(Value::Bytes(b)) => b.clone(),
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "missing_content")),
        };
        let bytes_len = data.len() as u64;
        let live_ver = self.live_file_version(&norm);
        let staged_count = self
            .branches
            .stage_write(
                branch_name,
                caller.subject,
                caller.is_admin,
                &norm,
                data,
                live_ver,
            )
            .map_err(ExecFailure::from_err)?;
        let payload = Value::Map(vec![
            (
                String::from("branch"),
                Value::Str(String::from(branch_name)),
            ),
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("bytes"), Value::U64(bytes_len)),
            (String::from("base_version"), Value::U64(live_ver)),
            (
                String::from("staged_count"),
                Value::U64(staged_count as u64),
            ),
        ]);
        Ok((None, payload, norm))
    }

    pub(crate) fn exec_branch_delete(
        &mut self,
        caller: CallerContext,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let branch_name = require_str_arg(req, "branch")?;
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let live_ver = self.live_file_version(&norm);
        let staged_count = self
            .branches
            .stage_delete(
                branch_name,
                caller.subject,
                caller.is_admin,
                &norm,
                live_ver,
            )
            .map_err(ExecFailure::from_err)?;
        let payload = Value::Map(vec![
            (
                String::from("branch"),
                Value::Str(String::from(branch_name)),
            ),
            (String::from("path"), Value::Str(norm.clone())),
            (
                String::from("staged_count"),
                Value::U64(staged_count as u64),
            ),
        ]);
        Ok((None, payload, norm))
    }

    pub(crate) fn exec_branch_diff(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let branch_name = require_str_arg(req, "branch")?;
        let staged_paths: Vec<String> = self
            .branches
            .get(branch_name)
            .ok_or_else(|| ExecFailure::from_err(RBusError::NotFound))?
            .staged
            .keys()
            .cloned()
            .collect();
        let mut live_exists = Vec::with_capacity(staged_paths.len());
        for p in &staged_paths {
            let _ = self.live_file_version(p);
            let exists = matches!(self.fs.stat(p), Ok(st) if st.kind == FileKind::File);
            live_exists.push((p.clone(), exists));
        }

        let versions = &self.versions;
        let entries = self
            .branches
            .diff(
                branch_name,
                |p| versions.get(p).copied().unwrap_or(0),
                |p| {
                    live_exists
                        .iter()
                        .find(|(path, _)| path == p)
                        .is_some_and(|(_, exists)| *exists)
                },
            )
            .map_err(ExecFailure::from_err)?;

        let conflicts = entries.iter().filter(|e| e.conflict).count() as u64;
        let items: Vec<Value> = entries
            .into_iter()
            .map(|e| {
                Value::Map(vec![
                    (String::from("kind"), Value::Str(String::from(e.kind))),
                    (String::from("path"), Value::Str(e.path)),
                    (String::from("bytes"), Value::U64(e.bytes as u64)),
                    (String::from("conflict"), Value::Bool(e.conflict)),
                    (String::from("base_version"), Value::U64(e.base_version)),
                    (String::from("live_version"), Value::U64(e.live_version)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (
                String::from("branch"),
                Value::Str(String::from(branch_name)),
            ),
            (String::from("conflicts"), Value::U64(conflicts)),
            (String::from("entries"), Value::List(items)),
        ]);
        Ok((None, payload, String::from("/work")))
    }

    pub(crate) fn exec_branch_merge(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let branch_name = require_str_arg(req, "branch")?;
        let Some(branch) = self.branches.get(branch_name) else {
            return Err(ExecFailure::from_err(RBusError::NotFound));
        };
        if !matches!(branch.state, crate::branch::BranchState::Open) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "branch_not_open",
            ));
        }
        let scope = branch.scope_prefix.clone();
        let ops: Vec<(String, StagedOp, u64)> = branch
            .staged
            .iter()
            .map(|(p, e)| (p.clone(), e.op.clone(), e.base_version))
            .collect();

        // 1. Optimistic conflict check across every staged file BEFORE touching RusticFS.
        let mut conflicted = Vec::new();
        for (path, _, base_ver) in &ops {
            let live_ver = self.live_file_version(path);
            if live_ver != *base_ver {
                conflicted.push(Value::Str(path.clone()));
            }
        }
        if !conflicted.is_empty() {
            return Err(ExecFailure {
                error: RBusError::Conflict,
                detail: "branch_merge_conflict",
                new_version: None,
                payload: Value::Map(vec![
                    (
                        String::from("branch"),
                        Value::Str(String::from(branch_name)),
                    ),
                    (String::from("conflicts"), Value::List(conflicted)),
                ]),
            });
        }

        // 2. Capture atomic pre-merge CoW snapshot so any mid-merge I/O failure rolls back cleanly.
        let seq = self.branches.next_seq();
        let premerge_snap = format!("br-merge-{seq}-{tick}");
        self.fs
            .snap_create("/", &premerge_snap)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;

        // 3. Apply all staged writes/deletes; auto-rollback on any error.
        let mut applied = 0u64;
        for (path, op, _) in &ops {
            let res = match op {
                StagedOp::Write(data) => {
                    ensure_parent_dirs(&mut self.fs, path);
                    self.fs.write_file(path, data, false)
                }
                StagedOp::Delete => match self.fs.unlink(path) {
                    Ok(()) | Err(VfsError::NotFound) => Ok(()),
                    Err(e) => Err(e),
                },
            };
            if let Err(err) = res {
                let _ = self.fs.snap_rollback("/", &premerge_snap);
                self.versions.clear();
                return Err(ExecFailure::from_err(map_vfs_error(err)));
            }
            applied += 1;
        }

        // 4. Advance optimistic versions and incrementally refresh WorkspaceIndex.
        for (path, op, _) in &ops {
            match op {
                StagedOp::Write(data) => {
                    let next_ver = self
                        .versions
                        .get(path)
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(1);
                    self.versions.insert(path.clone(), next_ver);
                    self.index.upsert(path, data);
                }
                StagedOp::Delete => {
                    self.versions.remove(path);
                    self.index.remove(path);
                }
            }
        }

        self.branches
            .mark_merged(branch_name, premerge_snap.clone())
            .map_err(ExecFailure::from_err)?;
        self.workflows.push_event(
            "merge",
            branch_name,
            &scope,
            &format!("applied={applied} snap={premerge_snap}"),
            tick,
        );

        let payload = Value::Map(vec![
            (
                String::from("branch"),
                Value::Str(String::from(branch_name)),
            ),
            (String::from("merged"), Value::Bool(true)),
            (String::from("applied"), Value::U64(applied)),
            (String::from("merge_snapshot"), Value::Str(premerge_snap)),
        ]);
        Ok((None, payload, scope))
    }

    pub(crate) fn exec_branch_discard(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let branch_name = require_str_arg(req, "branch")?;
        let dropped = self
            .branches
            .discard(branch_name, caller.subject, caller.is_admin)
            .map_err(ExecFailure::from_err)?;
        let payload = Value::Map(vec![
            (
                String::from("branch"),
                Value::Str(String::from(branch_name)),
            ),
            (String::from("discarded"), Value::Bool(true)),
            (String::from("dropped_changes"), Value::U64(dropped as u64)),
        ]);
        Ok((None, payload, String::from("/work")))
    }

    pub(crate) fn exec_index_rebuild(
        &mut self,
        raw_path: &str,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        if !is_indexable_path(&norm) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "path_excluded_from_index",
            ));
        }
        if norm == "/" || norm == "/work" {
            self.index.clear();
        }
        let (indexed, skipped) = self.rebuild_index_under(&norm);
        let stats = self.index.stats();
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("indexed"), Value::U64(indexed as u64)),
            (String::from("skipped"), Value::U64(skipped as u64)),
            (String::from("docs"), Value::U64(stats.docs as u64)),
            (String::from("terms"), Value::U64(stats.terms as u64)),
            (String::from("excluded_vault"), Value::Bool(true)),
        ]);
        Ok((None, payload, norm))
    }

    pub(crate) fn exec_index_search(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let query = require_str_arg(req, "query")?;
        let limit = match req.arg("limit") {
            None | Some(Value::Null) => 8usize,
            Some(Value::U64(n)) => usize::try_from(*n).unwrap_or(8),
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "invalid_limit")),
        };
        if self.index.stats().docs == 0 && is_indexable_path(&norm) {
            let _ = self.rebuild_index_under(&norm);
        }
        let hits = self.index.search(query, &norm, limit);
        let items: Vec<Value> = hits
            .into_iter()
            .map(|h| {
                Value::Map(vec![
                    (String::from("path"), Value::Str(h.path)),
                    (String::from("score"), Value::U64(h.score)),
                    (String::from("line"), Value::U64(h.line)),
                    (String::from("snippet"), Value::Str(h.snippet)),
                    (String::from("bytes"), Value::U64(h.bytes as u64)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("query"), Value::Str(String::from(query))),
            (String::from("scope"), Value::Str(norm.clone())),
            (String::from("hits"), Value::List(items)),
        ]);
        Ok((None, payload, norm))
    }

    pub(crate) fn exec_index_stats(&self) -> Result<ExecSuccess, ExecFailure> {
        let stats = self.index.stats();
        let payload = Value::Map(vec![
            (String::from("docs"), Value::U64(stats.docs as u64)),
            (String::from("terms"), Value::U64(stats.terms as u64)),
            (String::from("revisions"), Value::U64(stats.revisions)),
            (
                String::from("excluded_vault"),
                Value::Bool(stats.excluded_vault),
            ),
        ]);
        Ok((None, payload, String::from("/work")))
    }

    pub(crate) fn exec_llm_info(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let Some(llm) = self.llm.as_mut() else {
            let payload = Value::Map(vec![
                (String::from("attached"), Value::Bool(false)),
                (String::from("connected"), Value::Bool(false)),
                (String::from("transport"), Value::Str(String::from("none"))),
            ]);
            return Ok((None, payload, String::from("service:llm")));
        };
        let info = llm
            .info()
            .map_err(|err| ExecFailure::with_detail(err.rbus_error, err.detail))?;
        let payload = Value::Map(vec![
            (String::from("attached"), Value::Bool(true)),
            (String::from("connected"), Value::Bool(info.connected)),
            (
                String::from("transport"),
                Value::Str(String::from(info.transport_name())),
            ),
            (String::from("guest_cid"), Value::U64(info.guest_cid)),
            (String::from("max_chunk"), Value::U64(info.max_chunk)),
        ]);
        Ok((None, payload, String::from("service:llm")))
    }

    pub(crate) fn exec_llm_complete(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let body = require_str_arg(req, "body")?;
        let Some(llm) = self.llm.as_mut() else {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "llm_bridge_unavailable",
            ));
        };
        let response_body = llm
            .complete(body)
            .map_err(|err| ExecFailure::with_detail(err.rbus_error, err.detail))?;
        let payload = Value::Map(vec![
            (String::from("status"), Value::U64(200)),
            (String::from("transport"), Value::Str(String::from("vsock"))),
            (String::from("body"), Value::Str(response_body)),
        ]);
        Ok((None, payload, String::from("service:llm")))
    }

    pub(crate) fn exec_workflow_add_rule(
        &mut self,
        caller: CallerContext,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let name = require_str_arg(req, "name")?;
        let action_str = require_str_arg(req, "action")?;
        let action = TriggerAction::parse(action_str).map_err(ExecFailure::from_err)?;
        let target_branch = optional_str_arg(req, "branch")?;
        let rule = self
            .workflows
            .add_rule(name, raw_path, action, target_branch, caller.subject)
            .map_err(ExecFailure::from_err)?;
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(rule.name.clone())),
            (String::from("path"), Value::Str(rule.path_prefix.clone())),
            (
                String::from("action"),
                Value::Str(String::from(rule.action.as_str())),
            ),
            (
                String::from("branch"),
                Value::Str(rule.target_branch.clone().unwrap_or_default()),
            ),
        ]);
        Ok((None, payload, rule.path_prefix.clone()))
    }

    pub(crate) fn exec_workflow_del_rule(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let name = require_str_arg(req, "name")?;
        self.workflows
            .delete_rule(name, caller.subject, caller.is_admin)
            .map_err(ExecFailure::from_err)?;
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(String::from(name))),
            (String::from("deleted"), Value::Bool(true)),
        ]);
        Ok((None, payload, String::from("/work")))
    }

    pub(crate) fn exec_workflow_list(&self) -> Result<ExecSuccess, ExecFailure> {
        let items: Vec<Value> = self
            .workflows
            .rules()
            .iter()
            .map(|r| {
                Value::Map(vec![
                    (String::from("name"), Value::Str(r.name.clone())),
                    (String::from("path"), Value::Str(r.path_prefix.clone())),
                    (
                        String::from("action"),
                        Value::Str(String::from(r.action.as_str())),
                    ),
                    (
                        String::from("branch"),
                        Value::Str(r.target_branch.clone().unwrap_or_default()),
                    ),
                    (String::from("triggers"), Value::U64(r.trigger_count)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("rules"), Value::List(items))]);
        Ok((None, payload, String::from("/work")))
    }

    pub(crate) fn exec_workflow_events(&self) -> Result<ExecSuccess, ExecFailure> {
        let items: Vec<Value> = self
            .workflows
            .events()
            .iter()
            .map(|e| {
                Value::Map(vec![
                    (String::from("seq"), Value::U64(e.seq)),
                    (String::from("kind"), Value::Str(String::from(e.kind))),
                    (String::from("rule"), Value::Str(e.rule_name.clone())),
                    (String::from("path"), Value::Str(e.path.clone())),
                    (String::from("detail"), Value::Str(e.detail.clone())),
                    (String::from("tick"), Value::U64(e.tick)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("events"), Value::List(items))]);
        Ok((None, payload, String::from("/work")))
    }

    pub(crate) fn exec_workflow_run_plan(
        &mut self,
        caller: CallerContext,
        raw_scope: &str,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let plan_name = require_str_arg(req, "name")?;
        let branch_name = require_str_arg(req, "branch")?;
        let scope = normalize_workspace_path(raw_scope).map_err(ExecFailure::from_err)?;
        let max_steps = match req.arg("max_steps") {
            None | Some(Value::Null) => MAX_PLAN_STEPS,
            Some(Value::U64(n)) => usize::try_from(*n).unwrap_or(MAX_PLAN_STEPS),
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "invalid_max_steps")),
        };
        let owned_steps: Vec<Value>;
        let raw_steps: &[Value] = match req.arg("steps") {
            Some(Value::List(list)) => list.as_slice(),
            Some(Value::Str(json_str)) => {
                owned_steps = decode_json_steps(json_str).map_err(ExecFailure::from_err)?;
                owned_steps.as_slice()
            }
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "missing_steps")),
        };
        let steps = parse_plan_steps(raw_steps, max_steps).map_err(ExecFailure::from_err)?;

        // Ensure target sandbox branch exists and is open.
        if self.branches.get(branch_name).is_none()
            || !matches!(
                self.branches.get(branch_name).map(|b| &b.state),
                Some(crate::branch::BranchState::Open)
            )
        {
            let seq = self.branches.next_seq();
            let snap_name = format!("br-base-{seq}-{tick}");
            self.fs
                .snap_create("/", &snap_name)
                .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
            self.branches
                .create(branch_name, caller.subject, &scope, snap_name, tick)
                .map_err(ExecFailure::from_err)?;
        }

        let mut trace = Vec::with_capacity(steps.len());
        for (idx, step) in steps.iter().enumerate() {
            match step {
                PlanStep::IndexSearch { query } => {
                    if self.index.stats().docs == 0 && is_indexable_path(&scope) {
                        let _ = self.rebuild_index_under(&scope);
                    }
                    let hits = self.index.search(query, &scope, 8);
                    trace.push(Value::Map(vec![
                        (String::from("step"), Value::U64((idx + 1) as u64)),
                        (String::from("op"), Value::Str(String::from("index.search"))),
                        (String::from("hits"), Value::U64(hits.len() as u64)),
                    ]));
                }
                PlanStep::BranchRead { path } => {
                    if !path_within_scope(path, &scope) {
                        return Err(ExecFailure::from_err(RBusError::Denied));
                    }
                    let bytes = match self
                        .branches
                        .read_overlay(branch_name, caller.subject, caller.is_admin, path)
                        .map_err(ExecFailure::from_err)?
                    {
                        Some(Some(b)) => b.len() as u64,
                        Some(None) => return Err(ExecFailure::from_err(RBusError::NotFound)),
                        None => self
                            .fs
                            .read_file(path)
                            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?
                            .len() as u64,
                    };
                    trace.push(Value::Map(vec![
                        (String::from("step"), Value::U64((idx + 1) as u64)),
                        (String::from("op"), Value::Str(String::from("branch.read"))),
                        (String::from("path"), Value::Str(path.clone())),
                        (String::from("bytes"), Value::U64(bytes)),
                    ]));
                }
                PlanStep::BranchWrite { path, content } => {
                    if !path_within_scope(path, &scope) {
                        return Err(ExecFailure::from_err(RBusError::Denied));
                    }
                    let live_ver = self.live_file_version(path);
                    let count = self
                        .branches
                        .stage_write(
                            branch_name,
                            caller.subject,
                            caller.is_admin,
                            path,
                            content.as_bytes().to_vec(),
                            live_ver,
                        )
                        .map_err(ExecFailure::from_err)?;
                    trace.push(Value::Map(vec![
                        (String::from("step"), Value::U64((idx + 1) as u64)),
                        (String::from("op"), Value::Str(String::from("branch.write"))),
                        (String::from("path"), Value::Str(path.clone())),
                        (String::from("staged_count"), Value::U64(count as u64)),
                    ]));
                }
                PlanStep::BranchDiff => {
                    let changes = self
                        .branches
                        .get(branch_name)
                        .map_or(0, |b| b.staged.len() as u64);
                    trace.push(Value::Map(vec![
                        (String::from("step"), Value::U64((idx + 1) as u64)),
                        (String::from("op"), Value::Str(String::from("branch.diff"))),
                        (String::from("changes"), Value::U64(changes)),
                    ]));
                }
            }
        }

        let staged_changes = self
            .branches
            .get(branch_name)
            .map_or(0, |b| b.staged.len() as u64);
        self.workflows.push_event(
            "plan",
            plan_name,
            &scope,
            &format!(
                "branch={branch_name} steps={} changes={staged_changes}",
                steps.len()
            ),
            tick,
        );

        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(String::from(plan_name))),
            (
                String::from("branch"),
                Value::Str(String::from(branch_name)),
            ),
            (
                String::from("steps_executed"),
                Value::U64(steps.len() as u64),
            ),
            (String::from("changes"), Value::U64(staged_changes)),
            (String::from("trace"), Value::List(trace)),
        ]);
        Ok((None, payload, scope))
    }
}

fn decode_json_steps(raw: &str) -> Result<Vec<Value>, RBusError> {
    let json = rustic_rbus::parse_json(raw).map_err(|_| RBusError::ParseError)?;
    let arr = json.as_array().ok_or(RBusError::Invalid)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let rustic_rbus::JsonValue::Object(fields) = item else {
            return Err(RBusError::Invalid);
        };
        let mut pairs = Vec::with_capacity(fields.len());
        for (k, v) in fields {
            let val = match v {
                rustic_rbus::JsonValue::Str(s) => Value::Str(s.clone()),
                rustic_rbus::JsonValue::Bool(b) => Value::Bool(*b),
                rustic_rbus::JsonValue::Int(n) if *n >= 0 => Value::U64(*n as u64),
                rustic_rbus::JsonValue::Null => Value::Null,
                _ => return Err(RBusError::Invalid),
            };
            pairs.push((k.clone(), val));
        }
        out.push(Value::Map(pairs));
    }
    Ok(out)
}

fn ensure_parent_dirs<F: BrokerFs>(fs: &mut F, norm_path: &str) {
    let mut cur = String::new();
    let mut parts = norm_path.trim_start_matches('/').split('/').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() || part.is_empty() {
            break;
        }
        cur.push('/');
        cur.push_str(part);
        let _ = fs.mkdir(&cur);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use rustic_rbus::{
        ActionMask, AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use crate::llm_client::{LlmBackend, LlmBridgeInfo, LlmCallError};

    struct MockLlm;
    impl LlmBackend for MockLlm {
        fn info(&mut self) -> Result<LlmBridgeInfo, LlmCallError> {
            Ok(LlmBridgeInfo {
                transport: 2,
                guest_cid: 0,
                max_chunk: 4096,
                connected: true,
            })
        }

        fn complete(&mut self, request_json: &str) -> Result<String, LlmCallError> {
            Ok(format!(
                "{{\"reply\":\"vsock-echo\",\"len\":{}}}",
                request_json.len()
            ))
        }
    }

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 2),
        is_admin: true,
    };
    const AGENT: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 33),
        is_admin: false,
    };

    #[test]
    fn m19_branch_index_llm_and_workflow_enforce_isolation_and_conflicts() {
        let mut fs = MockFs::new();
        fs.mkdir("/work").unwrap();
        fs.mkdir("/work/inbox").unwrap();
        fs.mkdir("/vault").unwrap();
        fs.write_file("/work/welcome.txt", b"RusticOS CoW baseline\n", false)
            .unwrap();
        fs.write_file("/vault/secret.txt", b"vaultsecretphrase999\n", false)
            .unwrap();

        let mut engine = BrokerEngine::new(fs);
        engine.attach_llm(Box::new(MockLlm));

        // Grant agent READ|SNAPSHOT on /work and READ|WRITE on service:llm (NO live write!).
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::Workspace(String::from("/work")),
                    actions: ActionMask::READ | ActionMask::SNAPSHOT,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                10,
            )
            .unwrap();
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::Service(String::from("llm")),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                11,
            )
            .unwrap();

        // 1. Live index rebuild + search excludes /vault strictly.
        let reb = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("index"),
                action: String::from("rebuild"),
                resource: String::from("/"),
                args: vec![(String::from("path"), Value::Str(String::from("/")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            12,
        );
        assert_eq!(reb.status, Ok(()));
        let vault_search = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("index"),
                action: String::from("search"),
                resource: String::from("/"),
                args: vec![
                    (
                        String::from("query"),
                        Value::Str(String::from("vaultsecretphrase999")),
                    ),
                    (String::from("path"), Value::Str(String::from("/"))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            13,
        );
        assert_eq!(
            vault_search
                .payload
                .get("hits")
                .and_then(Value::as_list)
                .unwrap()
                .len(),
            0
        );

        // 2. Agent stages edit in isolated CoW branch; live /work remains untouched; agent cannot merge.
        let br_create = engine.handle_call(
            AGENT,
            &CallRequest {
                service: String::from("branch"),
                action: String::from("create"),
                resource: String::from("/work"),
                args: vec![(String::from("name"), Value::Str(String::from("ai-draft")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            14,
        );
        assert_eq!(br_create.status, Ok(()));
        let br_write = engine.handle_call(
            AGENT,
            &CallRequest {
                service: String::from("branch"),
                action: String::from("write"),
                resource: String::from("/work/welcome.txt"),
                args: vec![
                    (String::from("branch"), Value::Str(String::from("ai-draft"))),
                    (
                        String::from("path"),
                        Value::Str(String::from("/work/welcome.txt")),
                    ),
                    (
                        String::from("content"),
                        Value::Str(String::from("Merged M19 nebula note\n")),
                    ),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            15,
        );
        assert_eq!(br_write.status, Ok(()));
        assert_eq!(
            engine
                .fs()
                .files
                .get("/work/welcome.txt")
                .unwrap()
                .as_slice(),
            b"RusticOS CoW baseline\n"
        );
        // Non-admin agent cannot merge directly!
        let agent_merge = engine.handle_call(
            AGENT,
            &CallRequest {
                service: String::from("branch"),
                action: String::from("merge"),
                resource: String::from("service:branch"),
                args: vec![(String::from("branch"), Value::Str(String::from("ai-draft")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            16,
        );
        assert_eq!(agent_merge.status, Err(RBusError::Denied));

        // Admin merges atomically and live index immediately discovers "nebula".
        let admin_merge = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("branch"),
                action: String::from("merge"),
                resource: String::from("service:branch"),
                args: vec![(String::from("branch"), Value::Str(String::from("ai-draft")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            17,
        );
        assert_eq!(admin_merge.status, Ok(()));
        let hit = engine.handle_call(
            AGENT,
            &CallRequest {
                service: String::from("index"),
                action: String::from("search"),
                resource: String::from("/work"),
                args: vec![
                    (String::from("query"), Value::Str(String::from("nebula"))),
                    (String::from("path"), Value::Str(String::from("/work"))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            18,
        );
        assert_eq!(
            hit.payload
                .get("hits")
                .and_then(Value::as_list)
                .unwrap()
                .len(),
            1
        );

        // 3. Zero-TCP vsock LLM bridge works for authorized agent.
        let llm_resp = engine.handle_call(
            AGENT,
            &CallRequest {
                service: String::from("llm"),
                action: String::from("complete"),
                resource: String::from("service:llm"),
                args: vec![(
                    String::from("body"),
                    Value::Str(String::from("{\"prompt\":\"hello\"}")),
                )],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            19,
        );
        assert_eq!(llm_resp.status, Ok(()));
        assert!(
            llm_resp
                .payload
                .get("body")
                .and_then(Value::as_str)
                .unwrap()
                .contains("vsock-echo")
        );

        // 4. Workflow trigger rule fires on /work/inbox writes and stages into a sandbox branch only.
        let add_rule = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("workflow"),
                action: String::from("add_rule"),
                resource: String::from("/work/inbox"),
                args: vec![
                    (
                        String::from("name"),
                        Value::Str(String::from("inbox-watch")),
                    ),
                    (
                        String::from("path"),
                        Value::Str(String::from("/work/inbox")),
                    ),
                    (String::from("action"), Value::Str(String::from("stage"))),
                    (
                        String::from("branch"),
                        Value::Str(String::from("inbox-auto")),
                    ),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            20,
        );
        assert_eq!(add_rule.status, Ok(()));
        let write_inbox = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("vfs"),
                action: String::from("write"),
                resource: String::from("/work/inbox/note.txt"),
                args: vec![
                    (
                        String::from("path"),
                        Value::Str(String::from("/work/inbox/note.txt")),
                    ),
                    (
                        String::from("content"),
                        Value::Str(String::from("incoming item\n")),
                    ),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            21,
        );
        assert_eq!(write_inbox.status, Ok(()));
        assert!(engine.branches.get("inbox-auto").is_some());
        assert!(!engine.fs().files.contains_key("/work/.wf-inbox-watch.txt"));
    }
}
