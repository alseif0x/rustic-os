// SPDX-License-Identifier: Apache-2.0
//! Live `service:pkg` v2 (`RUSTPKG2` + Application DNA) RBus handlers:
//! `pkg.install` (v2 delegation), `pkg.remove`, `pkg.inspect`, and `pkg.upgrade_diff`.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_pkg::HostActivationContext;
use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use super::pkg_ops::{BrokerPkgFs, map_pkg_error};
use super::*;

fn p(name: &str, kind: ParamType, required: bool, desc: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(desc),
    }
}

fn kv(k: &str, v: Value) -> (String, Value) {
    (String::from(k), v)
}

fn kvs(k: &str, v: &str) -> (String, Value) {
    kv(k, Value::Str(String::from(v)))
}

fn str_list(items: Vec<String>) -> Value {
    Value::List(items.into_iter().map(Value::Str).collect())
}

fn opt_bool(req: &CallRequest, key: &str) -> Result<bool, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(v)) => Ok(*v),
        _ => Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_bool")),
    }
}

/// Returns typed `RBus` schema descriptors for `pkg.remove`, `pkg.inspect`, and `pkg.upgrade_diff`.
pub(super) fn pkg_v2_actions() -> Vec<ActionDesc> {
    let rm_desc = "Remove package with refcount GC, CoW snapshot, and UserData preservation";
    let insp_desc = "Inspect installed receipt, verified DNA, and live dependents";
    let diff_desc = "Read-only verification and upgrade diff preview for RUSTPKG2";
    vec![
        ActionDesc {
            name: String::from("remove"),
            description: String::from(rm_desc),
            required_action: ActionMask::ADMIN,
            params: vec![
                p("name", ParamType::Str, true, "Installed package name"),
                p("force", ParamType::Bool, false, "Bypass refcount block"),
                p("purge_cache", ParamType::Bool, false, "Unlink Cache files"),
            ],
        },
        ActionDesc {
            name: String::from("inspect"),
            description: String::from(insp_desc),
            required_action: ActionMask::READ,
            params: vec![p("name", ParamType::Str, true, "Installed package name")],
        },
        ActionDesc {
            name: String::from("upgrade_diff"),
            description: String::from(diff_desc),
            required_action: ActionMask::READ,
            params: vec![
                p("path", ParamType::Str, true, "Absolute .rpkg v2 path"),
                p("pubkey_path", ParamType::Str, false, "Trusted pubkey path"),
                p(
                    "allow_ai",
                    ParamType::Bool,
                    false,
                    "Clean Edition AI opt-in",
                ),
            ],
        },
    ]
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn host_ctx(&mut self, allow_ai: bool, allow_src: bool) -> HostActivationContext {
        let ed = crate::edition::load_edition_status(&mut self.fs);
        HostActivationContext {
            host_arch: String::from("x86_64"),
            host_abi_version: 1,
            clean_edition_block_ai: !ed.allow_ai_reinstall_on_upgrade,
            allow_ai,
            allow_source_migration: allow_src,
        }
    }

    pub(super) fn exec_pkg_install_v2(
        &mut self,
        req: &CallRequest,
        pkg_bytes: &[u8],
        trusted: &[[u8; 32]],
        allow_ai: bool,
        pkg_path: String,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let auto = opt_bool(req, "auto_installed")?;
        let host = self.host_ctx(allow_ai, opt_bool(req, "allow_source_migration")?);
        self.audit_chain.flush_anchor(&mut self.fs);
        let mut pfs = BrokerPkgFs(&mut self.fs);
        let (rec, plan) = self
            .pkg_manager
            .install_v2_and_activate(&mut pfs, pkg_bytes, trusted, &host, auto, tick)
            .map_err(map_pkg_error)?;

        let total = (rec.files.len() + rec.cache_files.len()) as u64;
        let payload = Value::Map(vec![
            kv("name", Value::Str(rec.name)),
            kv("version", Value::Str(rec.version)),
            kv("snapshot", Value::Str(rec.snapshot_name)),
            kv("files_installed", Value::U64(total)),
            kv("format_version", Value::U64(u64::from(rec.format_version))),
            kvs("channel", plan.channel.as_str()),
            kv("source_identity", Value::Str(plan.source_identity)),
            kv("auto_installed", Value::Bool(rec.auto_installed)),
            kv("permissions_added", str_list(plan.permission_diff.added)),
        ]);
        Ok((None, payload, pkg_path))
    }

    pub(super) fn exec_pkg_remove(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let name = require_str_arg(req, "name")?;
        let (force, purge) = (opt_bool(req, "force")?, opt_bool(req, "purge_cache")?);
        self.audit_chain.flush_anchor(&mut self.fs);
        let mut pfs = BrokerPkgFs(&mut self.fs);
        let rm = self
            .pkg_manager
            .remove_package(&mut pfs, name, force, purge)
            .map_err(map_pkg_error)?;

        let payload = Value::Map(vec![
            kv("name", Value::Str(rm.name.clone())),
            kv("version", Value::Str(rm.version)),
            kv("snapshot", Value::Str(rm.snapshot_name)),
            kv("removed_files", str_list(rm.removed_files)),
            kv("removed_cache_files", str_list(rm.removed_cache_files)),
            kv(
                "preserved_user_data_dirs",
                str_list(rm.preserved_user_data_dirs),
            ),
            kv(
                "gc_removed_dependencies",
                str_list(rm.gc_removed_dependencies),
            ),
            kv("forced", Value::Bool(rm.forced)),
        ]);
        Ok((None, payload, format!("pkg:{}", rm.name)))
    }

    pub(super) fn exec_pkg_inspect(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let name = require_str_arg(req, "name")?;
        let mut pfs = BrokerPkgFs(&mut self.fs);
        let info = self
            .pkg_manager
            .inspect_package(&mut pfs, name)
            .map_err(map_pkg_error)?;
        let rec = info.receipt;
        let refc = info.dependency_refcount as u64;
        let src = rec.source_identity.unwrap_or_default();

        let mut fields = vec![
            kv("name", Value::Str(rec.name.clone())),
            kv("version", Value::Str(rec.version)),
            kv("format_version", Value::U64(u64::from(rec.format_version))),
            kv("snapshot", Value::Str(rec.snapshot_name)),
            kv("files", str_list(rec.files)),
            kv("cache_files", str_list(rec.cache_files)),
            kv("user_data_dirs", str_list(rec.user_data_dirs)),
            kv("dependencies", str_list(rec.dependencies)),
            kv("dependents", str_list(info.dependents)),
            kv("dependency_refcount", Value::U64(refc)),
            kv("auto_installed", Value::Bool(rec.auto_installed)),
            kvs("channel", rec.channel.map_or("", |c| c.as_str())),
            kv("source_identity", Value::Str(src)),
            kv("has_dna", Value::Bool(info.dna.is_some())),
        ];
        if let Some(dna) = info.dna {
            let acts = dna.actions.into_iter().map(|a| a.id).collect();
            let ctrls = dna.ui_controls.into_iter().map(|c| c.id).collect();
            let perms = dna
                .requested_permissions
                .into_iter()
                .map(|rp| format!("{}:{}", rp.resource, rp.action_mask))
                .collect();
            fields.extend([
                kv("arch", Value::Str(dna.arch)),
                kv("abi_min", Value::U64(u64::from(dna.abi_min))),
                kv("abi_max", Value::U64(u64::from(dna.abi_max))),
                kv("publisher_id", Value::Str(dna.publisher_id)),
                kv("actions", str_list(acts)),
                kv("ui_controls", str_list(ctrls)),
                kv("requested_permissions", str_list(perms)),
            ]);
        }
        Ok((None, Value::Map(fields), format!("pkg:{}", rec.name)))
    }

    pub(super) fn exec_pkg_upgrade_diff(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let pkg_path = normalize_workspace_path(require_str_arg(req, "path")?)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;
        let trusted = self.load_pkg_trusted_pubkeys(req)?;
        let allow_ai = opt_bool(req, "allow_ai")?;
        let bytes = self
            .fs
            .read_file(&pkg_path)
            .map_err(|err| ExecFailure::with_detail(map_vfs_error(err), "package_not_found"))?;

        let host = self.host_ctx(allow_ai, false);
        let mut pfs = BrokerPkgFs(&mut self.fs);
        let prev = self
            .pkg_manager
            .preview_upgrade_diff(&mut pfs, &bytes, &trusted, &host)
            .map_err(map_pkg_error)?;

        let err_str = prev
            .activation_error
            .map(|e| String::from(map_pkg_error(e).detail))
            .unwrap_or_default();
        let (added, removed, schemas, compat, report) = match prev.upgrade_report {
            Some(ref r) => (
                r.added_actions.clone(),
                r.removed_actions.clone(),
                r.schema_changes.clone(),
                r.compatibility.as_str(),
                r.render(),
            ),
            None => (
                Vec::new(),
                Vec::new(),
                Vec::new(),
                "compatible",
                String::new(),
            ),
        };

        let inst_v = prev.installed_version.unwrap_or_default();
        let exp = prev.permission_diff.expanded;
        let nar = prev.permission_diff.narrowed;
        let payload = Value::Map(vec![
            kv("name", Value::Str(prev.package_name)),
            kv("installed_version", Value::Str(inst_v)),
            kv("candidate_version", Value::Str(prev.candidate_version)),
            kvs("channel", prev.candidate_channel.as_str()),
            kv(
                "source_identity",
                Value::Str(prev.candidate_source_identity),
            ),
            kv("activation_ok", Value::Bool(prev.activation_ok)),
            kv("activation_error", Value::Str(err_str)),
            kv("added_actions", str_list(added)),
            kv("removed_actions", str_list(removed)),
            kv("permissions_expanded", str_list(exp)),
            kv("permissions_narrowed", str_list(nar)),
            kv("schema_changes", str_list(schemas)),
            kvs("compatibility", compat),
            kv("missing_dependencies", str_list(prev.missing_dependencies)),
            kv("report", Value::Str(report)),
        ]);
        Ok((None, payload, pkg_path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edition::EDITION_CONF_PATH;
    use crate::engine::{mock_fs::MockFs, tests_core::ADMIN};
    use rustic_crypto::curve25519::ed25519_public_from_seed;
    use rustic_pkg::{
        ApplicationDna, DataClass, DataPathDecl, FileClass, PackageV2, PkgFileV2, notes_app_dna_v1,
        notes_app_dna_v2, notes_cli_client_dna,
    };
    use rustic_rbus::{
        AutonomyMode, CallResponse, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    type Eng = BrokerEngine<MockFs>;

    fn call(e: &mut Eng, w: CallerContext, a: &str, args: Vec<(String, Value)>) -> CallResponse {
        let req = CallRequest {
            service: String::from("pkg"),
            action: String::from(a),
            resource: String::from("service:pkg"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        e.handle_call(w, &req, 20)
    }

    fn run(e: &mut Eng, w: CallerContext, a: &str, k: &str, v: &str) -> CallResponse {
        call(e, w, a, vec![kvs(k, v)])
    }

    fn grant_pkg_read(e: &mut Eng, s: SubjectId) {
        for scope in [
            ResourceScope::service("pkg").unwrap(),
            ResourceScope::workspace("/packages").unwrap(),
        ] {
            let p = GrantIssuePayload {
                subject: s,
                scope,
                actions: ActionMask::READ,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(500),
                snapshot_name: None,
            };
            e.handle_grant_issue(ADMIN, p, 11).unwrap();
        }
    }

    fn f2(path: &str, exec: bool, class: FileClass, b: &[u8]) -> PkgFileV2 {
        PkgFileV2 {
            path: String::from(path),
            executable: exec,
            file_class: class,
            bytes: b.to_vec(),
        }
    }

    fn pack(seed: &[u8; 32], dna: ApplicationDna, files: Vec<PkgFileV2>) -> Vec<u8> {
        PackageV2::create_signed(seed, "store://official", dna, files)
            .unwrap()
            .encode()
    }

    fn strs<'a>(r: &'a CallResponse, k: &str) -> Vec<&'a str> {
        let list = r.payload.get(k).and_then(Value::as_list).unwrap();
        list.iter().filter_map(Value::as_str).collect()
    }

    fn str_field<'a>(r: &'a CallResponse, k: &str) -> Option<&'a str> {
        r.payload.get(k).and_then(Value::as_str)
    }

    fn seeded_v2_engine() -> (Eng, [u8; 32]) {
        let seed = [0x61u8; 32];
        let mut fs = MockFs::new();
        fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, &ed25519_public_from_seed(&seed));

        let mut core = notes_app_dna_v1();
        core.id = String::from("rustic-text-core");
        core.version = String::from("1.2.0");
        core.ui_controls.clear();
        core.actions.clear();
        core.dependencies.clear();
        core.conformance_fixtures.clear();
        core.data_paths = vec![DataPathDecl {
            path: String::from("/lib/rustic-text-core"),
            class: DataClass::PackageOwned,
            description: String::from("Text core runtime"),
        }];
        let own = FileClass::PackageOwned;
        let cf = vec![f2("/lib/rustic-text-core/libtext.so", false, own, b"core")];
        let n1f = vec![
            f2("/apps/notes-app/notes.elf", true, own, b"notes-v1"),
            f2(
                "/var/cache/notes-app/index.cache",
                false,
                FileClass::Cache,
                b"cache",
            ),
        ];
        let n2f = vec![f2("/apps/notes-app/notes.elf", true, own, b"notes-v2")];
        let clif = vec![f2("/apps/notes-cli/cli.elf", true, own, b"cli")];

        fs.seed_file("/packages/core.rpkg", &pack(&seed, core, cf));
        fs.seed_file(
            "/packages/notes-v1.rpkg",
            &pack(&seed, notes_app_dna_v1(), n1f),
        );
        fs.seed_file(
            "/packages/notes-v2.rpkg",
            &pack(&seed, notes_app_dna_v2(), n2f),
        );
        fs.seed_file(
            "/packages/notes-cli.rpkg",
            &pack(&seed, notes_cli_client_dna(), clif),
        );
        fs.seed_file("/home/user/notes/diary.md", b"keep-me");
        fs.seed_file("/var/data/notes-app/db.bin", b"keep-db");
        (BrokerEngine::new(fs), seed)
    }

    #[test]
    fn pkg_v2_install_inspect_upgrade_diff_remove_gc_and_clean_edition_work() {
        let (mut eng, seed) = seeded_v2_engine();
        let (n1, n2, cli) = (
            "/packages/notes-v1.rpkg",
            "/packages/notes-v2.rpkg",
            "/packages/notes-cli.rpkg",
        );
        let ca = vec![
            kvs("path", "/packages/core.rpkg"),
            kv("auto_installed", Value::Bool(true)),
        ];
        let rc = call(&mut eng, ADMIN, "install", ca);
        assert_eq!(rc.status, Ok(()));
        assert_eq!(rc.payload.get("format_version"), Some(&Value::U64(2)));
        assert_eq!(run(&mut eng, ADMIN, "install", "path", n1).status, Ok(()));
        assert_eq!(run(&mut eng, ADMIN, "install", "path", cli).status, Ok(()));

        let insp = run(&mut eng, ADMIN, "inspect", "name", "notes-app");
        assert_eq!(insp.status, Ok(()));
        assert_eq!(
            insp.payload.get("dependency_refcount"),
            Some(&Value::U64(1))
        );
        assert_eq!(strs(&insp, "dependents"), vec!["notes-cli"]);
        assert!(strs(&insp, "actions").contains(&"notes.export_legacy_rtf"));

        let diff = run(&mut eng, ADMIN, "upgrade_diff", "path", n2);
        assert_eq!(diff.status, Ok(()));
        assert_eq!(diff.payload.get("activation_ok"), Some(&Value::Bool(true)));
        assert_eq!(
            strs(&diff, "removed_actions"),
            vec!["notes.export_legacy_rtf"]
        );
        assert_eq!(str_field(&diff, "compatibility"), Some("breaking"));

        let blk = run(&mut eng, ADMIN, "remove", "name", "notes-app");
        assert_eq!(blk.status, Err(RBusError::Conflict));
        assert_eq!(str_field(&blk, "error"), Some("dependency_in_use"));

        let r_cli = run(&mut eng, ADMIN, "remove", "name", "notes-cli");
        assert_eq!(r_cli.status, Ok(()));
        let ra = vec![
            kvs("name", "notes-app"),
            kv("purge_cache", Value::Bool(true)),
        ];
        let rm = call(&mut eng, ADMIN, "remove", ra);
        assert_eq!(rm.status, Ok(()));
        assert_eq!(
            strs(&rm, "gc_removed_dependencies"),
            vec!["rustic-text-core"]
        );
        assert_eq!(
            strs(&rm, "preserved_user_data_dirs"),
            vec!["/home/user/notes"]
        );
        let files = &eng.fs().files;
        assert!(!files.contains_key("/apps/notes-app/notes.elf"));
        assert!(!files.contains_key("/var/cache/notes-app/index.cache"));
        assert!(!files.contains_key("/lib/rustic-text-core/libtext.so"));
        assert_eq!(files.get("/home/user/notes/diary.md").unwrap(), b"keep-me");
        assert_eq!(files.get("/var/data/notes-app/db.bin").unwrap(), b"keep-db");

        // Clean Edition blocks v2 AI package without allow_ai.
        let ed =
            b"format=rustic-edition-v1\nprofile=desktop\nallow_ai_reinstall_on_upgrade=false\n";
        eng.fs.seed_file(EDITION_CONF_PATH, ed);
        let mut ai_dna = notes_app_dna_v1();
        ai_dna.id = String::from("assistant");
        ai_dna.dependencies.clear();
        let aif = vec![f2(
            "/bin/assistant.elf",
            true,
            FileClass::PackageOwned,
            b"ai",
        )];
        eng.fs
            .seed_file("/packages/ai-v2.rpkg", &pack(&seed, ai_dna, aif));
        let ai_r = run(&mut eng, ADMIN, "install", "path", "/packages/ai-v2.rpkg");
        assert_eq!(ai_r.status, Err(RBusError::Denied));
        assert_eq!(str_field(&ai_r, "error"), Some("clean_edition_ai_blocked"));
    }

    #[test]
    fn post_discovery_grant_revocation_is_enforced_for_ui_cli_and_agent_clients() {
        let (mut eng, _) = seeded_v2_engine();
        let (n1, n2) = ("/packages/notes-v1.rpkg", "/packages/notes-v2.rpkg");
        let _ = run(&mut eng, ADMIN, "install", "path", "/packages/core.rpkg");
        assert_eq!(run(&mut eng, ADMIN, "install", "path", n1).status, Ok(()));
        assert!(eng.handle_describe("pkg").is_ok());

        for (label, pid) in [("ui", 101u64), ("cli", 102), ("agent", 103)] {
            let who = CallerContext {
                subject: SubjectId::new(BOOT_GEN, pid),
                is_admin: false,
            };
            let r0 = run(&mut eng, who, "inspect", "name", "notes-app");
            assert_eq!(r0.status, Err(RBusError::Denied), "{label}");
            grant_pkg_read(&mut eng, who.subject);
            let ri = run(&mut eng, who, "inspect", "name", "notes-app");
            let rd = run(&mut eng, who, "upgrade_diff", "path", n2);
            let r_rm = run(&mut eng, who, "remove", "name", "notes-app");
            assert_eq!(ri.status, Ok(()), "{label}");
            assert_eq!(rd.status, Ok(()), "{label}");
            assert_eq!(r_rm.status, Err(RBusError::Denied), "{label}");

            eng.handle_revoke_subject(ADMIN, who.subject, 15).unwrap();
            let r1 = run(&mut eng, who, "inspect", "name", "notes-app");
            let r2 = run(&mut eng, who, "upgrade_diff", "path", n2);
            assert_eq!(r1.status, Err(RBusError::Revoked), "{label}");
            assert_eq!(r2.status, Err(RBusError::Revoked), "{label}");
        }
        assert!(eng.fs().files.contains_key("/apps/notes-app/notes.elf"));
    }
}
