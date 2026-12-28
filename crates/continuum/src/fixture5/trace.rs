// SPDX-License-Identifier: Apache-2.0
//! Full `#351` trace runner executing baseline, Mission 1 (`op_001`, `op_002`),
//! Mission 2 (`op_003`), post-mission human work (`op_004`, `op_005`), and simulated
//! unmount/remount reboot (`op_006`, `0` revived grants) over real `RusticFS`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    MissionEgressPolicy, MissionRecord, MissionState, NewMissionParams, ReconcileTrigger,
    reconcile_missions,
};
use rustic_crypto::sha256;
use rustic_rbus::{GrantId, SubjectId};
use rustic_rusticfs::{MemoryBlockDevice, RusticFs, TreeRef};

use crate::impact::{
    ImpactError, ImpactGraph, ObjectRevKey, ObjectRevRef, OperationRecord, PinnedObjectState,
    RecoveryClass,
};

use super::{
    BASELINE_SNAPSHOT_NAME, BUNDLE_REL_PATH, CHANGELOG_REL_PATH, DEFAULT_VOLUME_BLOCKS,
    DEFAULT_WORKSPACE_SCOPE, DEPS_REL_PATH, DepVersion, FIXTURE5_SPACE_ID, FixtureError,
    NOTES_REL_PATH, README_REL_PATH, RENDER_BUNDLE_ADAPTER_ID, RENDER_BUNDLE_ADAPTER_VERSION,
    RENDERER_INPUT_PATHS, SmokeTestReport, baseline_docs, changelog_after_op_005,
    compute_tree_digest, make_deps_toml, notes_after_op_004, read_fs_file, read_workspace_tree,
    readme_after_op_002, render_bundle_from_map, run_smoke_test_fs, workspace_path, write_fs_file,
};

/// Complete trace metadata captured while executing `#351` directly on `RusticFS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fixture5Trace {
    pub space_id: String,
    pub scope: String,
    pub seed: u64,
    pub baseline_snapshot_name: String,
    pub baseline_tree_digest: [u8; 32],
    pub live_broken_tree_digest: [u8; 32],
    pub baseline_smoke: SmokeTestReport,
    pub live_broken_smoke: SmokeTestReport,
    pub reboot_boot_gen: u64,
    pub revived_grants_after_reboot: usize,
    pub suspended_missions_on_reboot: Vec<u64>,
    pub operations: Vec<OperationRecord>,
    pub preimages: BTreeMap<ObjectRevKey, Vec<u8>>,
    pub live_revisions: BTreeMap<String, PinnedObjectState>,
}

impl Fixture5Trace {
    /// Loads every recorded `#351` operation into a fresh [`ImpactGraph`].
    pub fn build_impact_graph(&self) -> Result<ImpactGraph, ImpactError> {
        let mut graph = ImpactGraph::new(&self.space_id)?;
        for op in &self.operations {
            graph.add_operation(op.clone())?;
        }
        Ok(graph)
    }
}

/// Executes the full `#351` trace directly on a real `RusticFs<MemoryBlockDevice>` volume.
pub fn build_fixture5_on_rusticfs(
    seed: u64,
) -> Result<(RusticFs<MemoryBlockDevice>, Fixture5Trace), FixtureError> {
    build_fixture5_on_rusticfs_with_blocks(seed, DEFAULT_VOLUME_BLOCKS)
}

/// Variant of [`build_fixture5_on_rusticfs`] with a caller-chosen 4 KiB block count.
pub fn build_fixture5_on_rusticfs_with_blocks(
    seed: u64,
    total_blocks: u64,
) -> Result<(RusticFs<MemoryBlockDevice>, Fixture5Trace), FixtureError> {
    let scope = DEFAULT_WORKSPACE_SCOPE;
    let space_id = FIXTURE5_SPACE_ID;
    let dev = MemoryBlockDevice::new(total_blocks as usize);
    let mut fs = RusticFs::format(dev, total_blocks)?;
    let mut tick = 10u64;

    fs.mkdir(scope, tick)?;
    tick += 1;
    fs.mkdir(&workspace_path(scope, "docs"), tick)?;
    tick += 1;
    fs.mkdir(&workspace_path(scope, "dist"), tick)?;
    tick += 1;

    // 1. Baseline ("A" compatible dependency + 5 baseline docs + fresh A-rendered dist/bundle.txt).
    let mut base_map = baseline_docs(seed);
    base_map.insert(
        DEPS_REL_PATH.to_string(),
        make_deps_toml(DepVersion::A, seed),
    );
    let base_bundle = render_bundle_from_map(&base_map)?;
    base_map.insert(BUNDLE_REL_PATH.to_string(), base_bundle);

    let mut cur_state: BTreeMap<String, PinnedObjectState> = BTreeMap::new();
    let mut preimages: BTreeMap<ObjectRevKey, Vec<u8>> = BTreeMap::new();

    for (rel, content) in &base_map {
        let abs = workspace_path(scope, rel);
        let st = write_fs_file(&mut fs, TreeRef::Live, &abs, content.as_bytes(), tick)?;
        tick += 1;
        let digest = sha256(content.as_bytes());
        let key = ObjectRevKey::new(st.ino, st.generation);
        preimages.insert(key, content.as_bytes().to_vec());
        cur_state.insert(
            rel.clone(),
            PinnedObjectState {
                path: abs,
                object_id: st.ino,
                revision: st.generation,
                digest,
            },
        );
    }

    fs.snapshot_create(BASELINE_SNAPSHOT_NAME, tick)?;
    tick += 1;

    let baseline_bytes = read_workspace_tree(&fs, TreeRef::Live, scope)?;
    let baseline_tree_digest = compute_tree_digest(&baseline_bytes);
    let baseline_smoke = run_smoke_test_fs(&fs, TreeRef::Live, scope)?;
    if !baseline_smoke.passed {
        return Err(FixtureError::RebootInvariantFailed(
            "baseline fixture failed smoke test".into(),
        ));
    }

    let mut operations = Vec::new();

    // 2. Mission 1 / op_001: write incompatible dependency B into deps.toml.
    let deps_before = cur_state[DEPS_REL_PATH].clone();
    let deps_b = make_deps_toml(DepVersion::B, seed);
    let deps_abs = workspace_path(scope, DEPS_REL_PATH);
    let st_op1 = write_fs_file(&mut fs, TreeRef::Live, &deps_abs, deps_b.as_bytes(), tick)?;
    tick += 1;
    let deps_after = PinnedObjectState {
        path: deps_abs.clone(),
        object_id: st_op1.ino,
        revision: st_op1.generation,
        digest: sha256(deps_b.as_bytes()),
    };
    cur_state.insert(DEPS_REL_PATH.to_string(), deps_after.clone());

    operations.push(OperationRecord {
        op_id: "op_001".into(),
        seq: 1,
        space_id: space_id.into(),
        intent_id: Some("intent_001".into()),
        mission_id: Some("mission_1".into()),
        attempt_id: "att_001".into(),
        actor: "agent_worker_1".into(),
        action_kind: "dependency_select".into(),
        recovery_class: RecoveryClass::ScopedSnapshotRestore,
        adapter_id: None,
        adapter_version: None,
        produced_tool_env: None,
        consumed_tool_envs: Vec::new(),
        inputs: vec![ObjectRevRef::input(
            ObjectRevKey::new(deps_before.object_id, deps_before.revision),
            &deps_abs,
            deps_before.digest,
        )],
        outputs: vec![ObjectRevRef::output(
            ObjectRevKey::new(deps_after.object_id, deps_after.revision),
            &deps_abs,
            deps_after.digest,
            Some(ObjectRevKey::new(
                deps_before.object_id,
                deps_before.revision,
            )),
            Some(deps_before.digest),
        )],
        control_deps: Vec::new(),
        missing_read_edges: false,
        evidence_ref: format!(
            "journal:seq=1;snap={BASELINE_SNAPSHOT_NAME};rev={}",
            deps_after.revision
        ),
        external_destination: None,
        description: "Select incompatible dependency version B in deps.toml".into(),
    });

    // 3. Mission 1 / op_002: independently edit README.md (same mission_1, zero causal edge).
    let readme_before = cur_state[README_REL_PATH].clone();
    let readme_new = readme_after_op_002(seed);
    let readme_abs = workspace_path(scope, README_REL_PATH);
    let st_op2 = write_fs_file(
        &mut fs,
        TreeRef::Live,
        &readme_abs,
        readme_new.as_bytes(),
        tick,
    )?;
    tick += 1;
    let readme_after = PinnedObjectState {
        path: readme_abs.clone(),
        object_id: st_op2.ino,
        revision: st_op2.generation,
        digest: sha256(readme_new.as_bytes()),
    };
    cur_state.insert(README_REL_PATH.to_string(), readme_after.clone());

    operations.push(OperationRecord {
        op_id: "op_002".into(),
        seq: 2,
        space_id: space_id.into(),
        intent_id: Some("intent_001".into()),
        mission_id: Some("mission_1".into()),
        attempt_id: "att_001".into(),
        actor: "agent_worker_1".into(),
        action_kind: "doc_edit".into(),
        recovery_class: RecoveryClass::DirectInverse,
        adapter_id: None,
        adapter_version: None,
        produced_tool_env: None,
        consumed_tool_envs: Vec::new(),
        inputs: vec![ObjectRevRef::input(
            ObjectRevKey::new(readme_before.object_id, readme_before.revision),
            &readme_abs,
            readme_before.digest,
        )],
        outputs: vec![ObjectRevRef::output(
            ObjectRevKey::new(readme_after.object_id, readme_after.revision),
            &readme_abs,
            readme_after.digest,
            Some(ObjectRevKey::new(
                readme_before.object_id,
                readme_before.revision,
            )),
            Some(readme_before.digest),
        )],
        control_deps: Vec::new(),
        missing_read_edges: false,
        evidence_ref: format!("journal:seq=2;rev={}", readme_after.revision),
        external_destination: None,
        description: "Edit README.md independently inside mission_1".into(),
    });

    // 4. Mission 2 / op_003: render dist/bundle.txt from deps.toml (B) + 3 docs.
    let bundle_before = cur_state[BUNDLE_REL_PATH].clone();
    let mut render_inputs_utf8 = BTreeMap::new();
    let mut op3_inputs = Vec::new();
    for &rel in RENDERER_INPUT_PATHS {
        let abs = workspace_path(scope, rel);
        let raw = read_fs_file(&fs, TreeRef::Live, &abs)?;
        let text = String::from_utf8(raw).map_err(|_| FixtureError::InvalidUtf8(abs.clone()))?;
        render_inputs_utf8.insert(rel.to_string(), text);
        let st = &cur_state[rel];
        op3_inputs.push(ObjectRevRef::input(
            ObjectRevKey::new(st.object_id, st.revision),
            &st.path,
            st.digest,
        ));
    }
    let rendered_b = render_bundle_from_map(&render_inputs_utf8)?;
    let bundle_abs = workspace_path(scope, BUNDLE_REL_PATH);
    let st_op3 = write_fs_file(
        &mut fs,
        TreeRef::Live,
        &bundle_abs,
        rendered_b.as_bytes(),
        tick,
    )?;
    tick += 1;
    let bundle_after = PinnedObjectState {
        path: bundle_abs.clone(),
        object_id: st_op3.ino,
        revision: st_op3.generation,
        digest: sha256(rendered_b.as_bytes()),
    };
    cur_state.insert(BUNDLE_REL_PATH.to_string(), bundle_after.clone());

    operations.push(OperationRecord {
        op_id: "op_003".into(),
        seq: 3,
        space_id: space_id.into(),
        intent_id: Some("intent_001".into()),
        mission_id: Some("mission_2".into()),
        attempt_id: "att_002".into(),
        actor: "agent_worker_2".into(),
        action_kind: "render_artifact".into(),
        recovery_class: RecoveryClass::DeterministicReplay,
        adapter_id: Some(RENDER_BUNDLE_ADAPTER_ID.into()),
        adapter_version: Some(RENDER_BUNDLE_ADAPTER_VERSION.into()),
        produced_tool_env: None,
        consumed_tool_envs: Vec::new(),
        inputs: op3_inputs,
        outputs: vec![ObjectRevRef::output(
            ObjectRevKey::new(bundle_after.object_id, bundle_after.revision),
            &bundle_abs,
            bundle_after.digest,
            Some(ObjectRevKey::new(
                bundle_before.object_id,
                bundle_before.revision,
            )),
            Some(bundle_before.digest),
        )],
        control_deps: Vec::new(),
        missing_read_edges: false,
        evidence_ref: format!(
            "journal:seq=3;adapter={}@{};rev={}",
            RENDER_BUNDLE_ADAPTER_ID, RENDER_BUNDLE_ADAPTER_VERSION, bundle_after.revision
        ),
        external_destination: None,
        description:
            "Render dist/bundle.txt from deps.toml (B) and docs/{intro,architecture,guide}.md"
                .into(),
    });

    // 5. Human op_004: edit unrelated docs/notes.md.
    let notes_before = cur_state[NOTES_REL_PATH].clone();
    let notes_new = notes_after_op_004(seed);
    let notes_abs = workspace_path(scope, NOTES_REL_PATH);
    let st_op4 = write_fs_file(
        &mut fs,
        TreeRef::Live,
        &notes_abs,
        notes_new.as_bytes(),
        tick,
    )?;
    tick += 1;
    let notes_after = PinnedObjectState {
        path: notes_abs.clone(),
        object_id: st_op4.ino,
        revision: st_op4.generation,
        digest: sha256(notes_new.as_bytes()),
    };
    cur_state.insert(NOTES_REL_PATH.to_string(), notes_after.clone());

    operations.push(OperationRecord {
        op_id: "op_004".into(),
        seq: 4,
        space_id: space_id.into(),
        intent_id: None,
        mission_id: None,
        attempt_id: "att_human_001".into(),
        actor: "human".into(),
        action_kind: "doc_edit".into(),
        recovery_class: RecoveryClass::DirectInverse,
        adapter_id: None,
        adapter_version: None,
        produced_tool_env: None,
        consumed_tool_envs: Vec::new(),
        inputs: vec![ObjectRevRef::input(
            ObjectRevKey::new(notes_before.object_id, notes_before.revision),
            &notes_abs,
            notes_before.digest,
        )],
        outputs: vec![ObjectRevRef::output(
            ObjectRevKey::new(notes_after.object_id, notes_after.revision),
            &notes_abs,
            notes_after.digest,
            Some(ObjectRevKey::new(
                notes_before.object_id,
                notes_before.revision,
            )),
            Some(notes_before.digest),
        )],
        control_deps: Vec::new(),
        missing_read_edges: false,
        evidence_ref: format!("journal:seq=4;rev={}", notes_after.revision),
        external_destination: None,
        description: "Human edits unrelated docs/notes.md before reboot".into(),
    });

    // 6. Human op_005: add 6th file docs/changelog.md.
    let changelog_new = changelog_after_op_005(seed);
    let changelog_abs = workspace_path(scope, CHANGELOG_REL_PATH);
    let st_op5 = write_fs_file(
        &mut fs,
        TreeRef::Live,
        &changelog_abs,
        changelog_new.as_bytes(),
        tick,
    )?;
    tick += 1;
    let changelog_after = PinnedObjectState {
        path: changelog_abs.clone(),
        object_id: st_op5.ino,
        revision: st_op5.generation,
        digest: sha256(changelog_new.as_bytes()),
    };
    cur_state.insert(CHANGELOG_REL_PATH.to_string(), changelog_after.clone());

    operations.push(OperationRecord {
        op_id: "op_005".into(),
        seq: 5,
        space_id: space_id.into(),
        intent_id: None,
        mission_id: None,
        attempt_id: "att_human_002".into(),
        actor: "human".into(),
        action_kind: "doc_create".into(),
        recovery_class: RecoveryClass::DirectInverse,
        adapter_id: None,
        adapter_version: None,
        produced_tool_env: None,
        consumed_tool_envs: Vec::new(),
        inputs: Vec::new(),
        outputs: vec![ObjectRevRef::output(
            ObjectRevKey::new(changelog_after.object_id, changelog_after.revision),
            &changelog_abs,
            changelog_after.digest,
            None,
            None,
        )],
        control_deps: Vec::new(),
        missing_read_edges: false,
        evidence_ref: format!("journal:seq=5;rev={}", changelog_after.revision),
        external_destination: None,
        description: "Human creates sixth file docs/changelog.md before reboot".into(),
    });

    // 7. op_006: Simulated reboot boundary — sync, unmount, remount RusticFS, and run ADR-0002 boot
    //    reconciliation proving 0 revived grants and Suspended missions.
    fs.sync()?;
    let block_dev = fs.into_device();
    let fs = RusticFs::mount(block_dev)?;
    fs.fsck()?;

    let mut active_missions = vec![
        MissionRecord::open(NewMissionParams {
            id: 1,
            branch_id: 101,
            name: "mission_1".into(),
            scope: scope.into(),
            owner: SubjectId::new(1, 1001),
            session_id: Some(1),
            created_tick: 10,
            expires_tick: Some(500),
            max_steps: 32,
            egress_policy: MissionEgressPolicy::Deny,
            egress_applied: false,
            grant_ids: vec![GrantId(7001), GrantId(7002)],
            comment: "fixture5 mission 1".into(),
        })
        .map_err(|_| FixtureError::RebootInvariantFailed("mission_1 open failed".into()))?,
        MissionRecord::open(NewMissionParams {
            id: 2,
            branch_id: 102,
            name: "mission_2".into(),
            scope: scope.into(),
            owner: SubjectId::new(1, 1002),
            session_id: Some(2),
            created_tick: 15,
            expires_tick: Some(500),
            max_steps: 32,
            egress_policy: MissionEgressPolicy::Deny,
            egress_applied: false,
            grant_ids: vec![GrantId(7003)],
            comment: "fixture5 mission 2".into(),
        })
        .map_err(|_| FixtureError::RebootInvariantFailed("mission_2 open failed".into()))?,
    ];
    let reconcile_report =
        reconcile_missions(&mut active_missions, &[], ReconcileTrigger::Boot, tick);
    let revived_grants_after_reboot: usize =
        active_missions.iter().map(|m| m.grant_ids.len()).sum();
    if revived_grants_after_reboot != 0
        || active_missions
            .iter()
            .any(|m| m.state != MissionState::Suspended)
    {
        return Err(FixtureError::RebootInvariantFailed(
            "boot reconciliation failed ADR-0002 zero-revived-grant invariant".into(),
        ));
    }

    operations.push(OperationRecord {
        op_id: "op_006".into(),
        seq: 6,
        space_id: space_id.into(),
        intent_id: None,
        mission_id: None,
        attempt_id: "att_sys_reboot".into(),
        actor: "system".into(),
        action_kind: "reboot_marker".into(),
        recovery_class: RecoveryClass::Irreversible,
        adapter_id: None,
        adapter_version: None,
        produced_tool_env: None,
        consumed_tool_envs: Vec::new(),
        inputs: Vec::new(),
        outputs: Vec::new(),
        control_deps: Vec::new(),
        missing_read_edges: false,
        evidence_ref: "journal:seq=6;boot_gen=2;revived_grants=0".into(),
        external_destination: None,
        description: "Simulated reboot boundary: RusticFS remounted, 0 revived grants".into(),
    });

    let live_bytes = read_workspace_tree(&fs, TreeRef::Live, scope)?;
    let live_broken_tree_digest = compute_tree_digest(&live_bytes);
    let live_broken_smoke = run_smoke_test_fs(&fs, TreeRef::Live, scope)?;
    let live_revisions = cur_state
        .into_values()
        .map(|st| (st.path.clone(), st))
        .collect();

    Ok((
        fs,
        Fixture5Trace {
            space_id: space_id.into(),
            scope: scope.into(),
            seed,
            baseline_snapshot_name: BASELINE_SNAPSHOT_NAME.into(),
            baseline_tree_digest,
            live_broken_tree_digest,
            baseline_smoke,
            live_broken_smoke,
            reboot_boot_gen: 2,
            revived_grants_after_reboot,
            suspended_missions_on_reboot: reconcile_report.suspended_missions,
            operations,
            preimages,
            live_revisions,
        },
    ))
}
