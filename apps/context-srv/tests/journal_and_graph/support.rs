// SPDX-License-Identifier: Apache-2.0
//! Shared test doubles and builders for `apps/context-srv` integration tests.

use std::collections::BTreeMap;

use rustic_context_srv::{
    AttestationKind, CONTEXT_ENGINE_SERVICE_NAME, CausalJournal, ContextServer, EdgeKind,
    EffectClass, EvidenceKind, FsObjectSnapshot, FsStateOracle, JournalActionKind, NewEdgeRequest,
    NewEvidenceRequest, NewNodeRequest, NodeKind, ObjectRevRef, PrepareOpRequest, SemanticGraph,
};
use rustic_rbus::{
    ActionMask, AutonomyMode, CallRequest, CallResponse, ConfirmationPolicy, ForwardedCall,
    GrantIssuePayload, ResourceScope, SubjectId, Value,
};
use rustic_rbus_broker::dynamic_services::CallDispatch;
use rustic_rbus_broker::engine::{BrokerEngine, BrokerFs, CallerContext};
use rustic_sdk::vfs::{DiffEntry, DirEntry, SnapshotInfo, Stat, VfsError};

pub fn s(v: &str) -> String {
    String::from(v)
}

pub fn sv(k: &str, v: &str) -> (String, Value) {
    (s(k), Value::Str(s(v)))
}

pub fn uv(k: &str, v: u64) -> (String, Value) {
    (s(k), Value::U64(v))
}

pub fn bv(k: &str, v: bool) -> (String, Value) {
    (s(k), Value::Bool(v))
}

#[derive(Default)]
pub struct MemoryFsOracle(BTreeMap<(String, String), FsObjectSnapshot>);

impl MemoryFsOracle {
    pub fn put(&mut self, ws: &str, path: &str, obj: &str, revision: u64, sha: &str) {
        self.0.insert(
            (s(ws), s(path)),
            FsObjectSnapshot {
                object_id: s(obj),
                revision,
                content_sha256: s(sha),
            },
        );
    }

    pub fn remove(&mut self, ws: &str, path: &str) {
        self.0.remove(&(s(ws), s(path)));
    }
}

impl FsStateOracle for MemoryFsOracle {
    fn inspect(&self, ws: &str, path: &str) -> Option<FsObjectSnapshot> {
        self.0.get(&(s(ws), s(path))).cloned()
    }
}

pub struct NullBrokerFs;

impl BrokerFs for NullBrokerFs {
    fn read_file(&mut self, _: &str) -> Result<Vec<u8>, VfsError> {
        Err(VfsError::NotFound)
    }
    fn write_file(&mut self, _: &str, _: &[u8], _: bool) -> Result<(), VfsError> {
        Ok(())
    }
    fn readdir(&mut self, _: &str) -> Result<Vec<DirEntry>, VfsError> {
        Ok(Vec::new())
    }
    fn stat(&mut self, _: &str) -> Result<Stat, VfsError> {
        Err(VfsError::NotFound)
    }
    fn mkdir(&mut self, _: &str) -> Result<u64, VfsError> {
        Ok(1)
    }
    fn unlink(&mut self, _: &str) -> Result<(), VfsError> {
        Err(VfsError::NotFound)
    }
    fn snap_create(&mut self, _: &str, _: &str) -> Result<(u64, u64), VfsError> {
        Err(VfsError::Unsupported)
    }
    fn snap_list(&mut self, _: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
        Ok(Vec::new())
    }
    fn snap_diff(
        &mut self,
        _: &str,
        _: Option<&str>,
        _: Option<&str>,
    ) -> Result<Vec<DiffEntry>, VfsError> {
        Ok(Vec::new())
    }
    fn snap_rollback(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
        Err(VfsError::Unsupported)
    }
    fn snap_delete(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
        Err(VfsError::Unsupported)
    }
    fn vault_unlock(&mut self, _: &str) -> Result<(bool, u64), VfsError> {
        Err(VfsError::Unsupported)
    }
    fn vault_lock(&mut self) -> Result<u64, VfsError> {
        Err(VfsError::Unsupported)
    }
    fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError> {
        Ok((false, false, 0))
    }
}

pub fn rev(obj: &str, path: &str, revision: u64, sha: &str) -> ObjectRevRef {
    ObjectRevRef {
        object_id: s(obj),
        path: s(path),
        revision,
        content_sha256: s(sha),
    }
}

pub fn prep(
    ws: &str,
    obj: &str,
    path: &str,
    kind: JournalActionKind,
    tick: u64,
) -> PrepareOpRequest {
    PrepareOpRequest {
        explicit_op_id: None,
        intent_id: Some(7),
        mission_id: Some(11),
        attempt_id: Some(1),
        service: s("vfs"),
        actor: s("worker-a"),
        workspace_id: s(ws),
        object_id: s(obj),
        path: s(path),
        old_path: None,
        action_kind: kind,
        input_revisions: Vec::new(),
        preimage_revision: None,
        planned_output_revision: None,
        effect_class: EffectClass::ScopedSnapshotRestore,
        verifier_ref: None,
        receipt_id: None,
        attestation: AttestationKind::AuthoritativeBoundary,
        tick,
        idempotency_key: None,
        note: None,
    }
}

pub fn prep_2pc(
    j: &mut CausalJournal,
    obj: &str,
    path: &str,
    pre: Option<(u64, &str)>,
    plan: Option<(u64, &str)>,
    kind: JournalActionKind,
    tick: u64,
) -> u64 {
    let mut r = prep("ws-1", obj, path, kind, tick);
    r.preimage_revision = pre.map(|(n, h)| rev(obj, path, n, h));
    r.planned_output_revision = plan.map(|(n, h)| rev(obj, path, n, h));
    j.prepare_op(r).unwrap().op_id().unwrap()
}

#[allow(clippy::too_many_arguments)]
pub fn ev_req(
    proj: &str,
    kind: EvidenceKind,
    actor: &str,
    claim: &str,
    src: &str,
    rev_s: &str,
    env: &str,
    tick: u64,
    v_actor: Option<&str>,
    v_proc: Option<&str>,
    passed: Option<bool>,
) -> NewEvidenceRequest {
    NewEvidenceRequest {
        project_id: s(proj),
        kind,
        actor: s(actor),
        claim: s(claim),
        source_ref: s(src),
        revision: s(rev_s),
        tick,
        environment: s(env),
        verifier_procedure: v_proc.map(s),
        verifier_actor: v_actor.map(s),
        passed,
    }
}

pub fn add_node(g: &mut SemanticGraph, id: &str, kind: NodeKind, label: &str, scope: &str) {
    g.add_node(NewNodeRequest {
        node_id: s(id),
        kind,
        label: s(label),
        space_id: s("ws-main"),
        scope_path: s(scope),
        owner: s("alice"),
        provenance: s(scope),
        revision: s("r1"),
        tick: 1,
    })
    .unwrap();
}

pub fn add_edge(
    g: &mut SemanticGraph,
    from: &str,
    to: &str,
    rel: &str,
    kind: EdgeKind,
    scope: &str,
) -> u64 {
    g.add_link(NewEdgeRequest {
        from_node_id: s(from),
        to_node_id: s(to),
        relation: s(rel),
        kind,
        space_id: s("ws-main"),
        scope_path: s(scope),
        owner: s("alice"),
        provenance: s(scope),
        revision: s("r1"),
        confidence_pct: 90,
        tick: 2,
    })
    .unwrap()
}

pub struct LiveRBus {
    pub engine: BrokerEngine<NullBrokerFs>,
    pub server: ContextServer,
    pub provider: CallerContext,
}

impl LiveRBus {
    pub fn grant(
        &mut self,
        admin: CallerContext,
        subject: SubjectId,
        actions: ActionMask,
        tick: u64,
    ) {
        let payload = GrantIssuePayload {
            subject,
            scope: ResourceScope::Service(s(CONTEXT_ENGINE_SERVICE_NAME)),
            actions,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(100_000),
            snapshot_name: None,
        };
        self.engine
            .handle_grant_issue(admin, payload, tick)
            .unwrap();
    }

    pub fn call(
        &mut self,
        caller: CallerContext,
        action: &str,
        args: Vec<(String, Value)>,
        tick: u64,
    ) -> CallResponse {
        let req = CallRequest {
            service: s(CONTEXT_ENGINE_SERVICE_NAME),
            action: s(action),
            resource: format!("service:{CONTEXT_ENGINE_SERVICE_NAME}"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let CallDispatch::Deferred {
            forward_id,
            correlation_id,
        } = self.engine.handle_call_or_forward(caller, &req, tick, None)
        else {
            panic!("expected CallDispatch::Deferred for {action}");
        };
        let (polled_id, raw) = self
            .engine
            .handle_poll_forward(self.provider, tick, 65_536)
            .unwrap()
            .expect("forwarded call queued");
        assert_eq!(polled_id, forward_id);
        let fwd = ForwardedCall::decode(&raw).unwrap();
        assert_eq!(
            (fwd.forward_id, fwd.correlation_id),
            (forward_id, correlation_id)
        );
        let resp = self.server.handle_forwarded_call(&fwd, tick);
        let len = resp.encode().unwrap().len() as u64;
        let seq = self
            .engine
            .handle_complete_forward(self.provider, forward_id, resp, len, tick)
            .unwrap();
        let done = self.engine.take_completed_forwards();
        assert_eq!((done.len(), done[0].response.audit_seq), (1, seq));
        done.into_iter().next().unwrap().response
    }

    pub fn call_strs(
        &mut self,
        caller: CallerContext,
        action: &str,
        pairs: &[(&str, &str)],
        tick: u64,
    ) -> CallResponse {
        let args = pairs.iter().map(|(k, v)| sv(k, v)).collect();
        self.call(caller, action, args, tick)
    }
}
