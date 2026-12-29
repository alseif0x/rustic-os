// SPDX-License-Identifier: Apache-2.0
//! Standalone Ring-3 Continuum & Context Engine daemon (`context-srv`) serving:
//! - 2PC revision-aware causal journal (`#353`)
//! - Context Engine provenance & compact handoffs (`#252`)
//! - Bounded typed Semantic Relation Graph (`#294`)
//! - ACL-enforced faceted & temporal search (`#256`)
//! - Offline versioned-citation Personal Knowledge Vault (`#347`)
//!
//! Registers dynamically over `M112` `RBus` (`service:context-engine`) with zero
//! kernel dependencies, zero `RusticFS` sector modifications (`ADR-0005`), and
//! zero AI/LLM dependencies (100% compatible with 0% AI Clean Editions).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod context_engine;
pub mod continuum_rpc;
pub mod graph;
pub mod journal;
pub mod knowledge_vault;
pub mod search;
pub mod search_rpc;
pub mod service;

pub use rustic_agent::CallerAuthView;

pub use context_engine::{
    ActivityRecord, CONTEXT_ENGINE_SCHEMA_VERSION, CompactHandoff, ContextEngine,
    ContextEngineError, DecisionRecord, EvidenceItem, EvidenceKind, InvalidationReport,
    NewActivityRequest, NewDecisionRequest, NewEvidenceRequest, NewNextActionRequest,
    NewOpenQuestionRequest, NewProjectRequest, NextAction, OpenQuestion, ProjectContextView,
    ProjectRecord, UserCorrectionRequest, scrub_text,
};
pub use graph::{
    ArchivePreview, CorrectEdgeRequest, EdgeKind, GraphError, HARD_MAX_DEPTH, HARD_MAX_RESULTS,
    HARD_MAX_VISITED, InvalidateRebuildReport, NewEdgeRequest, NewNodeRequest, NodeKind,
    RelationEdge, RelationNode, SEMANTIC_GRAPH_SCHEMA_VERSION, SemanticGraph,
    SharedDependencyWarning, TraversalBounds, TraversalMode, TraversalQuery, TraversalResult,
    TraversedNode,
};
pub use journal::{
    AttestationKind, CAUSAL_JOURNAL_SCHEMA_VERSION, CausalJournal, CausalRelation, CommitOutcome,
    CommitPhase, EffectClass, FsObjectSnapshot, FsStateOracle, JournalActionKind, JournalError,
    JournalMetrics, JournalOperation, JournalQuery, MissingObservationGap, ObjectRevRef,
    PrepareOpRequest, PrepareOutcome, StartupReconcileReport, UninstrumentedWriteMarker,
    derive_unique_object_id, parse_journal, serialize_journal,
};
pub use service::{
    CONTEXT_ENGINE_SERVICE_NAME, CONTEXT_ENGINE_SERVICE_VERSION, ContextServer,
    context_engine_service_desc,
};

/// Ring-3 entry point for `/bin/context-srv.elf`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn run(rbus_ep: u64, arg_vmo: u64, arg_len: u64) -> u64 {
    service::run(rbus_ep, arg_vmo, arg_len)
}

/// Host fallback entry point (not invoked in Ring-3).
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn run(_rbus_ep: u64, _arg_vmo: u64, _arg_len: u64) -> u64 {
    0
}
