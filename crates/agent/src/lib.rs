// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` persistent mission state machine, quotas, atomic `/var/agents/missions`
//! metadata store, boot/rollback reconciliation, side-by-side visual diff helpers, and
//! agent session identity, mandatory TTL, `/etc/agents/policy`, and staged stop primitives.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod approval;
pub mod attention_router;
pub mod autonomy_presets;
mod context_cursor;
pub mod context_deltas;
pub mod continuum_privacy;
pub mod contract;
mod contract_render;
pub mod decision_inbox;
pub mod diff;
pub mod intent;
pub mod intent_planner;
pub mod limits;
pub mod living_objects;
pub mod mission;
pub mod object_offer;
pub mod policy;
mod receipt_render;
pub mod receipts;
pub mod reconcile;
pub mod run;
pub mod session;
pub mod shadow_mode;
pub mod spaces;
pub mod stop;
pub mod store;

pub use approval::{
    APPROVAL_WAIT_MAX_WAIT_S, APPROVAL_WAIT_RECOMMENDED_POLL_MS, ApprovalDecisionKind,
    ApprovalError, ApprovalPrecondition, ApprovalStatus, DEFAULT_APPROVAL_SHOW_MAX_BYTES,
    ExactApprovalRecord, MAX_AGENT_REASON_LEN, MAX_APPROVAL_LIST_PREVIEW_LEN,
    MAX_APPROVAL_PREVIEW_LEN, MAX_APPROVAL_SHOW_MAX_BYTES, MAX_DECISION_COMMENT_LEN,
    NewExactApprovalParams, SHORT_CODE_LEN, compute_short_code, hex_encode_digest,
    sanitize_approval_text,
};
pub use attention_router::{
    ATTENTION_ROUTER_SCHEMA, AttentionError, AttentionItem, AttentionMetrics, AttentionPriority,
    AttentionRouter, BranchStatus, BranchWorkScheduler, BypassReason, ComparisonScenario,
    DEFAULT_FOCUS_DURATION_TICKS, DEFAULT_FOCUS_QUEUE_CAPACITY,
    DEFAULT_MODEL_NOTIFICATION_EXPOSURE_ALLOWED, DeliveryDisposition, DraftPin,
    FocusComparisonReport, FocusMode, FocusProjectProfile, FocusSession, FocusStartOptions,
    HandoffSummary, LiveDecisionCheck, MAX_ATTENTION_TEXT_LEN, MAX_FOCUS_DURATION_TICKS,
    MAX_FOCUS_QUEUE_CAPACITY, PendingHandoffDecision, PlanQuestionContext, PlanQuestionFixtures,
    QuestionCategory, QuestionTiming, QueuedAttentionEntry, RevalidationStatus, UpfrontAnswer,
    UpfrontQuestion, UpfrontQuestionPlan, WorkBranch, WorkBranchSummary,
    compare_focus_vs_immediate, extract_upfront_questions, extract_upfront_questions_from_fixture,
    verify_answers_against_draft,
};

pub use context_deltas::{
    ALL_CONTEXT_KINDS_MASK, CONTEXT_DELTA_SCHEMA_VERSION, ChangesSinceOutcome, ContextDeltaLog,
    ContextEvent, ContextEventKind, ContextSnapshot, DEFAULT_CONTEXT_RING_CAPACITY, DeltaPage,
    FILE_CONTEXT_KINDS_MASK, MAX_CONTEXT_SUMMARY_CHARS, MAX_DELTA_PAGE_LIMIT,
    MAX_DELTA_RESPONSE_BYTES, MAX_SNAPSHOT_ENTRIES, NewContextEvent, ParsedCursor, ResyncReason,
    SnapshotObject, compute_object_ref, fnv1a_64, is_vault_context_path, sanitize_context_summary,
};

pub use continuum_privacy::{
    AuditObligationKind, AuditObligationLink, CONTINUUM_PRIVACY_SCHEMA_VERSION, CallerAuthView,
    CaptureEventInput, CaptureOutcome, CaptureSourceKind, CausalGraphNode, CompactInterruptPoint,
    CompactionPhase, CompactionReport, ContinuumPrivacyPolicy, ContinuumPrivacyStore,
    CoverageLossReason, DerivedCacheInput, DerivedCacheView, EvidenceGap, ExclusionReason,
    GapReason, JOURNAL_ENTRY_OVERHEAD_BYTES, JournalEntry, JournalOpKind, JournalViewEntry,
    LiveWorkspaceFile, MAX_EVIDENCE_GAPS, MAX_METADATA_NOTE_LEN, MAX_SCOPES_PER_POLICY,
    MAX_SPACE_ID_LEN, MAX_SYNTHETIC_MARKERS, ManualFileOpKind, ManualFileOpReceipt,
    ManualFileOpRequest, NewRecoveryPlanParams, PINNED_REVISION_OVERHEAD_BYTES, PinRevisionRequest,
    PinnedRevision, PinnedRevisionView, PrivacyError, PromotionCheckResult, RebootRecoveryReport,
    RecoveryPlan, RecoveryPlanState, RedactedDiagnosticsExport, RevisionExpirationReport,
    RevocationInvalidationReport, contains_sensitive_marker, evaluate_capture_eligibility,
    execute_manual_file_op_allowed, is_hard_excluded_path, redact_continuum_text,
};

pub use contract::{
    AgentContract, CONTRACT_SCHEMA_VERSION, CancelMidwayReport, CompletedEffectRecord,
    ContractAmendment, ContractAmendmentRequest, ContractError, ContractStatus,
    DispatchAuthorization, DispatchRequest, MAX_CONTRACT_AMENDMENTS, MAX_CONTRACT_TEXT_LEN,
    MAX_CONTRACT_TIME_LIMIT_MS, NewAgentContractParams, SubagentContractParams, authorize_dispatch,
    compute_plan_digest, derive_subagent_contract, format_money_minor, render_contract_preview,
    render_contract_vs_receipts,
};

pub use decision_inbox::{
    AllowedResponder, CancelBehavior, CancelDecisionReport, DECISION_INBOX_SCHEMA, DecisionChoice,
    DecisionError, DecisionGroup, DecisionInbox, DecisionRequest, DecisionResolution,
    DecisionRiskLevel, DecisionRoute, DecisionState, DeliveryResult, ExecuteChoiceReport,
    GROUPED_NEVER_MERGES_GRANTS, MAX_DECISION_CHOICES, MAX_DECISION_GROUPS, MAX_DECISION_REQUESTS,
    MAX_DECISION_TEXT_LEN, MAX_INBOX_PERSIST_BYTES, NewDecisionRequestParams, PolicyRoutineCheck,
    RECOMMENDATION_GRANTS_AUTHORITY, RebootInboxReport, ResolutionOutcome, ResolveDecisionInput,
    ResponderKind, SubmitDecisionOutcome, compute_decision_content_digest,
    parse_allowed_responders, parse_decision_choices_spec, parse_inbox, serialize_inbox,
};
pub use diff::{
    MAX_DIFF_LINE_LEN, MAX_DIFF_LINES, SideBySideDiff, SideBySideRow, compute_side_by_side_diff,
};
pub use intent::{
    AttemptState, CancelIntentOutcome, CreateIntentOutcome, DEFAULT_INTENT_RETRY_LIMIT,
    DEFAULT_INTENT_TIME_LIMIT_MS, EventEvaluation, HandoffOutcome, INTENT_SCHEMA_VERSION,
    IncomingEvent, IntentAttempt, IntentError, IntentId, IntentLimits, IntentRecord,
    IntentRecoveryReport, IntentState, IntentStore, MAX_ATTEMPTS_PER_INTENT, MAX_BACKOFF_TICKS,
    MAX_BLOCKERS_PER_INTENT, MAX_CONSUMED_EVENT_IDS, MAX_IDLE_WAKEUPS, MAX_INTENT_IDEMPOTENCY_KEYS,
    MAX_INTENT_TEXT_LEN, MAX_INTENT_TIME_LIMIT_MS, MAX_LINKED_MISSIONS, MAX_RETAINED_INTENTS,
    MAX_SCOPES_PER_INTENT, MAX_SUCCESS_CHECKS, NewIntentParams, NewWaitCheckpointParams,
    PauseIntentOutcome, PendingTransition, ResumeIntentOutcome, ResumePolicy, ServiceLease,
    WaitCheckpoint, WaitEventKind, WaitPredicate, compute_next_backoff_ticks,
    contains_forbidden_secret_or_grant, independent_step_allowed, is_coarse_tier_token,
    parse_intent_store, recover_store_from_text, redact_intent_text, serialize_intent_store,
    validate_scope_reference,
};
pub use intent_planner::{
    ActionEffectKind, ActionNode, DisambiguationChoice, DraftDeliveryState, DraftGoalProposal,
    ExecutionPlan, ExecutionProgress, ExecutionReport, ExecutionStatus, GoalConstraints, GoalInput,
    INTENT_PLANNER_SCHEMA, InformationFlow, IntentGoal, LocalityPolicy, MAX_ACTION_NODES,
    MAX_GOAL_TEXT_LEN, MAX_PLAN_STEPS, MAX_SOLVER_EXPANSIONS, MIME_ENVELOPE_OVERHEAD_BYTES,
    MIME_PART_HEADER_OVERHEAD_BYTES, MimeSizeBreakdown, MissionBranchStore,
    NaturalLanguageProposal, OutputVerificationReport, PHOTO_FIXTURE_COUNT, PhotoEmailDraftRequest,
    PhotoFixture, PhotoHeader, PlanConsent, PlanError, PlanExecError, PlanStep, StagedEmailDraft,
    StagedFile, StepDispatchOutput, StepExecutionRecord, StepIdempotencyLedger, StructuredGoalForm,
    TradeoffAlternative, compute_intent_plan_digest, compute_mime_base64_size,
    execute_plan_in_branch, execute_plan_in_branch_with, generate_200_photo_fixtures,
    parse_photo_fixture_header, plan_email_photo_draft, plan_goal, propose_structured_goal_from_nl,
    register_photo_email_handlers, transcode_photo_deterministic,
};
pub use limits::{
    AGGREGATE_DISK_PCT, DEFAULT_MISSION_STEPS, MAX_MISSION_COMMENT_LEN, MAX_MISSION_NAME_LEN,
    MAX_MISSION_STEP_LOG, MAX_MISSION_STEPS, MAX_OPEN_MISSIONS, MAX_OPEN_MISSIONS_PER_SUBJECT,
    MAX_RETAINED_MISSIONS, MAX_REVIEW_BYTES, MAX_REVIEW_FILES, PER_MISSION_DISK_PCT, QuotaError,
    ReviewSummary, branch_limits_for_volume, check_open_mission_quota, check_review_limits,
};
pub use living_objects::{
    ActionPickerEntry, ActionPickerView, CacheInvalidationReport, CollisionResolution,
    CollisionWarning, ContentDetection, ContentType, DisabledReason, DuplicateInvoiceMatch,
    EffectClass, ExecutionLocation, FieldCitation, InvoiceComparison, InvoiceDocument,
    InvoiceLineDiff, InvoiceLineItem, LIVING_OBJECTS_MAX_SCHEMA_VERSION,
    LIVING_OBJECTS_MIN_SCHEMA_VERSION, LIVING_OBJECTS_SCHEMA, LivingActionGrant,
    LivingActionOutcome, LivingActionPreview, LivingObjectError, LivingObjectRegistry,
    MAX_HANDLER_TEXT_LEN, MAX_REGISTERED_HANDLERS, MAX_SELECTION_OBJECTS, MAX_SNIFF_BYTES,
    ObjectHandlerDesc, ObjectMetaTag, PickerLatencyReport, PreferredHandlerPolicy, ScopedObject,
    TrackedFolderStore, UncertaintyMarker, compare_invoices, detect_content_type,
    detect_duplicate_invoices, discover_object_actions, dispatch_living_action, extract_invoice,
    measure_picker_latency, preview_living_action,
};
pub use mission::{
    AGENTS_DIR, MISSIONS_DIR, MissionEgressPolicy, MissionError, MissionId, MissionRecord,
    MissionState, NewMissionParams, ReconcileStatus, VAR_DIR, compute_review_digest,
    mission_branch_root, mission_vfs_path, path_within_scope, sanitize_mission_comment,
    sanitize_mission_name, validate_mission_scope,
};
pub use object_offer::{
    AnchoredPatch, DEFAULT_FOLDER_MAX_ENTRIES, DiagnosticAdapter, DiagnosticInput, DiagnosticItem,
    DlpDirection, DlpFinding, DlpFindingKind, DlpGate, DlpScanResult, DlpSeverity, EditorDocument,
    EditorParagraph, EditorSelectionAdapter, FolderAdapterConfig, FolderEntry,
    FolderPreviewAdapter, MAX_FOLDER_ENTRIES_HARD_CAP, MAX_OFFER_BYTES, MAX_OFFER_META_LEN,
    NewObjectOfferParams, OBJECT_OFFER_SCHEMA, ObjectOffer, OfferDestination, OfferError,
    OfferGrant, OfferMode, OfferPayloadPreview, OfferRepresentation, PatchApplyOutcome,
    PatchConflict, PatchDecision, PatchHunk, PatchPreview, TableColumn, TableDocument,
    TwoDocComparisonAdapter, apply_anchored_patch, instructions_cannot_grant_authority,
    preview_anchored_patch, preview_object_offer,
};
pub use policy::{
    AGENT_POLICY_FORMAT, AGENT_POLICY_PATH, AgentPolicy, MAX_POLICY_BYTES, MAX_POLICY_RULES,
    PolicyError, PolicyRule, PolicyScope, format_action_mask, parse_policy, parse_policy_bytes,
    render_policy,
};
pub use receipts::{
    BuildExitCheck, DestinationObservation, FileChangeCheck, MAX_RECEIPT_TEXT_LEN,
    MAX_RETAINED_RECEIPTS, MAX_SKIPPED_STEPS, MockDeployTarget, NewProofReceiptParams,
    ProofReceipt, RECEIPT_SCHEMA_VERSION, ReceiptError, ReceiptLedger, ReceiptState,
    SkippedStepRecord, TestResultCheck, VerificationMethod, export_redacted_receipts,
    redact_receipt, redact_sensitive_text, render_receipt_summary, verify_build_exit_status,
    verify_file_change, verify_test_result,
};
pub use reconcile::{
    MismatchKind, MissionMismatch, OrphanBranch, ReconcileReport, ReconcileTrigger,
    reconcile_missions,
};
pub use run::{
    AppendOutputOutcome, CancelRunOutcome, DEFAULT_RUN_OUTPUT_SLICE_BYTES, DEFAULT_RUN_TIMEOUT_S,
    MAX_CONCURRENT_RUNS_GLOBAL, MAX_CONCURRENT_RUNS_PER_MISSION, MAX_FLOOD_WRITES_AFTER_CAP,
    MAX_RETAINED_RUNS, MAX_RUN_ARG_LEN, MAX_RUN_ARGS, MAX_RUN_DETAIL_LEN, MAX_RUN_ENTRY_LEN,
    MAX_RUN_OUTPUT_BYTES, MAX_RUN_OUTPUT_SLICE_BYTES, MAX_RUN_TIMEOUT_S, NewRunParams, PendingKill,
    RUN_TICKS_PER_SEC, RUN_WAIT_MAX_WAIT_S, RUN_WAIT_RECOMMENDED_POLL_MS, RunError, RunId,
    RunKillReason, RunKind, RunRecord, RunState, RunTable, resolve_run_entry, sanitize_run_detail,
    validate_run_args, validate_run_timeout_s,
};
pub use session::{
    AGENT_TICK_MS, AgentKind, AgentSession, AgentSessionId, AgentSessionState,
    DEFAULT_AGENT_SESSION_TTL_MS, MAX_ACTIVE_AGENT_SESSIONS, MAX_AGENT_NAME_LEN, MAX_AGENT_TTL,
    MAX_AGENT_TTL_TICKS, MAX_PAIRING_CODE_LEN, MAX_RETAINED_AGENT_SESSIONS, NewSessionParams,
    PairingInfo, SessionError, SessionTable, format_duration_ms, ms_to_ticks,
    validate_agent_grant_ttl, validate_agent_name, validate_agent_ttl,
};
pub use shadow_mode::{
    DataExposureReport, MAX_SHADOW_PROPOSALS, MAX_SHADOW_SKIPPED_TOOLS, MAX_SHADOW_TEXT_LEN,
    MailDraft, MailMessage, MailboxKind, MailboxReadView, PromotionReport, PromotionRequest,
    PurgeReport, ReviewDecision, ReviewInput, SHADOW_MODE_SCHEMA, ShadowActionKind,
    ShadowCalibrationReport, ShadowCategoryMetrics, ShadowError, ShadowExecutionMode,
    ShadowExposureDestination, ShadowLivePolicy, ShadowProposal, ShadowReadScope, ShadowRecorder,
    ShadowRunReport, ShadowSession, ShadowSkipReason, ShadowToolDescriptor, SkippedShadowTool,
    SyntheticMailbox, generate_synthetic_7day_mailbox,
};
pub use spaces::{
    ActiveSpaceWork, AgentMemoryEntry, AppSpaceBinding, AppearanceProfile, BackgroundTaskPolicy,
    BoundaryLayer, CrossSpaceTransfer, DEFAULT_SPACE_ID, DEFAULT_TRANSFER_TTL_TICKS,
    DeliveredTransferRecord, DisposableCleanupEntry, DisposableCleanupReport,
    FORENSIC_ERASURE_CLAIMED, GpuPriority, HONEST_CLEANUP_LIMITATION_NOTICE, IoPriority,
    MAX_ACTIVE_WORK_PER_SPACE, MAX_AGENT_MEMORY_PER_SPACE, MAX_APPS_PER_SPACE,
    MAX_CLIPBOARD_ITEMS_PER_SPACE, MAX_GRANTS_PER_SPACE, MAX_NOTIFICATIONS_PER_SPACE,
    MAX_PENDING_TRANSFERS, MAX_RECENT_FILES_PER_APP, MAX_SEARCH_DOCS_PER_SPACE,
    MAX_SECRETS_PER_APP, MAX_SPACE_NAME_LEN, MAX_SPACE_TEXT_LEN, MAX_SPACES, MAX_TRANSFER_BYTES,
    MAX_TRANSFER_TTL_TICKS, NETWORK_ANONYMITY_CLAIMED, NetworkEgressPermit, NewTransferParams,
    OsBoundaryMatrix, PreservedAuditRecord, ResourceProfile, SPACES_SCHEMA,
    SYSTEM_AUDIT_RECORDS_PRESERVED, SearchDocument, SecretHandleRecord, SpaceClipboardItem,
    SpaceError, SpaceGrant, SpaceId, SpaceLifecycleState, SpaceNotification, SpaceRecord,
    SpaceRegistry, SpaceSwitchReport, SpaceTemplate, SpaceTemplateConfig, SpaceTemplatePatch,
    SpaceWorkState, TransferItemKind, TransferPreview, TransferStatus, VpnPolicy, VpnState,
    WorkspaceOwner,
};
pub use stop::{StagedStop, StopStage};
pub use store::{
    LoadReport, MISSION_FORMAT_VERSION, MissionStoreFs, StoreError, load_all_missions, meta_path,
    parse_meta_filename, parse_mission, save_mission, serialize_mission, tmp_meta_path,
};

pub mod ai_router;
pub mod guest_adapter;
pub mod mcp_ecosystem;
pub mod multi_agent;

pub use ai_router::{
    AI_ROUTER_SCHEMA, ActiveLocalGeneration, AiRouter, AiRouterError, CompanionCapabilities,
    CompanionDeviceRecord, CompanionJob, CompanionJobResult, CompanionJobState,
    CompanionPairingState, CompanionWorkerRegistry, DataBoundaryPolicy, IS_EXTERNAL_MCP_CLIENT,
    InferenceRequest, InferenceResponse, LoadedLocalModel, LocalGenBenchmark, LocalModelGuard,
    LocalModelManifest, LocalRetryOffer, MAX_AUDIT_ENTRIES, MAX_COMPANION_DEVICES,
    MAX_COMPANION_JOBS, MAX_OUTBOUND_PREVIEW_BYTES, MAX_PROVIDERS, MAX_ROUTER_TEXT_LEN,
    MAX_STREAM_CHUNKS, ManualWorkflowStatus, MemoryPressureLevel, MemoryPressureReliefReport,
    ModelExecutionLocality, ModelIdentity, ModelLicense, MonetaryCap, PairCompanionParams,
    PricingModel, ProviderBehavior, ProviderCapabilities, ProviderDescriptor, ProviderEndpoint,
    ProviderKind, QuantizationFormat, RedactedOutboundPreview, RouterAuditEntry, RouterMetrics,
    RoutingPolicy, SelectionDecision, StreamChunk, StreamSession, StreamState,
    StructuredProviderError, TransportCredential, TrustBoundaryApproval, UsageReport,
    build_redacted_outbound_preview, check_pricing_against_cap, compute_preview_digest,
    endpoint_matches_boundary, select_provider, validate_destination_policy,
    validate_trust_boundary_approval,
};
pub use guest_adapter::{
    AdapterOverheadMetrics, AppDomainInventoryEntry, AppDomainStage, CapabilityMatrixRow,
    EvidenceTier, ForbiddenFallback, GUEST_ADAPTER_SCHEMA, GuestActionKind, GuestActionRequest,
    GuestActionResult, GuestAdapterError, GuestAppDomain, GuestCapabilityMatrix, GuestDocHandle,
    HostAuthContext, LinuxGuestAdapter, MAX_GUEST_COMPACT_RESULT_BYTES, NativeVsGuestParityReport,
    ObjectShareBinding, StageSupportStatus, UnsupportedActionGuidance,
    build_default_capability_matrix, compare_native_vs_guest_open_read,
    recorded_app_domain_inventory,
};
pub use mcp_ecosystem::{
    CallerAttribution, CallerBoundary, CollisionPolicy, ConfigOrigin,
    DEFAULT_CONNECTOR_MAX_RESPONSE_BYTES, DEFAULT_CONNECTOR_MAX_TIMEOUT_MS, EffectReversibility,
    ExternalSendRecord, ExternalSendStatus, GateDirection, MAX_ECOSYSTEM_TEXT_LEN,
    MCP_ECOSYSTEM_SCHEMA, McpCallOutcome, McpCallRequest, McpConnectorGrant, McpConnectorManager,
    McpEcosystemError, McpServerRegistration, McpToolSpec, McpTransport, MissionTimeline,
    PrivacyAuditRecord, PrivacyClassificationStatus, PrivacyDecision, PrivacyDecisionKind,
    PrivacyPolicyRule, PrivacyReleaseGate, PrivacyRuleAction, RecordedSemanticStep,
    RecoveryOutcome, ReleaseDestination, ReleasePayload, SemanticRecorder, SkillCatalog,
    SkillExecutionReport, SkillExecutorKind, SkillGrantSet, SkillManifest, SkillRegistry,
    SkillRollbackReport, SkillStatus, SkillStep, SkillUpdateOutcome, StreamReleaseDecision,
    TimelineEvent, UntrustedToolText,
};
pub use multi_agent::{
    AUTOMATION_SCHEMA, AgentRole, AutomationEngine, AutomationEnvironment, AutomationEvent,
    AutomationEventSource, AutomationGrant, AutomationRebootReport, AutomationResourceLimits,
    AutomationRule, AutomationRunOutcome, AutomationRunRecord, AutomationSchedule,
    CascadeStopReport, ConfirmationRequirement, DEFAULT_AUTOMATION_QUEUE_CAP, ExternalEffectStatus,
    GraphRebootReport, MAX_AUTOMATION_RULES, MAX_GRAPH_TASKS, MAX_MEMORY_RECORDS,
    MAX_MULTI_AGENT_TEXT_LEN, MAX_TASK_DEPTH, MEMORY_SCHEMA, MULTI_AGENT_SCHEMA,
    MemoryCallerContext, MemoryQuery, MemoryQueryResult, MemoryRecord, MemoryRetention,
    MemoryScope, MemorySensitivity, MemoryStore, MergeConflict, MergeResult, MissedSchedulePolicy,
    MultiAgentError, NewChildTaskParams, NewMemoryParams, NewRootTaskParams, PilotWorkflowKind,
    RETRIEVED_TEXT_CANNOT_GRANT_AUTHORITY, ResourceReclaimReport, RetrievedMemoryItem,
    ReviewVerdict, TaskAuthority, TaskGraph, TaskNode, TaskRevisions, TaskState, WriterBranch,
    restore_automation_after_reboot, restore_graph_after_reboot, restore_memory_after_reboot,
    serialize_automation_rules, serialize_memory_store, serialize_task_graph,
};

pub mod identity_vault;
pub mod time_budget;

pub use identity_vault::{
    AssertionOutcome, AuthDecision, AuthenticatorTransport, BoundaryAuditEntry,
    CREDENTIALS_EXCLUDED_FROM_AGENT_CONTEXT, CREDENTIALS_EXCLUDED_FROM_TELEMETRY, CredentialKind,
    CredentialMetadata, CredentialScope, DecryptedCredential, FLAG_AT, FLAG_BE, FLAG_BS, FLAG_UP,
    FLAG_UV, FallbackPolicy, Fido2AuthenticatorRegistry, Fido2CredentialRecord, Fido2Signature,
    IDENTITY_VAULT_SCHEMA, IdentityAction, IdentityBoundaryGate, IdentityCallerRole, IdentityVault,
    IdentityVaultError, LockZeroizationReport, MAX_ACCOUNT_ID_LEN, MAX_APP_ID_LEN,
    MAX_AUDIT_LOG_ENTRIES, MAX_CREDENTIAL_ID_LEN, MAX_CREDENTIAL_SECRET_BYTES,
    MAX_CREDENTIALS_PER_ACCOUNT, MAX_ORIGIN_LEN, MAX_PASSKEYS_PER_ACCOUNT, MAX_PLANTED_MARKERS,
    PUBLIC_TRUST_COMMITMENTS, PasswordManager, PlantedSecretMarker, RedactedIdentityDiagnostics,
    SealedCredentialBlob, SoftwarePasskeyAuthenticator, StoreCredentialParams,
    TRUST_COMMITMENTS_SCHEMA, TrustCommitmentRow, TrustCommitmentStatus, VerificationRequirement,
    WebAuthnAssertion, build_authenticator_data, build_client_data_json, encode_ecdsa_der,
    zeroize_bytes,
};
pub use time_budget::{
    ActivityKind, DEFAULT_MAX_PATTERNS, DEFAULT_MAX_RETAINED_EVENTS, DEFAULT_RETENTION_WINDOW_MS,
    DeleteHistoryReport, DerivedSuggestionRecord, DetectedPattern, DetectionReport, DetectorConfig,
    DraftSkillProposal, DryRunPreview, DryRunStepPreview, EMPLOYER_MONITORING_SUPPORTED,
    EventPayloadKind, ForecastCalibrationReport, ForecastCostModel, ForecastLabel, GroupingOutcome,
    MAX_TIME_BUDGET_TEXT_LEN, MeasuredOutcome, ObservationError, ObservedSemanticEvent,
    ObserverStatus, PRODUCTIVITY_SCORING_ENABLED, PatternDetector, PatternStepSummary,
    ProposedWorkflowStep, SavingsForecast, SavingsForecaster, SemanticEventCategory,
    SemanticEventInput, TIME_BUDGET_SCHEMA, TimeBreakdown, TimeBudgetObserver, VariableInputSpec,
    compute_time_breakdown,
};
