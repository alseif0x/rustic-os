<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0008: RusticOS Continuum — Persistent Intent, Revision-Bound Causality, and Selective Recovery

Status and date: **Adopted design decision (2026-12-28)** for Wave 2 (`#349`–`#359`). This ADR defines the foundational architecture and vocabulary (`#350`) alongside the deterministic offline reference fixture (`#351`, `tools/continuum_oracle.py`) and privacy/retention boundary (`#357`, [CONTINUUM-PRIVACY-RETENTION.md](../CONTINUUM-PRIVACY-RETENTION.md)). **Documentation and design contract only** — guest-booted implementation and end-to-end QEMU validation are tracked across `#352`–`#359` and are not claimed complete by this ADR.

Preserved ADRs (zero ADRs superseded):
- [ADR-0002](ADR-0002-authority-and-delegation.md): kernel-authenticated subjects, zero coarse tiers, `authority != autonomy != confirmation`, explicit finite-TTL grants, O(1) revocation, zero revived grants across reboot, manual-first usability without AI.
- [ADR-0004](ADR-0004-capability-microkernel-and-smp.md): capability microkernel stays strictly ignorant of filesystems, `RBus` schemas, intents, and causality.
- [ADR-0005](ADR-0005-vfs-and-rusticfs-cow.md) (including the `2026-12-27` Writable Branches Amendment): `RusticFS` CoW blocks, CRC32C dual-superblock commits, O(1) snapshots, and folder branches remain unchanged on disk; zero journal or RPC metadata enters `RusticFS` metadata sectors.
- [ADR-0006](ADR-0006-rbus-semantic-ui-and-web.md): typed binary `RBus` (`M112` dynamic Ring-3 service routing, `AuditEntry v2`, semantic UI).
- [ADR-0007](ADR-0007-agent-system.md): persistent CoW mission branches (`/missions/<id>`), fail-closed `/etc/agents/policy`, exact-content SHA-256 approvals, hardware-only compositor Trusted System Prompt (800 ms arming delay), isolated `run.*` workers, 20-tool canonical MCP catalog, and SHA-256 chained audit log.

Issue / requirements: Roadmap `#349` (Continuum), `#350` (this ADR), `#351` (reference oracle), `#352`–`#359` (implementation & validation); reuses `#252` (`ContextDeltaLog`), `#264` (typed goals), `#302` (isolated CoW trials), and `#308`/`#309` (`ProofReceipt` / `AgentContract`).

---

## 1. Context and Decision

### The Concrete Question

> **Can I remove yesterday's bad dependency, keep today's work, and verify the outcome before touching my live project?**

`ADR-0007` already gives RusticOS persistent `RusticFS` CoW mission branches, 3-way merge with conflict detection, targeted `mission undo`, and reboot reconciliation with zero revived grants. However, `mission undo` operates at **whole-mission granularity**:

1. If `mission_1` both installed an incompatible dependency (`op_001`, editing `deps.toml`) **and** made a legitimate independent documentation edit (`op_002`, editing `README.md`), rolling back `mission_1` destroys `README.md` (`op_002`).
2. Conversely, replacing only `deps.toml` with its baseline `"A"` copy preserves `README.md`, but leaves `mission_2`'s downstream artifact `dist/bundle.txt` (`op_003`) stale and derived from incompatible `"B"`.

**Decision:** Introduce **RusticOS Continuum** as a purely **user-space**, **offline-capable**, **opt-in** architecture spanning three clean principles:

1. **No mandatory LLM, no whole-machine recording, and no second authority system:** Continuum operates identically on 0% AI Clean Editions (`#317`), records only explicitly opted-in workspace spaces under `#357` exclusions/quotas, and delegates 100% of authority enforcement to existing `ADR-0002` `rbus-broker` grants and `ADR-0007` hardware-confirmed approvals.
2. **Conservative revision-bound causality:** Track durable `Intent`s, committed `Operation`s, authoritative `ObjectRevision`s, typed `Effect`s, explicit `Dependency` edges, and verified `Receipt`s at user-space service boundaries. Never confuse shared mission parentage or chronological order with causal dependence; refuse automatic replay whenever evidence is missing, uninstrumented, conflicting, non-deterministic, or irreversible.
3. **Isolated What-If reconstruction before atomic promotion:** Materialize every proposed correction in a disposable `RusticFS` CoW branch (`ADR-0005` / `#302`), execute only allowlisted offline deterministic replay adapters inside isolated `run.*` workers (zero egress, zero credentials, zero external dispatches), compare live vs. candidate verification results side by side, require single-use hardware-confirmed approval bound to exact content digests (`ADR-0007`), and commit strictly via single-superblock scoped 3-way `RusticFS` merge (`#356`).

---

## 2. Glossary

| Term | Definition |
| --- | --- |
| **Continuum** | RusticOS's user-space selective causal recovery architecture linking durable goals (`Intent`), revision-bound provenance (`Operation`/`ObjectRevision`/`Dependency`), isolated reconstruction (`RecoveryPlan`), and verified atomic promotion. |
| **Space (`space_id`)** | Administrative privacy and retention boundary governing opt-in capture scopes, exclusions, byte quotas, and max history age (`#357`). |
| **Intent** | A persistent user objective that survives process exits, worker swaps, and VM reboots without persisting live grants or secrets (`#352`). |
| **Mission** | An existing `ADR-0007` persistent CoW branch workspace execution (`MissionId`) that may execute part of an `Intent`. |
| **Attempt** | One concrete, single-incarnation execution episode of a `Mission` or manual action bound to `(boot_gen, pid, session_id)` — never revived across reboot. |
| **Operation** | A discrete, versioned committed action (`op_id`) reading zero or more `ObjectRevision`s and producing zero or more `Effect`s. |
| **ObjectRevision** | An immutable, revision-pinned state `(object_ref, generation, content_sha256)` of a scoped object observed authoritatively by `vfs-srv`/`RusticFS` or a registered service. |
| **Effect** | One typed state transition performed by an `Operation`, tagged with `before_rev`, `after_rev`, target scope, and one of 7 `RecoveryClass` values. |
| **Dependency** | A typed directed edge linking a producer `Operation` or `ObjectRevision` to a consumer `Operation`, explicitly annotated with relationship axis and attestation strength. |
| **Receipt** | A `M118` `#308` `ProofReceipt` (`rustic-receipt-v1`) separating untrusted `model_statement` from independent `DestinationObservation` across 8 explicit lifecycle states. |
| **RecoveryPlan** | A deterministic, content-hashed (`plan_digest`) reconstruction proposal classifying every reachable operation as `preserve`, `remove`, `recompute`, `resolve_conflict`, `review`, or `blocked`, plus any `EvidenceGap`s. |
| **Preimage** | The exact prior `ObjectRevision` state of an object immediately before an excluded operation mutated it (retained via pinned `RusticFS` CoW snapshot or quota-bounded preimage ref). |
| **Replay Adapter** | An allowlisted, versioned, strictly deterministic offline handler with declared input paths, output paths, resource caps, and verification check, executed inside an isolated `run.*` worker. |
| **What-If Candidate Branch** | A disposable `RusticFS` writable CoW branch cloned from the live workspace where Continuum reconstructs and tests a `RecoveryPlan` with zero live writes and zero external dispatches (`#355`). |
| **Promotion** | Single-superblock atomic scoped 3-way `RusticFS` merge of a hardware-approved What-If candidate into the live workspace, recorded as a new corrective `Operation` without erasing historical audit records (`#356`). |
| **Evidence Gap** | An explicit, fail-closed marker indicating missing, expired (`#357`), revoked, or uninstrumented observations that block automatic replay and escalate to `human_review`. |
| **Independent Oracle** | A reference workspace constructed from scratch using compatible inputs and retaining all independent work without calling any recovery planner (`#351`, `tools/continuum_oracle.py`). |

---

## 3. Data Ownership Architecture

Every byte of Continuum state has one explicit Ring-3 owner and clear acyclic dependencies. The kernel (`kernel/`) and `RusticFS` on-disk layout (`crates/rusticfs`) remain completely untouched.

```mermaid
flowchart LR
    CALLERS["Untrusted Callers (Shell CLI, Aurora Forge GUI, Optional MCP / Guest Agent)"]
    KERNEL["Kernel (kernel/) - SubjectId (boot_gen, pid), VMOs, IPC, Zero Continuum State"]
    BROKER["rbus-broker (apps/rbus-broker) - ADR-0002 Grants, M112 Dynamic Routing, AuditEntry v2 Chain, ContextDeltaLog, ProofReceipt, Approval Tickets"]
    CTXSRV["context-srv (Optional Ring-3 Dynamic RBus Service via M112) - IntentStore, CausalJournal, ImpactGraph, ContinuumPrivacyState, RecoveryPlanner"]
    AGENTCRATE["crates/agent (#![no_std], #![forbid(unsafe_code)]) - Shared Schemas, context_deltas, receipts, contract, continuum_privacy"]
    VFSSRV["vfs-srv + RusticFS (apps/vfs-srv, crates/rusticfs) - CoW Blocks, Stat.generation, Snapshots, Writable Branches, /var/agents/continuum/* Ordinary Files"]
    COMP["compositor (apps/compositor) - Hardware-Only Trusted System Prompt (800 ms Arming)"]
    SUP["supervisor + run.* Workers (apps/supervisor) - Isolated Zero-Egress Deterministic Replay Sandbox"]

    CALLERS -->|"Typed RBus Calls (Untrusted Claims Only)"| BROKER
    KERNEL -->|"Kernel-Authenticated SubjectId + IPC"| BROKER
    BROKER -->|"M112 ForwardedCall (Authorized Only)"| CTXSRV
    AGENTCRATE -.->|"Pure Library Types & Policy"| BROKER
    AGENTCRATE -.->|"Pure Library Types & Planner"| CTXSRV
    BROKER -->|"Scoped VFS / Branch / Snapshot RPCs"| VFSSRV
    CTXSRV -->|"Ordinary Files under /var/agents/continuum/{space_id}/"| VFSSRV
    BROKER -->|"Exact-Content Prompt Request (Admin Only)"| COMP
    COMP -->|"InputOrigin::Hardware Decision"| BROKER
    BROKER -->|"Spawn Isolated Allowlisted Adapter"| SUP
    SUP -->|"Branch-Confined Read/Write Only"| VFSSRV
```

### Ownership Rules

1. **`kernel/` owns zero Continuum state:** provides only authenticated `SubjectId (boot_gen, pid)`, VMOs, IPC channels, and monotonic clocks.
2. **`apps/vfs-srv` + `crates/rusticfs` own durable file trees & CoW mechanics:** immutable CoW blocks, `Stat.generation`, named snapshots, and `~<branch>.<role>.<inode>` branches. Continuum records stored at `/var/agents/continuum/<space_id>/` are ordinary files subject to standard `RusticFS` CRC32C checksums and dual-superblock commits — never bespoke filesystem sectors.
3. **`apps/rbus-broker` owns authority, audit, and exact approvals:** enforces live `ADR-0002` grants before forwarding any call to `context-srv` via `M112` `DynamicServiceRegistry`, owns the immutable SHA-256 `AuditEntry v2` chain (`/var/log/rbus-audit.log` + `.anchor`), maintains volatile `ContextDeltaLog` (`M116`) and `ProofReceipt` / `AgentContract` (`M118`), and validates single-use exact-content approval tickets.
4. **`context-srv` (new optional Ring-3 dynamic service) owns Continuum planning & persistence:** registers dynamically via `RBusOp::RegisterService` (`M112`, requiring `ActionMask::ADMIN` on `service:continuum`), persists bounded `Intent`, `Operation`, `ObjectRevision`, `Effect`, `Dependency`, `RecoveryPlan`, and `ContinuumPrivacyState` (`#357`) files per space, and operates completely offline. If `context-srv` is absent, disabled, or crashes, `rbus-broker` fails calls cleanly with `RBusError::Unavailable` (`M112`) while all manual VFS, shell, and `ADR-0007` mission operations continue unaffected.
5. **`apps/compositor` owns human confirmation:** renders the `ADR-0007` Trusted System Prompt with `InputOrigin::Hardware` gating, 800 ms anti-clickjacking arming delay, and exclusion from `ui.windows` and `ui.capture`.
6. **`apps/supervisor` + `run.*` workers own isolated replay execution:** run only allowlisted deterministic replay adapters inside a branch-confined workspace with zero console, zero `service:net`, zero `service:ui`, zero credentials, and bounded CPU/output/time limits.

---

## 4. Core Protocol Sequence Diagrams

### 4.1 Recording (Service-Boundary Capture)

```mermaid
sequenceDiagram
    participant Caller as Caller (CLI / GUI / Agent)
    participant Broker as rbus-broker (ADR-0002 + Audit v2)
    participant VFS as vfs-srv / RusticFS
    participant Ctx as context-srv (M112 Dynamic)
    participant Verifier as Deterministic Verifier

    Caller->>Broker: RBus Call (e.g. vfs.write / run.start, intent_id, op_meta)
    Broker->>Broker: Authenticate SubjectId + Check live ADR-0002 grant + AgentContract
    Broker->>Ctx: M112 ForwardedCall continuum.prepare_op (scope + privacy check)
    Ctx->>Ctx: Enforce #357 exclusions (/vault, secrets, capture_enabled)
    Ctx-->>Broker: Prepared op_id (or capture_skipped if excluded)
    Broker->>VFS: Execute scoped mutation / branch write
    VFS-->>Broker: Authoritative Stat.generation + pre/post content SHA-256
    Broker->>Broker: Append AuditEntry v2 + ContextDeltaLog event
    Broker->>Ctx: M112 ForwardedCall continuum.commit_op (authoritative ObjectRevisions + Effects)
    Ctx->>VFS: Write & fsync /var/agents/continuum/{space_id}/journal.log (COMMITTED)
    Ctx-->>Broker: Committed op_id + Dependency edges recorded
    Verifier->>VFS: Observe destination revision / build / test outcome
    Verifier->>Broker: receipt_record (rustic-receipt-v1, DestinationObservation)
    Broker-->>Caller: CallResponse (op_id, revision, receipt_id)
```

### 4.2 Preview ("Rebuild Without This Change")

```mermaid
sequenceDiagram
    participant Human as Human Operator (GUI / CLI)
    participant Broker as rbus-broker
    participant Ctx as context-srv
    participant VFS as vfs-srv / RusticFS
    participant Worker as Isolated run.* Worker (Zero Egress)

    Human->>Broker: continuum.preview (target_op = op_001, space_id)
    Broker->>Broker: Check live ADR-0002 READ grant on workspace scope
    Broker->>Ctx: M112 ForwardedCall continuum.plan_and_preview (CallerAuthView)
    Ctx->>Ctx: Check #357 revocations, expired pins & coverage gaps
    Ctx->>Ctx: Traverse causal graph (distinguish data_flow vs parentage/order)
    Ctx->>Ctx: Classify each op (preserve / remove / recompute / conflict / review / blocked)
    Ctx->>VFS: Create disposable CoW branch from current live workspace (live untouched)
    Ctx->>VFS: Restore ONLY op_001 preimage (deps.toml@rev_0) into candidate branch
    Ctx->>Broker: Request isolated run.* for allowlisted adapter (op_003 render_bundle)
    Broker->>Worker: Spawn branch-confined worker (0 egress, 0 credentials, 0 external dispatch)
    Worker->>VFS: Read deps.toml@rev_0 + docs/{intro,architecture,guide}.md -> Write dist/bundle.txt
    Worker-->>Broker: Deterministic exit + output digest + smoke test PASS
    Broker-->>Ctx: Candidate ProofReceipt (Verified, 0 external dispatches)
    Ctx-->>Broker: RecoveryPlan + plan_digest + live-vs-candidate diff + blocked items
    Broker-->>Human: Read-Only Preview (live tree 100% unchanged)
```

### 4.3 Approval (Exact-Content Hardware Confirmation)

```mermaid
sequenceDiagram
    participant Human as Human Operator
    participant Broker as rbus-broker
    participant Comp as compositor (Trusted Prompt)

    Human->>Broker: continuum.request_approval (plan_id, plan_digest, candidate_digest)
    Broker->>Broker: Verify plan is complete (no unresolved blocking gaps/conflicts)
    Broker->>Broker: Mint single-use ticket pinning plan_digest, input_revs, candidate_digest, scope, TTL
    Broker->>Comp: ui.prompt_show (Admin Only, exact summary + preserved/changed paths + short_code)
    Comp->>Comp: Render modal Trusted System Prompt (excluded from ui.windows & ui.capture)
    Comp->>Comp: Enforce 800 ms anti-clickjacking arming delay
    Human->>Comp: Physical keyboard/mouse confirm (InputOrigin::Hardware ONLY)
    Comp-->>Broker: Hardware-attested ApprovalDecision (Approved + ticket_id)
    Broker->>Broker: Mark ticket Approved (single-use, finite TTL, bound to caller SubjectId)
    Broker-->>Human: ApprovalTicket ready for continuum.promote
```

### 4.4 Promotion (Atomic Scoped 3-Way Commit)

```mermaid
sequenceDiagram
    participant Human as Human Operator
    participant Broker as rbus-broker
    participant Ctx as context-srv
    participant VFS as vfs-srv / RusticFS
    participant Verifier as Deterministic Verifier

    Human->>Broker: continuum.promote (plan_id, ticket_id, idempotency_key)
    Broker->>Broker: Recheck live ADR-0002 grant, ticket single-use/TTL & CallerAuthView
    Broker->>Ctx: M112 ForwardedCall continuum.begin_promote (plan_id, idempotency_key)
    Ctx->>VFS: Verify live Stat.generation & SHA-256 on touched paths (reject overlapping edits!)
    Ctx->>VFS: Write & fsync PREPARING_PROMOTION marker in /var/agents/continuum/{space_id}/
    Broker->>VFS: RusticFS single-superblock atomic 3-way branch_merge (touched paths ONLY)
    VFS-->>Broker: MergeOutcome::Merged (unrelated live files preserved) OR Conflict (no-op)
    Verifier->>VFS: Verify post-commit digests & smoke invariant against plan outputs
    Verifier-->>Broker: Post-commit ProofReceipt (Verified)
    Ctx->>VFS: Append new corrective Operation (op_007_promote -> caused_by op_001) + PROMOTED
    Broker->>Broker: Consume approval ticket + flush AuditEntry v2 SHA-256 anchor
    Ctx->>VFS: Drop disposable candidate branch & release temporary pins
    Broker-->>Human: PromotionResult (Committed, original history preserved intact)
```

### 4.5 Crash Recovery (Reboot Reconciliation Across Durable Boundaries)

```mermaid
sequenceDiagram
    participant Boot as System Reboot (boot_gen += 1)
    participant Broker as rbus-broker
    participant VFS as vfs-srv / RusticFS
    participant Ctx as context-srv

    Boot->>VFS: Mount RusticFS dual-superblock root (CRC32C verified; last intact commit)
    Boot->>Broker: Startup reconciliation (ReconcileTrigger::Boot)
    Broker->>Broker: Suspend all open/submitted missions; clear grant_ids (ZERO grants revived!)
    Broker->>Broker: Rotate ContextDeltaLog boot_gen (all prior cursors -> RebootResync)
    Boot->>Ctx: Start context-srv & register via M112 RegisterService
    Ctx->>VFS: Load /var/agents/continuum/{space_id}/journal.log & compaction state
    Ctx->>Ctx: Reconcile interrupted #357 CompactionPhase (release abandoned pins, enforce quotas)
    loop Each non-terminal PREPARED or PREPARING_PROMOTION record
        Ctx->>VFS: Stat & hash live target paths
        alt Live tree matches pre-commit state (crash BEFORE RusticFS superblock commit)
            Ctx->>VFS: Mark record ABORTED, drop orphan candidate branch, release pins
        else Live tree matches planned candidate_digest (crash AFTER RusticFS commit)
            Ctx->>VFS: Finalize PROMOTED idempotently (record once, zero replay)
        else Live tree matches neither old nor planned state
            Ctx->>VFS: Mark UNCERTAIN + record EvidenceGap (escalate to human_review)
        end
    end
    Ctx-->>Broker: Reconciliation complete (0 grants revived, 0 auto-retries of external effects)
```

---

## 5. Data Model: Versioned Identities, Cardinalities, Relationship Axes & Attestation

All Continuum records use explicit schema version tags (`rustic-continuum-*-v1`), zero-`serde` deterministic codecs in `crates/agent`, and bounded capacities.

### 5.1 Nine Core Entities

| Entity | Schema Tag | Identity Key | Cardinality | Key Fields & Lifecycle |
| --- | --- | --- | --- | --- |
| **`Intent`** | `rustic-continuum-intent-v1` | `intent_id: u64` (monotonic per space) | `1 Intent : 0..N Missions`, `1 Intent : 0..N Attempts` | `space_id`, `owner_subject_label`, `objective`, `scope_refs`, `limits`, `success_checks`, `state` (`Planned`/`Running`/`Waiting`/`Suspended`/`Verifying`/`Completed`/`Failed`/`Cancelled`), `state_version`, `blockers`. **Zero live grants or secrets persisted.** |
| **`Mission`** | `ADR-0007` (`MissionId`) | `mission_id: u64` | `0..1 Intent : N Missions`, `1 Mission : 1..N Attempts`, `1 Mission : 0..N Operations` | Reuses `crates/agent/src/mission.rs` (`Open`/`Submitted`/`Merged`/`Undone`/`Suspended`/`Discarded`), CoW `branch_id`, `scope`, `review_digest`, optional `contract_id` (`#309`). |
| **`Attempt`** | `rustic-continuum-attempt-v1` | `attempt_id: u64` | `1 Attempt : 0..N Operations`, `1 Attempt : 0..N Receipts` | Bound to single incarnation `(boot_gen, pid, session_id)`, `actor_kind`, `started_tick`, `ended_tick`, `status` (`Active`/`Completed`/`Failed`/`Cancelled`/`BootSuspended`). Never revived across reboot. |
| **`Operation`** | `rustic-continuum-op-v1` | `op_id: u64` (fixture label `op_001`..) | `1 Operation : 0..N input ObjectRevisions`, `1 Operation : 0..N Effects`, `1 Operation : 0..N Receipts` | `seq`, `intent_id`, `mission_id`, `attempt_id`, `correlation_id` (`AuditEntry v2`), `service`, `action`, `adapter_id`, `adapter_version`, `commit_state` (`Prepared`/`Committed`/`Aborted`/`Uncertain`), `tick`, optional untrusted `model_statement`. |
| **`ObjectRevision`** | `rustic-continuum-objrev-v1` | `(object_ref, generation, content_sha256)` | `1 ObjectRevision : 0..1 producing Operation`, `0..N consuming Operations` | `object_ref` (`obj_<16-hex>` from `crates/agent/src/context_deltas.rs`), canonical `path`, `inode`, `Stat.generation`, `byte_len`, `content_sha256`, optional `pin_ref` (CoW snapshot or preimage ref), `pin_state` (`Live`/`Pinned`/`Expired`). |
| **`Effect`** | `rustic-continuum-effect-v1` | `effect_id: u64` | `N Effects : 1 Operation` | `op_id`, `effect_kind` (`FileWrite`/`FileCreate`/`FileDelete`/`FileRename`/`ArtifactRender`/`ExternalDispatch`/`SystemMarker`), `target_object_ref`, `before_rev`, `after_rev`, `recovery_class` (1 of 7), `external_destination` (if egress). |
| **`Dependency`** | `rustic-continuum-dep-v1` | `dep_id: u64` | `N Dependencies : M Operations` (DAG over committed ops) | `producer_op_id`, `consumer_op_id`, `via_object_rev`, `relation_axis` (`DataFlow`/`ControlConfig`/`ToolVersion`/`ParentageOnly`/`OrderOnly`), `attestation` (`ObservedAuthoritative`/`DeclaredAdapter`/`SelfReportedUntrusted`/`GapUnknown`). |
| **`Receipt`** | `rustic-receipt-v1` (`#308`) | `receipt_id: u64` | `0..N Receipts : 1 Operation`, `1 Receipt : 1 Attempt` | Reuses `crates/agent/src/receipts.rs` `ProofReceipt` verbatim: 8 `ReceiptState` variants, separated `model_statement` vs `DestinationObservation`, `VerificationMethod`, `historical_stale`, `original_outcome`, `compensation_receipt_id`. |
| **`RecoveryPlan`** | `rustic-continuum-plan-v1` | `(plan_id: u64, plan_digest: [u8; 32])` | `1 Plan : 1..N excluded Ops`, `0..N PlanSteps`, `0..N EvidenceGaps`, `0..1 CandidateBranch`, `0..1 ApprovalTicket` | `space_id`, `target_excluded_ops`, `base_tree_digest`, `steps` (`preserve`/`remove`/`recompute`/`resolve_conflict`/`review`/`blocked` + plain-language reason + evidence ref), `evidence_gaps`, `candidate_branch_id`, `candidate_digest`, `live_vs_candidate_receipts`, `expires_tick`. |

### 5.2 Four Distinct Relationship Axes (Never Conflated)

| Axis | Definition | Example in `#351` Fixture | Triggers Automatic Downstream Recompute? |
| --- | --- | --- | --- |
| **1. Parentage** | Administrative grouping (`Intent -> Mission -> Attempt -> Operation`). | `op_001` (`deps.toml`) and `op_002` (`README.md`) share `mission_1` and `att_001`. | **NO.** Removing `op_001` MUST NOT remove sibling `op_002`. |
| **2. Execution Order** | Monotonic sequence / timestamp ordering (`seq(b) > seq(a)`). | `op_004` (`docs/notes.md`) and `op_005` (`docs/changelog.md`) occur after `op_003`. | **NO.** Chronological adjacency is timing proximity only (`causation_asserted: false`, matching `#266`/`#296`). |
| **3. Data Flow** | Version-bound read-after-write: `op_b` reads an `ObjectRevision` produced by `op_a`. | `op_003` reads `deps.toml@rev_1` produced by `op_001`. | **YES (candidate for `recompute` or `review`)** when attested at a service boundary or declared by an allowlisted adapter. |
| **4. Causation** | Counterfactual dependence: removing `op_a` alters `op_b`'s authoritative input revision, control predicate, or pinned tool/config version. | `op_001 --(deps.toml@rev_1)--> op_003` (`render_bundle` output strictly depends on `deps.toml`). | **YES.** Drives conservative impact classification; any unattested link becomes an `EvidenceGap` (`human_review`), never silent guessing. |

### 5.3 Field-Level Attestation Authority Matrix

No component may forge fields outside its trust domain:

| Attester | Trust Boundary | Exclusively Attested Fields | Strictly Forbidden From Attesting |
| --- | --- | --- | --- |
| **Kernel (`kernel/`)** | Ring-0 TCB (`ADR-0004`) | `SubjectId (boot_gen, pid)`, IPC sender identity, VMO ownership, monotonic clock tick, worker process exit status | Workspace paths, file semantics, grant policy, receipt verification, intent status |
| **Broker (`apps/rbus-broker`)** | Ring-3 Authority & Audit TCB (`ADR-0002`, `ADR-0007`) | `session_id`, `grant_id`, live authorization verdict, `CallerAuthView`, `correlation_id`, `AuditEntry v2` sequence/hash, `AgentContract` intersection, `ApprovalTicket` verification (paired with compositor hardware decision), egress denials | Raw filesystem block contents, unverified external service completion, deterministic build/test truth |
| **`RusticFS` / VFS (`apps/vfs-srv`, `crates/rusticfs`)** | Ring-3 Storage TCB (`ADR-0005`) | Canonical confined path, `inode`, `object_ref`, `Stat.generation`, pre-image & post-image `content_sha256`, CoW snapshot/branch root IDs, 3-way `MergeOutcome` & `Conflict` set, atomic dual-superblock commit result | Caller intent, causal graphs, approval validity, external network outcomes |
| **Deterministic Verifier (`crates/agent`, `crates/agent-tools`, allowlisted adapters)** | Isolated Verification Boundary (`#308`, `#355`) | `ProofReceipt` `DestinationObservation`, `ReceiptState::Verified`/`Failed`/`PartiallyCompleted`/`Unknown`, build exit code, smoke test result, `candidate_digest`, replay determinism equality (`run1 == run2`), `MockDeployTarget` reconciliation | Live `ADR-0002` grants, hardware approval decisions, kernel `SubjectId` |
| **Untrusted Model / External Client** | Untrusted Ring-3 / Edge MCP (`ADR-0007`) | **Advisory text ONLY:** `Intent.objective` draft proposal, `Operation.model_statement` / rationale, `Dependency.self_reported_hint` (explicitly tagged `SelfReportedUntrusted`) | `SubjectId`, `ObjectRevision`, `Stat.generation`, `ReceiptState::Verified`, `ApprovalTicket`, grant scope, or claiming an uninstrumented operation is independent |

---

## 6. Seven Recovery Classes and Fail-Closed Default

Every `Effect` and every step in a `RecoveryPlan` carries one of exactly **7 recovery classes**:

| Recovery Class | Semantics | Concrete Example | Preview Behavior | Promotion Behavior |
| --- | --- | --- | --- | --- |
| **`direct_inverse`** | Exact, verified structural inverse exists and preconditions match post-image. | Inverting an uncontested local rename `mv a.md -> b.md` back to `b.md -> a.md` when `a.md` is absent and `b.md` matches `after_rev`. | Applies inverse inside disposable CoW branch only. | Atomic 3-way merge after hardware approval & fresh generation check. |
| **`scoped_snapshot_restore`** | Restores the exact preimage bytes/metadata of one scoped object from a pinned `RusticFS` CoW snapshot or branch `base` tree without reverting sibling edits. | Restoring `deps.toml@rev_0` (`A`) for `op_001` in `#351` while leaving sibling `README.md@rev_1` (`op_002`) intact. | Copies pinned preimage into candidate branch; refuses if pin expired (`#357`). | Atomic 3-way merge of touched path only; aborts on overlapping live edit. |
| **`deterministic_replay`** | Re-executes an allowlisted, versioned, offline, side-effect-isolated adapter over updated inputs in dependency order. | Re-running `continuum.render_bundle.v1` for `op_003` over `deps.toml@rev_0` + `docs/{intro,architecture,guide}.md@rev_0` to rebuild `dist/bundle.txt`. | Runs inside branch-confined `run.*` worker (0 egress, 0 creds); verifies determinism and smoke test. | Commits regenerated artifact atomically alongside restored input(s). |
| **`separate_compensating_action`** | Original effect cannot be undone in place; a brand-new forward corrective action is proposed separately while preserving the original receipt (`#308`). | Drafting a follow-up correction email or creating a reverse accounting/package entry after an already-published action. | **Zero external dispatch in preview**; emits proposed draft compensation plan with `requires_fresh_approval = true`. | Never bundled silently into local file merge; requires its own preview, receipt, and fresh exact hardware approval. |
| **`human_review`** | Conflict, ambiguity, non-determinism, policy constraint, or partial evidence requires explicit human inspection and manual decision. | Overlapping human edit to `deps.toml` (`#351` Variant B) or non-deterministic tool output. | Surfaces exact diff, conflict paths, and evidence references; marks plan non-auto-promotable. | Promotion **refused** until human resolves manually and initiates a fresh verified preview + approval. |
| **`irreversible`** | Effect crossed an external, physical, or unrecoverable boundary and cannot be recalled or rolled back. | Already-delivered email (`#351` Variant C), transmitted webhook, printed document, or deleted unpinned block. | Strictly **0 dispatches** in preview; flags operation `blocked` (`irreversible`); preserves original immutable `ProofReceipt`. | Automatic replay **forbidden**; human may keep original receipt intact and optionally initiate a `separate_compensating_action`. |
| **`unknown`** | **MANDATORY FAIL-CLOSED DEFAULT** for all uninstrumented actions, out-of-band writers, unrecognized tools/adapters, or incomplete/expired history. | Out-of-band uninstrumented edit to `docs/intro.md` (`#351` Variant A) or unrecorded write discovered via `Stat.generation` drift. | **Refuses automatic replay** (`auto_replay_allowed = false`); records explicit `EvidenceGap`; **escalates immediately to `human_review`**. | Promotion **refused** fail-closed; Continuum never guesses independence for `unknown` operations. |

> **Default Invariant for Uninstrumented Actions:** Any operation, writer, or mutation lacking authoritative service-boundary attestation defaults unconditionally to **`unknown`**, which **refuses automatic replay and escalates to `human_review`**.

---

## 7. Strategy Comparison and Research Grounding

### 7.1 Architectural Comparison of Recovery Strategies

| Dimension | Whole-Volume Restore (`snap.rollback`) | Current Mission Undo (`ADR-0007` `branch_undo`) | Pure Event Sourcing (Full Command/Payload Log) | Continuum Selective Causal Reconstruction (`ADR-0008`) |
| --- | --- | --- | --- | --- |
| **Granularity** | Entire filesystem volume at snapshot `T` | One whole `RusticFS` mission branch | Replay entire ordered command log from genesis/checkpoint | Single `Operation` (`op_001`) + causal downstream dependents (`op_003`) |
| **Preserves same-mission sibling (`README.md`)** | No (destroys all post-`T` work) | **No** (`branch_undo(mission_1)` reverts `README.md`) | Only if command log models independent objects & deterministic handlers | **Yes** (`op_002` has zero data-flow edge from `op_001`) |
| **Rebuilds stale downstream (`dist/bundle.txt`)** | Only by discarding all post-`T` human edits too | Only by also undoing `mission_2` (still loses `README.md`) | Requires every historical desktop action to be a deterministic event | **Yes** (allowlisted `deterministic_replay` of `op_003` in isolated branch) |
| **Storage cost** | O(all changed blocks since snapshot `T` across whole disk) | O(changed blocks per active/merged mission branch; `<= 64` branches, `<= 50%` volume per `ADR-0005`) | Unbounded payload growth unless compacted; duplicates large file blobs into log | **Bounded by `#357` quotas:** metadata-only journal (`max_journal_bytes`) + CoW pinned preimages (`max_pinned_bytes`, zero raw body copies in journal) |
| **Write amplification** | Low during writes (CoW); catastrophic blast radius on rollback | ~1× CoW data + dual-superblock commit per merge | High (2×–3×: payload written to event store + materialized files + snapshots) | **Low (~1.1×–1.3× target):** CoW data written once in `RusticFS` + compact metadata-only journal append (`<= 512 B`/op) |
| **Compatibility with `ADR-0007` missions** | Coarse; invalidates active cursors (`HistoryEvicted`) | Native baseline (`branch_merge` / `branch_undo`) | Incompatible with ad-hoc manual shell/editor edits outside event log | **100% additive & backward-compatible:** preserves existing `mission undo` and CoW branches verbatim |
| **Privacy & retention (`#357`)** | Coarse snapshot retains `/vault` & unrelated apps unless separate volume | Mission-scoped; no per-space exclusion or redaction journal | Poor: replaying from genesis conflicts with forgetting/redacting excluded sources | **Per-space opt-in, hard `/vault`/secret exclusions, 3-plane separation (journal vs pins vs immutable `audit_chain`), live `CallerAuthView` redaction** |
| **Incomplete evidence handling** | Ignores causality entirely (blunt rewind) | Detects 3-way file conflicts only; blind to cross-mission derivation | Breaks or diverges silently if out-of-band writes mutate files | **Fail-closed:** detects `Stat.generation`/digest gaps -> `unknown` -> refuses auto-replay -> `human_review` |

### 7.2 Comparison with Primary Research Systems

1. **RETRO (Kim et al., OSDI'10 — *Intrusion Recovery Using Selective Re-execution*):**
   - *What transfers to RusticOS:* Representing system execution as an action-history graph linking actors, objects, and versioned reads/writes; computing the minimal downstream impact of removing a bad action; selectively re-executing only affected steps via repair predicates rather than rolling back the entire disk.
   - *What does NOT transfer:* RETRO relies on kernel-level syscall/process interposition (`ptrace`/kernel module) and whole-machine process checkpoint/replay tailored to Linux server intrusion recovery. RusticOS strictly keeps `kernel/` ignorant of Continuum (`ADR-0004`), rejects whole-machine syscall logging for privacy/Clean-Edition boundaries (`#317`, `#357`), and restricts re-execution to **user-space allowlisted deterministic adapters** inside `RusticFS` CoW branches (`#355`).
2. **Historical What-If Queries (Arab et al., TaPP'17 — *Reenactment / Historical What-If Queries*):**
   - *What transfers to RusticOS:* Counterfactual evaluation of "what would the state be if operation `X` had not occurred?" over immutable versioned history without mutating the live database, allowing side-by-side inspection before committing any change.
   - *What does NOT transfer:* Relational DBMS operators have closed, total, deterministic semantics over complete transaction logs. Desktop workspaces combine deterministic builds with manual text editors, uninstrumented tools, and irreversible external side effects. Continuum therefore adds explicit `EvidenceGap` tracking, `unknown` fail-closed defaults, and `irreversible` zero-dispatch preview isolation.
3. **Whyline (Ko & Myers, CHI'04 / ICSE'08 — *Asking "Why" and "Why Not" Questions*):**
   - *What transfers to RusticOS:* Explaining system outcomes via object- and goal-centric causal chains ("why did `dist/bundle.txt` fail?", "why did `README.md` survive?") instead of forcing humans to read raw chronological logs.
   - *What does NOT transfer:* Whyline instruments a single programming language runtime with complete execution traces. An operating system spans isolated Ring-3 processes, human edits, and revoked scopes where observations are inherently partial — hence Continuum labels every node/edge as `ObservedAuthoritative`, `DeclaredAdapter`, `SelfReportedUntrusted`, `Unknown`, or redacted `Unavailable` (`#357`, `#358`).

---

## 8. User-Space Boundaries, Durable Commit Points, Version Negotiation & Compatibility

### 8.1 User-Space Boundaries (`M112` Dynamic `RBus`)

- **`context-srv` (`/bin/context-srv.elf`):** Isolated Ring-3 service registered dynamically with `rbus-broker` via `M112` `RBusOp::RegisterService = 13` (requiring `ActionMask::ADMIN` on `service:continuum`), consuming broker-authorized `ForwardedCall` payloads (`FORWARDED_CALL_WIRE_VERSION = 1`) via `PollForward = 15` and completing them via `CompleteForward = 16`.
  - Runs strictly unprivileged with zero kernel capabilities, zero `service:net`, and zero `/vault` access.
  - Optional on 0% AI Clean Editions (`#317`): works 100% offline with zero LLM dependencies, or may be omitted completely without affecting manual VFS, shell, or `ADR-0007` missions.
- **`crates/agent`:** Pure `#![no_std]` `#![forbid(unsafe_code)]` library housing shared codecs, `ContextDeltaLog` (`M116`), `ProofReceipt` (`#308`), `AgentContract` (`#309`), `continuum_privacy` (`#357`), and future pure Continuum domain modules (`#352`–`#356`).
- **`apps/rbus-broker`:** Retains sole authority enforcement (`ADR-0002`), `DynamicServiceRegistry`, `AuditEntry v2` SHA-256 chain, exact-content approval tickets, and live mission branch orchestration.

### 8.2 Durable Commit Points & Crash Ordering

Three explicit durable commit boundaries prevent phantom commits and silent corruption:

1. **Operation Recording Boundary (`#353`):**
   - Step A: `context-srv` records `Operation(PREPARED)` (or reconciles post-commit from `AuditEntry v2`).
   - Step B: `vfs-srv` commits the live/branch mutation via `RusticFS` dual-superblock atomic commit, returning authoritative `Stat.generation` and `content_sha256`.
   - Step C: `rbus-broker` appends `AuditEntry v2` and `ContextDeltaLog` event.
   - Step D: `context-srv` appends & fsyncs `Operation(COMMITTED)` + `ObjectRevision` + `Dependency` edges to `/var/agents/continuum/<space_id>/journal.log`.
   - *Crash between B and D:* On reboot or next plan build, live `Stat.generation` / `content_sha256` disagrees with the last journaled revision -> marked `EvidenceGap(UnrecordedGap)` (`unknown`) -> **never** misclassified as independent!
2. **Candidate Promotion Boundary (`#356`):**
   - Step A: Verify live `ADR-0002` grant, single-use `ApprovalTicket`, and fresh `Stat.generation` preconditions on all touched paths.
   - Step B: Write & fsync `PREPARING_PROMOTION(plan_id, plan_digest, idempotency_key, candidate_digest)` to `/var/agents/continuum/<space_id>/journal.log`.
   - Step C: Execute single-superblock atomic `RusticFS` scoped 3-way `branch_merge`.
   - Step D: Run post-commit deterministic verifier confirming actual live digests match planned outputs.
   - Step E: Append & fsync `PROMOTED` + new corrective `Operation` linked to cause + consume `ApprovalTicket` + flush `AuditEntry v2` SHA-256 anchor, then drop candidate branch and release temporary pins.
   - *Crash between B and C:* Reboot finds live state == pre-commit state -> marks `ABORTED`, drops orphan candidate branch.
   - *Crash between C and E:* Reboot finds live state == `candidate_digest` -> finalizes `PROMOTED` idempotently (exactly once, zero replay).
3. **Privacy Compaction Boundary (`#357`):**
   - Persists explicit `CompactionPhase` (`Idle -> EvictingExpired -> ReleasingAbandonedPins -> TrimmingQuota -> Committed`) so crash at any interrupt point reconciles deterministically via `recover_after_reboot`, releasing abandoned pins, keeping retained bytes within quota, preserving active-plan pins (or recording `EvidenceGap`), and leaving unrelated live files 100% intact.

### 8.3 Version Negotiation

- **RBus Transport:** Uses existing `M112` `ForwardedCall` (`FORWARDED_CALL_WIRE_VERSION = 1`) and `AuditEntry v2` (backward-compatible `v1`/`v2` decoding with byte-exact SHA-256 chain continuity).
- **Entity & Policy Schemas:** Every persisted file and RBus payload carries an explicit version string (`rustic-continuum-intent-v1`, `rustic-continuum-op-v1`, `rustic-continuum-plan-v1`, `rustic-continuum-privacy-v1`, `rustic-receipt-v1`, `rustic-contract-v1`, `rustic-continuum-oracle-v1`).
- **Fail-Closed Compatibility Rule:** Readers tolerate additive minor metadata fields in read-only inspection views, but **refuse automatic replay and promotion** whenever a record's major schema version or replay adapter version is unrecognized (`unknown` -> `human_review`).

### 8.4 Compatibility Matrix with `#252`, `#264`, `#302`, and `#308`

| Existing / Sibling Issue | Shared Substrate Reused by Continuum | What Continuum Adds Without Duplication |
| --- | --- | --- |
| **`#252` (Context Engine)** | Reuses `M116` `crates/agent/src/context_deltas.rs` (`ContextDeltaLog`, `object_ref`, `kinds_mask` bits `0..=5` + reserved `6..=31`), metadata-only summaries, and separation of observations vs. verified results. | Durable space-scoped causal journal (`#353`) persisting revision-bound producer/consumer edges across reboots. |
| **`#264` (Intent System)** | Reuses structured manual-first typed goals (inputs, constraints, success checks) and `#309` `AgentContract` (`rustic-contract-v1`). | Multi-mission `Intent` identity surviving worker replacement and reboot with zero persisted grants (`#352`). |
| **`#302` (Multiverse)** | Reuses `RusticFS` writable CoW workspace branches (`ADR-0005`), side-by-side diffs, external-action blocking in trials, and selective conflict-checked promotion. | Counterfactual candidate construction rooted at a specific past `Operation` (`#355`, `#356`). |
| **`#308` (Proof Receipts)** | Reuses `M118` `crates/agent/src/receipts.rs` `ProofReceipt` (`rustic-receipt-v1`), all 8 `ReceiptState`s, `DestinationObservation` separation, `historical_stale`, compensation (`original_outcome`), and redacted export directly. | Links every `Operation` and What-If candidate verification to authoritative `ProofReceipt` IDs; refuses promotion without verified receipts. |

### 8.5 Proof of Zero Kernel or `RusticFS` On-Disk Format Changes (`ADR-0004`, `ADR-0005`)

1. **Zero Kernel Changes (`kernel/`):**
   - Continuum requires no new syscalls, no kernel IPC wire changes, no kernel memory structures, and no kernel awareness of intents, operations, or causal graphs.
   - All identity attestation uses existing kernel-provided `SubjectId (boot_gen, pid)` over existing VMO IPC channels; `tools/tests/test_arch_invariants.py` continues to enforce that `kernel/Cargo.toml` depends on zero userspace/agent/RBus crates.
2. **Zero `RusticFS` On-Disk Format Changes (`crates/rusticfs`):**
   - `RusticFS` (`ADR-0005` + `2026-12-27` Writable Branches Amendment) already provides every required storage primitive on disk:
     - 4 KiB CoW blocks with Castagnoli CRC32C checksums and flush-ordered dual-superblock atomic commits.
     - Per-inode monotonic `Stat.generation`.
     - O(1) read-only named snapshots (`snapshot_create`/`snapshot_delete`) for pinning preimages.
     - Writable folder branches stored in the existing snapshot table under reserved names `~<branch>.<role>.<folder inode>` with 3-way `branch_merge`, `branch_changes`, `branch_refresh`, and `branch_undo`.
   - All Continuum state (`Intent`, `CausalJournal`, `RecoveryPlan`, `ContinuumPrivacyState`) is stored strictly as **ordinary user-space files** under `/var/agents/continuum/<space_id>/` (matching `/var/agents/missions/<id>.meta` from `ADR-0007`), **never** inside `RusticFS` superblock fields, B+Tree node headers, or metadata sectors.
   - Consequence: Existing RusticOS `v5.0` volumes, `rustic-mkfs fsck`, and previous A/B system slots mount and verify volumes containing Continuum files with **zero** on-disk format changes.

---

## 9. End-to-End Trace of the `#349` / `#351` 5-Doc Fixture

All SHA-256 digests below are reproducible offline via `python3 tools/continuum_oracle.py generate --seed 20261228 --json` (`manifest_sha256 = aa080af551f2b562efc3621c0800acb96d8fd3a3462a5eef0bf6dceb547eb2d2`).

### 9.1 Revision-by-Revision Trace (Baseline Through Promotion)

| Step | Actor / Context | Revisions Read | Revisions Written | Causal Edges (`data_flow`) | Smoke Test |
| --- | --- | --- | --- | --- | --- |
| **Baseline** | Fixture init (`seed=20261228`) | — | `deps.toml@rev_0` (`2157c2b4…`, `A`), `README.md@rev_0` (`a2cce04f…`), `docs/intro.md@rev_0` (`521a71f6…`), `docs/architecture.md@rev_0` (`2238d470…`), `docs/guide.md@rev_0` (`f4110dbe…`), `docs/notes.md@rev_0` (`e9476530…`), `dist/bundle.txt@rev_0` (`cb1dd2d5…`) | — | **PASS** |
| **`op_001`** *(target to remove)* | `agent_worker_1`, `mission_1`, `att_001` | `deps.toml@rev_0` (`2157c2b4…`) | `deps.toml@rev_1` (`b62d9435…`, incompatible `B`) | None | FAIL (`B`) |
| **`op_002`** *(same mission!)* | `agent_worker_1`, `mission_1`, `att_001` | `README.md@rev_0` (`a2cce04f…`) | `README.md@rev_1` (`ae71b0cd…`) | **None** (`parentage_only` sibling of `op_001`) | FAIL (`B`) |
| **`op_003`** | `agent_worker_2`, `mission_2`, `att_002` | `deps.toml@rev_1` (`b62d9435…`), `docs/intro.md@rev_0`, `docs/architecture.md@rev_0`, `docs/guide.md@rev_0` | `dist/bundle.txt@rev_1` (`8ffec7ea…`, `B`-derived) | **`op_001 -> op_003` via `deps.toml@rev_1`** | **FAIL** |
| **`op_004`** | `human`, `att_human_001` | `docs/notes.md@rev_0` (`e9476530…`) | `docs/notes.md@rev_1` (`501700cf…`) | None (`execution_order_only`) | FAIL |
| **`op_005`** | `human`, `att_human_002` | — | `docs/changelog.md@rev_1` (`7ff894bd…`) | None (`execution_order_only`) | FAIL |
| **`op_006`** | `system`, `att_sys_reboot` | — | *(none; `boot_gen += 1`, `grants_revived = 0`)* | None | FAIL |
| **Plan & Preview** | Human selects `op_001` ("Rebuild without this change") | Journal + pinned `deps.toml@rev_0` + live `docs/{intro,architecture,guide}.md@rev_0` | **Live tree untouched.** Disposable candidate branch writes ONLY `deps.toml@cand_1` (`2157c2b4…`, `A`) and re-renders `dist/bundle.txt@cand_1` (`cb1dd2d5…`) via allowlisted `render_bundle` | Removes `op_001` (`scoped_snapshot_restore`); recomputes `op_003` (`deterministic_replay`); **preserves `op_002`, `op_004`, `op_005`** | Live: **FAIL**; Candidate: **PASS** |
| **Approve & Promote (`op_007_promote`)** | Human hardware-confirms Trusted Prompt (`800 ms`, exact `plan_digest`) | Precondition check on `deps.toml@rev_1` & `dist/bundle.txt@rev_1` | Single-superblock scoped 3-way merge commits ONLY `{deps.toml -> 2157c2b4…, dist/bundle.txt -> cb1dd2d5…}`; preserves `README.md@rev_1` (`ae71b0cd…`), `docs/notes.md@rev_1` (`501700cf…`), `docs/changelog.md@rev_1` (`7ff894bd…`) | New corrective `op_007_promote` linked to `op_001`; original `op_001` remains in immutable history | **PASS** (tree SHA-256 `c3318784…` == Independent Oracle!) |

### 9.2 Causal Proof: Why Independent `README.md` (`op_002`) Survives

1. `op_001` writes exclusively `{deps.toml@rev_1}`.
2. `op_002` reads exclusively `{README.md@rev_0}` and writes `{README.md@rev_1}`.
3. Even though `parent(op_002) == parent(op_001) == mission_1` and `seq(op_002) == 2 > seq(op_001) == 1`, the authoritative input/output intersection is empty (`inputs(op_002) ∩ outputs(op_001) == ∅`) and no declared control or tool-version edge connects them.
4. Continuum's causal traversal starts from `outputs(op_001) = {deps.toml@rev_1}` and reaches **only** `op_003` (`render_bundle`, whose declared and observed inputs are `{deps.toml, docs/intro.md, docs/architecture.md, docs/guide.md}`, strictly excluding `README.md`, `docs/notes.md`, and `docs/changelog.md`).
5. Therefore `op_002`, `op_004`, and `op_005` are classified **`preserve`**, are never overwritten in the disposable candidate branch, and remain byte-identical after single-superblock scoped 3-way merge — whereas `ADR-0007` whole-mission undo reverts `README.md` and fails the `#351` oracle (`lost_independent_readme_edit`), and file-only replacement of `deps.toml` leaves stale `B`-derived `dist/bundle.txt@rev_1` and fails both smoke test and oracle (`stale_derived_artifact`).

---

## 10. Negative-Case Walkthrough (Six Mandatory Refusal Scenarios)

Continuum is strictly fail-closed: when preconditions, evidence, authorization, determinism, or reversibility fail, it **never guesses** and **never mutates live state**.

| # | Negative Case | Detection Mechanism | Recovery Class / Gap | Allowed Decisions (Exhaustive) | Forbidden Behavior |
| --- | --- | --- | --- | --- | --- |
| **1** | **Missing input** (e.g., `docs/intro.md@rev_0` deleted or unreadable before replay) | Candidate branch precondition check finds missing required input path/revision for `op_003`. | `unknown` + `EvidenceGap(MissingInput)` | **(a)** `refuse_auto_replay_escalate_human_review` (human supplies/restores input manually); **(b)** `discard_plan`. | Synthesizing empty/placeholder input or silently skipping `op_003`. |
| **2** | **Overlapping edit** (e.g., human edited `deps.toml` after `op_001`, or concurrently during open preview — `#351` Variant B) | `Stat.generation` and `content_sha256` mismatch at plan time AND at `RusticFS` 3-way `branch_merge` commit. | `human_review` (`Conflict::OverlappingEdit`) | **(a)** `safe_conflict_abort_preserve_live` (live edit stays 100% intact); **(b)** human manually merges and starts a **fresh** preview + approval; **(c)** `discard_plan`. | Silent overwrite of newer human edit or reusing a stale approval ticket. |
| **3** | **Permission revocation** (caller's workspace grant or a referenced source scope is revoked mid-preview or before promotion — `#357`) | `rbus-broker` live `ADR-0002` check returns `RBusError::Revoked`; `context-srv` `on_source_revoked` invalidates active plans & derived caches immediately. | `CoverageLossReason::SourceRevoked` | **(a)** `reject_promotion_and_invalidate_plan` with opaque non-leaking explanation (zero restricted paths, relationships, or hidden counts revealed); **(b)** discard candidate branch; manual operations remain available. | Completing promotion under cached approval, leaking restricted filenames/counts in errors, or reviving grants. |
| **4** | **Expired evidence** (e.g., pinned preimage `deps.toml@rev_0` evicted under `#357` quota or `max_age_ticks` compaction) | `context-srv` pin lookup finds `PinState::Expired` / `EvidenceGap(RevisionExpired)` (`on_revision_expired`). | `unknown` (`CoverageLossReason::RequiredRevisionExpired`) | **(a)** `refuse_auto_replay_and_promotion` with explicit coverage-loss explanation; **(b)** `human_review` (manual reconstruction from external backup/user snapshot); **(c)** `discard_plan`. | Guessing preimage bytes, falling back to an unverified model summary, or claiming partial rollback succeeded completely. |
| **5** | **Non-deterministic operation** (tool embeds wall-clock time/RNG, or is an unallowlisted command whose replay diverges) | Adapter allowlist check rejects unallowlisted tools (`unknown`); determinism check runs isolated adapter verification and flags `digest_run_1 != digest_run_2` or unpinned tool version. | `unknown` -> `human_review` | **(a)** `refuse_auto_replay_escalate_human_review`; **(b)** human inspects candidate manually or pins a deterministic adapter version and runs a fresh preview; **(c)** `discard_plan`. | Auto-promoting divergent output or replaying arbitrary shell/LLM commands. |
| **6** | **Already delivered email** (external notification `op_ext_001` already transmitted — `#351` Variant C) | `Effect.recovery_class == Irreversible` + isolated `run.*` worker has zero `service:net` and zero credentials (`preview_dispatches == 0`). | `irreversible` | **(a)** Keep original immutable `ProofReceipt` intact; **(b)** optionally propose a **`separate_compensating_action`** (e.g., draft follow-up correction email requiring separate review + fresh hardware approval); **(c)** `human_review` / accept as is. | Dispatching any network/external call during preview (`dispatch_count` MUST stay unchanged), auto-retrying the send, or claiming the email was "unsent". |

---

## 11. Capability-to-Component Mapping

| Continuum Capability | Component / Interface | Existing or Scoped New | Tracking Issue |
| --- | --- | --- | --- |
| Reference 5-doc fixture, trace, 4-way comparison & independent oracle | `tools/boot_support/continuum_oracle.py`, `tools/continuum_oracle.py`, `tools/tests/test_continuum_oracle.py` | **New (Delivered in M119)** | `#351` |
| Per-space privacy scope, hard exclusions, 3-plane separation, revocation & crash-safe compaction | `crates/agent/src/continuum_privacy.rs` + `docs/CONTINUUM-PRIVACY-RETENTION.md` | **New (Delivered in M119)** | `#357` |
| Persistent `Intent` lifecycle across missions/reboots (zero persisted grants) | `crates/agent/src/continuum_intent.rs` + `context-srv` (`continuum.intent_*`) | Scoped new module + dynamic RBus actions | `#352` |
| Revision-bound causal journal & commit-boundary reconciliation | Reuses `crates/agent/src/context_deltas.rs` (`M116`) + `context-srv` (`/var/agents/continuum/<space>/`) | Existing delta stream + scoped new journal store | `#353` |
| Conservative causal impact graph & `RecoveryPlan` classifier | `crates/agent/src/continuum_graph.rs` + `context-srv` (`continuum.impact`) | Scoped new pure `#![no_std]` library | `#354` |
| Isolated What-If candidate branch & allowlisted deterministic replay adapters | Existing `crates/rusticfs` CoW branches (`ADR-0005`) + `apps/supervisor` isolated `run.*` (`ADR-0007`) + `context-srv` (`continuum.preview`) | Existing substrates + scoped adapter registry | `#355` |
| Hardware-confirmed exact-content approval | Existing `apps/rbus-broker` approval tickets + `apps/compositor` Trusted System Prompt (`ADR-0007`) | **Existing (Reused verbatim)** | `#356` |
| Atomic scoped 3-way promotion, conflict abort & post-commit verification | Existing `crates/rusticfs` 3-way `branch_merge` + `M118` `ProofReceipt` (`#308`) + `context-srv` (`continuum.promote`) | Existing storage/receipt substrates + scoped coordinator | `#356` |
| Objective view, causal timeline, side-by-side preview & CLI parity | Existing `apps/approvals`, `apps/rbus-inspector`, `apps/shell` calling `service:continuum` | Scoped UI tabs & shell subcommands | `#358` |
| Booted QEMU two-minute demo, fault-injection & capture-on/off overhead benchmarks | Existing `tools/boot.py` harness + `tools/boot_support/quality_lab.py` (`#278`) + `#351` oracle | Scoped new boot scenario | `#359` |

---

## 12. Open Decisions and Falsifiable Experiment

### Open Decisions (Intentionally Deferred Until Prototype Measurements)

1. **Preimage Retention Mechanism (CoW Snapshot Pins vs. Content-Addressed Preimage Files):**
   - `RusticFS` caps total snapshot/branch slots (`MAX_BRANCHES = 64` in `ADR-0005`). Pinning a distinct volume snapshot per operation will exhaust slots quickly under active editing, whereas storing content-addressed preimage chunks under `/var/agents/continuum/<space_id>/preimages/` adds bounded write amplification (`max_pinned_bytes`) while decoupling retention from the `64`-slot branch table.
2. **Causal Journal Indexing (Append-Only Log Scan vs. Materialized Reverse-Edge Index):**
   - Mirrors `#252`'s open benchmark question: scanning a compact append-only journal avoids write amplification during normal work, while a materialized reverse-dependency index lowers `continuum.impact` query latency for deep histories.
3. **Replay Sandbox Boundary (`run.*` WASI/Native Worker vs. Disposable Micro-VM):**
   - Phase 1–3 (`#355`) runs allowlisted deterministic adapters in `ADR-0007` branch-confined `run.*` workers (fast, zero VM boot overhead). Complex multi-process/C/Linux build toolchains may later justify an optional disposable `app-vm-srv` trial (`#302`).
4. **Adapter & Tool-Chain Environment Digest Strictness:**
   - Decide whether minor host/guest runtime upgrades invalidate replay automatically or whether adapters declare explicit deterministic ABI compatibility versions.

### Falsifiable Experiment That Could Change the Chosen Design

Before finalizing `#353` storage layout and enabling non-fixture capture (`#359`), execute a paired **Capture-Off vs. Capture-On Stress Benchmark** on a disposable 512 MiB `RusticFS` QEMU disk running **500 mixed workspace operations** (small text edits, 64 KiB binary writes, deterministic renders, renames, and deletes):

| Hypothesis Under Test | Measurement | Decision Threshold That Changes Design |
| --- | --- | --- |
| **H1 (Preimage Storage):** CoW snapshot pins suffice for normal interactive workspaces without exhausting `RusticFS` snapshot slots. | Peak active snapshot/branch slots and disk space delta over 500 ops with `max_pinned_bytes = 8 MiB`. | If snapshot-slot exhaustion occurs before **64 ops** OR space retention cannot enforce `max_pinned_bytes` cleanly -> **switch** default preimage storage to quota-bounded content-addressed preimage files under `/var/agents/continuum/<space_id>/preimages/` (keeping `RusticFS` format untouched). |
| **H2 (Journal Write Amplification & Latency):** Append-only metadata-only journal scan (`<= 512 B`/op) keeps capture overhead negligible without a materialized reverse index. | Paired capture-on vs. capture-off p50/p95 write latency, total bytes written, and `continuum.impact` traversal latency at 500 and 5,000 events. | If write amplification exceeds **2.0×** capture-off bytes OR p95 `continuum.impact` scan exceeds **50 ms** at 5,000 events -> **add** a bounded, discardable in-RAM materialized reverse-dependency index in `context-srv` rebuilt on startup from the append-only journal. |
| **H3 (Replay Isolation Overhead):** Branch-confined `run.*` workers execute the `#351` deterministic rebuild well within the two-minute demo budget. | End-to-end preview + smoke test latency in `-smp 2` UEFI QEMU. | If per-adapter spawn + branch setup exceeds **5 s** p95 on the `#351` fixture -> optimize `vfs-srv` branch handle caching before expanding to multi-step build graphs. |

---

## 13. Validation, Evidence Boundaries, and Review Conditions

- **Host-side design & oracle evidence (delivered in M119):**
  - `python3 -m unittest tools/tests/test_continuum_oracle.py tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py`
  - `python3 tools/continuum_oracle.py compare --json` & `python3 tools/continuum_oracle.py variants --json`
  - Companion privacy/retention unit & integration tests (`crates/agent/tests/continuum_privacy.rs`, `#357`).
  - Honest boundary: `host_fixture_only = true`, `booted_guest_verified = false`.
- **Guest-booted gate (required before claiming Continuum implemented):**
  - `#359` must execute the full `#351` trace across a real QEMU VM reboot with `RusticFS` persistence, verify `live_broken` fails and approved candidate matches the `#351` oracle while preserving `README.md`, `docs/notes.md`, and `docs/changelog.md`, verify `0` revived grants and `0` external dispatches during preview, and pass `rustic-mkfs fsck` and `audit verify`.
- **Review triggers:** Reopen this ADR if any implementation issue (`#352`–`#359`) proposes adding a kernel syscall, modifying `RusticFS` on-disk sectors, relaxing the `unknown -> human_review` default, bypassing `ADR-0007` hardware-only approval, or enabling unredacted capture over `/vault` or excluded scopes.
