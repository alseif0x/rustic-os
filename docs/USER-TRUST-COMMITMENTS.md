<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS User Trust Public Commitments (`#307`) & Identity/Encryption Guide (`#288`)

**Schema:** `rustic-trust-commitments-v1` / `rustic-identity-vault-v1` · **Baseline:** Merged `main` through `PR #391` + Wave 4 / `M133` (`#288`, `#307`) · **Invariants:** `ADR-0002`, `ADR-0005`, `ADR-0007`, Clean Edition (`--no-default-features`, 0% AI).

RusticOS publishes its user-trust commitments with strict epistemic honesty: **only verified, reproducible behavior is marked `Verified`**. Unshipped Wave 4/5 work is marked `InProgress`, and hardware, cross-device peer, or R&D work is marked `DeferredHardwareGate`. Host unit tests and QEMU virtual runs are never presented as physical bare-metal certification.

---

## 1. Consolidated `#307` Public Commitments Matrix

### 1.1 Verified Commitments (`PR #371`–`#391` & `M133`)

| Commitment Area | Status | Verified PRs / Issues | Enforced User Guarantee |
| --- | --- | --- | --- |
| **Clean Editions (0% AI)** | `Verified` | `PR #372` (`#317`) | `core` & `desktop` profiles ship zero AI crates, services, or binaries; upgrades never reinstall AI (`allow_ai_reinstall_on_upgrade=0`). |
| **Concrete Authority & Zero Revived Grants** | `Verified` | `PR #371` (`ADR-0002`, `#370`) | Explicit scoped finite-TTL grants; coarse tiers (`low`/`high`/`all`/`*`) fail closed; rebooted missions stay `Suspended` with `0` revived grants. |
| **Hardware-Only Trusted System Prompts** | `Verified` | `PR #371` (`ADR-0007`) | `800 ms` arming delay, `InputOrigin::Hardware` only, excluded from `ui.windows` and `ui.capture`. |
| **Quality Lab & Lifespan Honesty** | `Verified` | `PR #373` (`#278`, `#290`) | Redacted `HW-EVIDENCE v1`; QEMU runs never labeled bare-metal; missing metrics never masked as pass. |
| **RAI Session, Deltas & Trust Center** | `Verified` | `PR #374`–`#376` (`#362`–`#366`, `#321`, `#265`, `#266`, `#296`) | Bounded `rai/v1`, emergency `agent.stop_all` (zero LLM wait), timed `net.isolate`, Privacy Radar with coverage gaps, read-only `sys.inspect_target`. |
| **Proof Receipts & Pre-Mission Contracts** | `Verified` | `PR #377` (`#308`, `#309`, `#311`) | Separates untrusted model statements from verified destination receipts; exact plan/spend caps. |
| **Continuum Causal CoW Selective Recovery** | `Verified` | `PR #378`–`#382` (`#349`–`#359`) | Non-overridable `/vault` & prompt exclusions; isolated CoW replay & selective merge verified across real UEFI QEMU reboots. |
| **Application DNA, `.rpkg` v2 & Personal API** | `Verified` | `PR #383` (`#337`, `#285`, `#338`, `#336`) | Ed25519 `RUSTPKG2`, clean uninstall refcount GC preserving `/home` & `/var/data`, private admin surface separation. |
| **Living Objects, DLP Gate & Clipboard Safety** | `Verified` | `PR #384` (`#263`, `#255`, `#269`, `#262`) | Frozen `ObjectOffer` preview + bidirectional DLP; secrets excluded from clipboard history and zeroized on lock. |
| **Trials, Staged Updates, Ghost Apps & Shadow** | `Verified` | `PR #385` (`#264`, `#257`, `#261`, `#270`, `#310`) | CoW `TrialSession`, LKG rollback, disposable Ghost apps, non-mutating Shadow Mode (`0` outbound writes). |
| **Decision Inbox, Focus, Spaces & Accessibility** | `Verified` | `PR #386`–`#388` (`#295`, `#254`, `#267`, `#284`, `#313`, `#348`) | Hardware-gated Decision Inbox, OS-enforced `SpaceId` with fail-closed VPN, boot-to-rescue a11y, 6 privilege-independent Generations presets. |
| **Supervision, Trial Repair, Rescue & Resources** | `Verified` | `PR #389`–`#390` (`#279`, `#340`, `#258`, `#282`, `#280`, `#268`, `#301`) | Ring-0 IPC gen/FLR fencing, CoW trial repair, offline 0% AI Rescue ISO, Adaptive Core & atomic currency ledger. |
| **Agents/MCP Ecosystem & Linux Guest RPC** | `Verified` | `PR #391` (`#249`, `#250`, `#367`, `#361`) | Inbound/outbound MCP isolation, bidirectional `PrivacyReleaseGate` (`0` bytes leaked on denial), narrow Linux RPC adapter. |
| **Account/App Credential Isolation & FIDO2** | `Verified` | `M133` (`#288`, `#307`) | Per-`(account, app, origin)` `ChaCha20Poly1305` password manager, lock key zeroization, optional P-256 FIDO2 + anti-clone, zero planted leaks. |

### 1.2 Honest Open & Deferred Commitments (NEVER Claimed as Shipped)

| Scope | Status | Tracked Issues | Honest Boundary |
| --- | --- | --- | --- |
| **Remaining Wave 4** | `InProgress` | `#274`, `#323` | Active Wave 4 workstreams still pending merge; not claimed complete. |
| **Wave 5 Roadmap** | `InProgress` | `#319`, `#292`, `#341`, `#286` | Planned Wave 5 deliverables; explicitly reported `wave5_claimed_shipped: false` by `sys.trust_commitments`. |
| **Wave 6 Hardware / Peer / R&D Gates** | `DeferredHardwareGate` | `#314`, `#315`/`#272`, `#277`, `#31` | Authenticated cross-device peer trusted path/remote approvals (`#272`) and multi-machine bare-metal HCL, physical Wi-Fi/BT, DRM/KMS 3D, Stage-2 Servo, and `aarch64` (`#31`) remain gated (`wave6_claimed_shipped: false`). |

---

## 2. `#288` Identity, Credential Isolation & Encryption Architecture

1. **Per-Account & Per-App `PasswordManager` (`crates/agent/src/identity_vault/credentials.rs`):**
   - Derives an isolated per-account master key via HKDF-SHA256 and a per-`(account_id, app_id, origin)` subkey for RFC 8439 `ChaCha20Poly1305` AEAD encryption bound to canonical AAD.
   - Cross-account reads (`CrossAccountAccessDenied`), cross-app reads (`CrossAppAccessDenied`), origin mismatches (`OriginMismatch`), and 1-bit ciphertext/tag/scope tampering (`CryptoAuthFailed`) fail closed.
   - `on_session_lock()` explicitly overwrites every unlocked account key buffer with zeros + compiler fence (`active_unlocked_accounts == 0`). All credentials carry `excluded_from_telemetry = true` and `excluded_from_agent_context = true`.
2. **Optional FIDO2 / WebAuthn CTAP2 P-256 Verification (`crates/agent/src/identity_vault/fido2.rs`):**
   - Registers validated on-curve uncompressed NIST P-256 public keys (`rustic_crypto::p256::parse_p256_public_key`) and verifies real P-256 ECDSA assertions (raw `(r, s)` and ASN.1 DER) over `authenticator_data || sha256(client_data_json)`.
   - Enforces `rp_id_hash`, challenge binding, `FLAG_UP` / `FLAG_UV`, and strictly monotonic `sign_count` anti-cloning detection (`CloneSuspected` locks the credential until re-enrolled).
   - When no hardware security key is present, `FallbackPolicy::AllowPasswordFallback` gracefully falls back to local password auth while `RequireHardwareKey` fails closed (`HardwareKeyUnavailable`). Invalid assertions **never** downgrade to password fallback.
3. **Access Boundaries & Live `service:sys` Broker Actions (`apps/rbus-broker/src/identity_ops.rs`):**
   - `sys.fde_inventory` (`READ`): reports `/vault` (`ChaCha20-Poly1305`) and TPM 2.0 telemetry **separately** from full-volume boot-unlock coverage (`full_volume_boot_unlock_active: false` until bootloader FDE unlock lands), plus HW-swap readiness with `secrets_leaked: 0`.
   - `sys.cred_vault_op` (`READ` for `status`/`list`/`diagnostics`; `WRITE` for `unlock`/`lock`/`store`/`verify`): enforces `StandardUser` vs `Admin` vs `LockedSession` (`SessionLockedDenied`) vs `AgentCaller` (`AgentCredentialAccessDenied`).
   - `sys.hw_swap_rehearse` (`ADMIN`): runs disposable-only hardware-swap recovery rehearsals preserving last-known-good (`lkg_preserved: true`, `no_vendor_account_required: true`, `production_disk_modified: false`).
   - `sys.trust_commitments` (`READ`): queries the versioned `#307` matrix live in both default and Clean Edition builds.

---

## 3. Verified Negative Cases

| Negative Case | Trigger | Guaranteed Fail-Closed Result |
| --- | --- | --- |
| Cross-account / cross-app secret read | `alice` reads `bob` or `mail` reads `browser` | `CrossAccountAccessDenied` / `CrossAppAccessDenied` |
| Standard user reading admin recovery slot | `StandardUser` or unconfirmed `Admin` requests `recovery_slot` | `AdminRecoverySlotDenied` (`ADR-0007` hardware confirmation required) |
| Locked session secret read | Any caller (including `Admin`) while `session_locked == true` | Keys zeroized (`0` unlocked) + `SessionLockedDenied` |
| Agent credential access | Any `AgentCaller` calls `cred_vault_op` or `hw_swap_rehearse` | `AgentCredentialAccessDenied` (unconditional) |
| Cloned FIDO2 key / tampered assertion | Replayed `sign_count <= stored` or 1-bit signature flip | `CloneSuspected` (flagged) / `InvalidAssertionSignature` |
| Planted-secret diagnostic leak | Inject planted passphrase, API key, recovery key, passkey seed & PEM | Scrubbed export with `planted_markers_leaked == 0` |
| Non-disposable HW-swap rehearsal | `sys.hw_swap_rehearse` with `disposable_only=false` | `Denied` (`disposable_rehearsal_only`); LKG untouched |

---

## 4. Offline Reproduction & Recovery Instructions

### Reproduction Commands

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy -p rustic-agent -p rustic-rbus-broker --all-targets --locked -- -D warnings
cargo test -p rustic-agent --locked
cargo test -p rustic-rbus-broker --locked && cargo test -p rustic-rbus-broker --no-default-features --locked
cargo clippy -p rustic-agent -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

### Recovery Instructions (Zero Vendor Account Required)

1. **Session Lock / Key Rotation:** Lock immediately via `session.lock` or `sys.cred_vault_op op=lock` to zeroize all RAM-resident account keys; re-unlock with your local passphrase (or FIDO2 passkey if attached).
2. **Cloned Passkey Recovery:** If `CloneSuspected` triggers, treat the security key as compromised, unlock via your local password/recovery fallback, revoke the flagged credential ID, and enroll a fresh hardware key.
3. **Motherboard / TPM Hardware Swap:** Rehearse first with `sys.hw_swap_rehearse` (`disposable_only=true`). On actual swap when TPM PCR0 changes or is absent, unlock using your offline recovery key — no cloud or vendor account is ever required (`no_vendor_account_required: true`).
4. **Unbootable System Fallback:** Boot the 0% AI offline RusticOS Rescue ISO (`profiles/rescue.toml`, see [SUPERVISION-RECOVERY-RESCUE.md](SUPERVISION-RECOVERY-RESCUE.md)) to inspect disks read-only, export SHA-256 verified `/home` documents, or roll back to the preserved last-known-good snapshot.
