<!-- SPDX-License-Identifier: Apache-2.0 -->

# Offline Intelligence Packs, RO-VMO Resource Exchange & Native Translation (`M137`)

**Schemas:** `rustic-offline-packs-v1` (`#319`) · `rustic-resource-exchange-v1` (`#343`) · `rustic-native-translation-v1` (`#271`) · `rustic-live-captions-v1` (`#271`) · `rustic-local-intel-broker-v1` · **ADRs:** `ADR-0002`, `ADR-0005`, `ADR-0006`, `ADR-0007` · **Editions:** `#![no_std]` + `#![forbid(unsafe_code)]`, offline-first, Clean Edition (`--no-default-features`, `0% AI`) honest.

Wave 5 (`M137`) delivers three decoupled local capabilities without silent cloud fallback or weakened isolation:

1. **Offline Intelligence Packs (`#319`):** Signed (`Ed25519`) and digest-checked (`SHA-256`) modular offline packs across 8 capability families (`Language`, `Voice`, `VisionOcr`, `Code`, `DocumentProcessing`, `Conversation`, `Automation`, `Assistive`) with preflight storage/RAM accounting, shared dependency reuse, interrupted-upgrade atomic rollback, and explicit CPU/host/accelerator separation.
2. **RO-VMO Resource Exchange (`#343`):** Clean-Edition-safe read-only shared resource leases separating immutable shared mappings (`ReadOnlyMapping`) from executable shared services (`SharedService`) and isolated fallback (`IsolatedInstance`), with per-client private arenas for prompts/KV caches/credentials, version retirement, bounded queues, and crash recovery.
3. **Native Translation, BiDi/RTL Shaping & Authorized Live Captions (`#271`):** Pure `#![no_std]` BiDi/RTL layout + Arabic/Hebrew 8x16 glyph coverage, opt-in selected-text and `SemanticTree` accessibility translation overlays preserving `action_id`/focus order/shortcuts/tokens while hard-excluding passwords, `ADR-0007` Trusted System Prompts, and vault surfaces, plus a separate opt-in authorized live-caption pipeline with mandatory capture indicator and no default recording.

---

## 1. Architecture & Module Responsibilities

| Issue | Subsystem & Schema | Primary Modules | Core Guarantees |
| --- | --- | --- | --- |
| `#319` | Offline Intelligence Packs (`rustic-offline-packs-v1`) | `crates/ai-local/src/packs.rs`, `crates/ai-local/src/packs/{manifest,installer,runner}.rs`, `crates/ai-local/tests/offline_packs.rs` | Signed manifests (`rustic-crypto` Ed25519 + SHA-256), removable-media offline install (`network_enabled == false`, `external_requests == 0`), shared-dependency deduplication, staged rollback on interruption, selective removal with measured RAM release, and zero-pack deterministic accessibility fallback. |
| `#343` | RO-VMO Resource Exchange (`rustic-resource-exchange-v1`) | `crates/continuum/src/resource_exchange.rs`, `crates/continuum/src/resource_exchange/{lease,broker,benchmark}.rs`, `crates/continuum/tests/resource_exchange.rs` | Explicit eligibility policy (`ReadOnlyMapping` / `SharedService` / `IsolatedInstance` fallback), strict per-client private session isolation (`leaked_private_markers == 0`), cross-space & incompatible-domain denial, version retirement, idle eviction, bounded backpressure, broker crash recovery (`active_refcount == 0` on cleanup), and 5-client vs isolated benchmark. |
| `#271` | BiDi/RTL Shaping & Glyphs | `crates/ui/src/font/bidi.rs`, `crates/ui/src/font.rs` | `TextDirection` (`Ltr`/`Rtl`/`Auto`), UAX #9 paired-delimiter mirroring (`()`, `[]`, `{}`, `<>`), embedded LTR preservation (numbers, IDs, `{placeholders}`, `%s`, URLs, inline `` `code` ``), bijective `logical_to_visual` / `visual_to_logical` hit-testing maps, and deterministic 8x16 Arabic & Hebrew bitmaps (`replaced_count == 0`). |
| `#271` | Native Translation Overlay & Live Captions (`rustic-native-translation-v1`, `rustic-live-captions-v1`) | `crates/ui/src/translation.rs`, `crates/ui/src/translation/{overlay,captions,fixtures}.rs`, `crates/ui/tests/native_translation.rs` | Selected-text + `SemanticTree` overlay preserving `action_id`, focus order, shortcuts, side-by-side originals, and non-clipped expanded bounds; `TerminologyOverride` glossary; `UncertaintyIndicator`; verbatim token protection; hard exclusion of password inputs, `ADR-0007` Trusted System Prompts, and vault surfaces; explicit offline refusal (`silent_cloud_fallback == false`) and external disclosure review; separate opt-in authorized `sv -> es` live captions with mandatory indicator, `recording_enabled == false` default, and immediate post-`stop()` rejection. |
| `M137` | Live `service:sys` Broker Actions (`rustic-local-intel-broker-v1`) | `apps/rbus-broker/src/local_intel_ops.rs` | Exposes `sys.intel_pack_inspect`, `sys.resource_exchange_lease`, `sys.translate_text`, and `sys.caption_session_ctrl` under `ADR-0002` `READ`/`WRITE` gating, `/vault` & traversal rejection, and Clean Edition (`0% AI`) honesty. |

---

## 2. Clean Edition (`--no-default-features`, 0% AI) Boundary

| Capability | Clean Edition (`--no-default-features`) | Intelligence Edition (default features) | Enforcement Mechanism |
| --- | --- | --- | --- |
| BiDi/RTL layout & Arabic/Hebrew 8x16 glyphs | **Included (0% AI)** | Included | Pure deterministic `#![no_std]` `crates/ui/src/font/bidi.rs` |
| Native Translation Overlay & Live Captions (`#271`) | **Included (0% AI)** | Included | Deterministic offline phrase/lexicon engine in `crates/ui/src/translation*` (no `ai-ui` dependency) |
| RO-VMO Resource Exchange (`#343`) | **Included (0% AI)** | Included | Pure `#![no_std]` `crates/continuum/src/resource_exchange*` |
| Broker `sys.{intel_pack_inspect,resource_exchange_lease,translate_text,caption_session_ctrl}` | **Included (Clean-honest)** | Included | Reports `compiled_ai_local: false`, `ai_enabled: false` under Clean Edition; blocks AI pack installs (`clean_edition_ai_blocked`) while preserving deterministic `inspect`/`self_test`, RO-VMO leases, translation, and live captions |
| `rustic-ai-local` crate, `ai.*` and `llm.*` broker services | **Absent / Not Compiled** | Compiled & gated by `/etc/sys/edition.conf` | Cargo optional features (`ai-local`, `llm-bridge`) + `load_edition_status` fail-closed parser |

---

## 3. Separate Execution, Sharing & Surface Coverage Matrices

### 3.1 Execution Profiles (`#319` — Never Claimed from Hardware Specs Alone)

| Execution Profile | Status in M137 | Measured Scope | Evidence Source |
| --- | --- | --- | --- |
| `LocalCpu` | **Implemented & Tested** | Deterministic Q8 / lexical local runner (`crates/ai-local`), `offline_indicator == true`, `external_requests == 0`, zero-pack deterministic fallback verified | `crates/ai-local/tests/offline_packs.rs` |
| `HostAssisted` | **Modeled & Reported Separately** | Distinct quality/latency measurement bucket in `PackManifest` / `ExecutionProfile`; never blended into `LocalCpu` figures | `crates/ai-local/src/packs/manifest.rs` |
| `Accelerator` | **Contract & Requirement Gate Only** | Explicit `accelerator_requirements` + separate benchmark bucket; bare-metal GPU/NPU kernel drivers are **not** claimed in M137 | `crates/ai-local/src/packs/manifest.rs` |

### 3.2 Resource Exchange Sharing Modes (`#343` — Immutable Data vs Executable Isolation)

| Sharing Mode | Workload Class | Isolation & Accounting Evidence |
| --- | --- | --- |
| `ReadOnlyMapping` (RO-VMO) | Immutable assets (`Font`, `Dictionary`, `ModelWeights`, `TranslationModel`, `SpeechModel`, `RenderingAsset`, `PublicCache`) | Shared pages counted once across active clients; per-client prompts, KV caches, private buffers, and credentials stay strictly in private arenas (`leaked_private_markers == 0`). Both lease/broker overhead and net RAM/storage savings are reported in the 5-client benchmark. |
| `SharedService` | Shared executable pipelines (`MultimediaDecoder`, shared inference workers) | Evaluated separately from immutable RO-VMO data mapping; requires matching trust domain, space, version, and privacy eligibility. |
| `IsolatedInstance` | Default fail-closed fallback | Selected automatically whenever space, trust-domain, licensing, or isolation guarantees are unavailable. |

### 3.3 Translation & Media Surface Coverage (`#271` — Reported Separately)

| `TranslationSurfaceKind` | Fixture Scope | Protected Tokens / Semantics | Security & Uncertainty Behavior |
| --- | --- | --- | --- |
| `NativeAccessibility` | `SemanticTree` form (`de` expansion >= 200%, `ar`/`he` RTL, dynamic `Status: 3 items {sync_id}`) + `ADR-0007` Trusted System Prompt | Identical `action_id`, focus order, shortcuts (`Ctrl+S`, `Ctrl+,`, `Alt+R`, `Ctrl+Enter`, `Esc`), non-clipped bounds, side-by-side originals, BiDi hit-testing, `replaced_count == 0` | Password fields, `/vault` labels, and `ADR-0007` Trusted Prompts unconditionally excluded (`translated_protected_nodes == 0`, `auto_submitted == false`) |
| `ErrorMessage` | Auth diagnostic (`ERR_AUTH_401`, `{user}`, `` `rustic-auth --check` ``, `%d`, `42%`) | Preserves error IDs, placeholders, inline commands, percentages | Emits `HeuristicLowConfidence` when rare technical tokens lack verified lexicon coverage |
| `DocumentExcerpt` | Snapshot branch summary (`ORD-9042`, `1,250.50`, fenced ```` ```cargo test --locked``` ````) | Preserves fenced code blocks, IDs, formatted numbers | Honors user `TerminologyOverride` (`snapshot -> punto-CoW`); emits `UntranslatedFallback` for unknown neologisms |
| `Email` | Invoice review (`ORD-9042`, `{{total}}`, `$1,250.50`, `14:30`) | Preserves double-brace templates, IDs, currency, timestamps | Side-by-side original always retained; `attempt_auto_reply_or_submit` unconditionally rejected |
| `WebContent` | Release excerpt (`https://rusticos.example/docs/v2`, `98%`) | Preserves URLs and percentages verbatim | Emits `HeuristicLowConfidence` on unrecognized domain terms |
| `Ocr` | Scanned receipt excerpt (`1`, `ORD-9042`, `1,250.50`) | Evaluated in its own `SurfaceCoverageEntry`, never conflated with native `SemanticTree` | Preserves numeric and order tokens; offline pack policy identical |
| `AudioCaption` | Authorized Swedish (`sv`) -> Spanish (`es`) 4-turn conversation | Preserves `ORD-9042`, `1,250.50`, `{user}`, `14:00`; measured `caption_delay_ms`, reviewed-sample `translation_error_rate_pct`, and `memory_bytes` | Separate opt-in session requiring authorized source + `capture_indicator_visible == true`, `recording_enabled == false` default (`recorded_audio_bytes == 0`), secret segment refusal, and immediate `CaptionError::CaptureStopped` on `stop()` |

---

## 4. Verified Negative Cases & Fail-Closed Boundaries

| Negative Case | Issue | Trigger | Guaranteed Fail-Closed Result |
| --- | --- | --- | --- |
| Offline pack unavailable | `#319`, `#271` | Networking disabled + pack absent or removed (`remove_pack`) | Explicit `PackUnavailableOffline` / `RBusError::Unsupported`; `silent_cloud_fallback == false`, `external_requests == 0` (`network_calls == 0`) |
| Online missing pack without disclosure | `#271` | Networking enabled + missing local pack + absent or mismatched `ExternalDisclosureReview` | `ExternalDisclosureRequired` / `RBusError::Denied`; `external_requests == 0` (never auto-sends) |
| Tampered pack / bad runtime / low RAM / vault path | `#319` | Bad Ed25519 signature or SHA-256 digest, mismatched runtime version, `available_ram < min_ram`, interrupted upgrade, or `/vault` path | Refused before activation (`TamperedDigest`, `IncompatibleRuntime`, `InsufficientRam`, `RBusError::Denied`/`Invalid`); prior active version kept intact on rollback |
| Clean Edition AI pack install | `#319` | `sys.intel_pack_inspect op=install_offline` with AI capability when `!cfg!(feature = "ai-local")` or `edition.conf` `allow_ai_reinstall_on_upgrade=false` | `RBusError::Denied("clean_edition_ai_blocked")`; deterministic inspect/self-test remains functional |
| Cross-space / cross-domain RO-VMO share or private marker leak | `#343` | Client from different `space_id` or incompatible `trust_domain`, or secret marker in shared payload | `IncompatibleSpaceOrTrustDomain` / `RBusError::Denied`; `leaked_private_markers == 0`; isolated fallback when guarantees are absent |
| Password / `ADR-0007` Trusted Prompt / vault translation | `#271` | `PasswordInput`, `TrustedSystemPrompt` (explicit or auto-detected `build_trusted_prompt_semantic_tree`), `ProtectedVault`, or `sk-`/`Bearer `/`/vault`/`password=` text | Excluded/refused (`ProtectedSurface`, `RBusError::Denied`); `translated_protected_nodes == 0`, `auto_submitted == false` |
| Auto-reply or auto-submit via overlay | `#271` | `attempt_auto_reply_or_submit` or broker `auto_submit=true` / `auto_reply=true` | `AutoActionForbidden` / `RBusError::Denied` unconditionally |
| Unauthorized or hidden-indicator live captions / post-stop chunk | `#271` | `source_authorized=false`, `capture_indicator_visible=false`, secret transcript chunk, or `push_chunk` after `stop()` | `SourceNotAuthorized`, `CaptureIndicatorRequired`, `ProtectedAudioSegmentRefused`, `CaptionError::CaptureStopped` / `RBusError::Conflict` |
| Missing `ADR-0002` `READ` or `WRITE` grant | `M137` | Untrusted caller or `READ`-only caller invoking mutating broker ops | `RBusError::Denied` before state mutation |

---

## 5. Reproduction & Verification Commands

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# 1. Formatting and strict Clippy lints
cargo fmt --all -- --check
cargo clippy -p rustic-ui -p rustic-rbus-broker --tests -- -D warnings
cargo clippy -p rustic-ui -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings

# 2. Native Translation, BiDi/RTL & Live Captions tests (Clean Edition + Default)
cargo test -p rustic-ui --no-default-features --lib --test native_translation --locked
cargo test -p rustic-ui --no-default-features --features bundled-fonts --locked
cargo test -p rustic-ui --locked

# 3. Live RBus Broker tests (Clean Edition 0% AI + Default)
cargo test -p rustic-rbus-broker --no-default-features --locked
cargo test -p rustic-rbus-broker --locked

# 4. Offline Intelligence Packs (#319) & RO-VMO Resource Exchange (#343)
cargo test -p rustic-ai-local --locked
cargo test -p rustic-continuum --test resource_exchange --locked

# 5. Modularity ceilings (<= 1,500 LOC) & architectural invariant guards
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

---

## 6. Honest Scope & Known Limitations

1. **Deterministic Offline Lexicon vs Neural NMT/ASR (`#271`):** `crates/ui/src/translation*` uses a pure `#![no_std]` deterministic phrasebook, lexical map, and token-protection scanner so Clean Edition (0% AI) guarantees zero neural dependencies and zero external requests. Richer free-form phrasing outside the built-in lexicon surfaces `HeuristicLowConfidence` or `UntranslatedFallback` honestly rather than fabricating confidence; real neural ASR/NMT backends remain opt-in `#319` pack workloads.
2. **8x16 Bitmap Arabic/Hebrew Shaping vs OpenType/HarfBuzz (`#271`):** `crates/ui/src/font/bidi.rs` implements deterministic direction detection, UAX #9 paired-bracket mirroring, embedded LTR span preservation, bijective logical-to-visual hit-testing, and non-replaced 8x16 isolated glyphs (`replaced_count == 0`). Full contextual Arabic cursive joining/ligatures and proportional OpenType GSUB/GPOS shaping are deferred to a future proportional typography milestone.
3. **Host Fixture Benchmarks vs Bare-Metal Accelerators (`#319`, `#343`):** Automated unit and integration tests verify `#![no_std]` compilation, signed pack lifecycle, 5-client RO-VMO isolation/accounting, live captions latency/WER calculation on reviewed fixtures, and live `rbus-broker` authorization. Real hardware GPU/NPU acceleration, live microphone PCM capture over physical `virtio-snd`, and external network translation connectors remain outside offline host fixture claims.
4. **Pre-existing `rustic-ui` Bundled-Font Tests:** Two pre-existing typography tests (`m51_typography_atlas`, `v5_icons_anim_typo`) directly reference `glyph_atlas::BUNDLED_SANS_TTF`, which is gated behind the `bundled-fonts` feature; `--no-default-features --lib --test native_translation` and `--no-default-features --features bundled-fonts` verify Clean Edition (0% `ai-ui`) without modifying unrelated pre-existing test suites.
