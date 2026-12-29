<!-- SPDX-License-Identifier: Apache-2.0 -->

# Accessibility, Familiar Onboarding, and Generations Complexity (`M129`)

Unified engineering, accessibility, security-boundary, and verification guide for RusticOS Wave 3 Finale (`M129`):

- **Boot-to-Rescue Accessibility, Zero-Bright-Flash Dark Startup, Light-Sensitive Profile & Local Semantic Screen Reader / TTS (`#284`)** — `A11Y_BOOT_SCHEMA` (`crates/ui/src/a11y_boot.rs` with `audit.rs`, `screen_reader.rs`, `light_sensitive.rs`, `overlay_nav.rs`), compositor `Tab` keyboard navigation and `DARK_BOOT_SAFE_BG` in `crates/ui/src/compositor/{a11y,control_center,quick_drawer,shell_state,keyboard_focus}.rs`, and `crates/ui/tests/a11y_boot_to_rescue.rs`.
- **Reversible Familiar Onboarding Profiles & Multi-Layout Shortcut Translator (`#313`)** — `EXPERIENCE_SCHEMA = "rustic-experience-v1"`, `crates/ui/src/experience_profiles.rs` (`familiar.rs`, `shortcuts.rs`), and `crates/ui/tests/familiar_and_generations.rs`.
- **6 Privilege-Independent Generations Complexity Presets (`#348`)** — `ComplexityPreset::{Essential, Standard, Advanced, Professional, Developer, Architect}` in `crates/ui/src/experience_profiles/generations.rs`, live `service:ui` RBus actions (`ui.experience_profile` and `ui.shortcut_translate`) in `apps/rbus-broker/src/engine/ui_a11y_ops.rs`, and `crates/ui/tests/familiar_and_generations.rs`.

All components are pure `#![no_std]` + `#![forbid(unsafe_code)]` Rust with zero new external crates, zero coarse permission tiers ([ADR-0002](architecture/ADR-0002-authority-and-delegation.md)), unconditional preservation of hardware-only Trusted System Prompts ([ADR-0007](architecture/ADR-0007-agent-system.md)), and 100% offline / 0% AI Clean Edition (`--no-default-features`) parity.

---

## 1. Architecture Overview

```mermaid
flowchart LR
    Boot["Boot-to-Rescue A11y (#284)\nInstaller -> Login -> Desktop -> Prompt -> Settings -> Rescue"] --> Auditor["audit_surface_accessibility\nfocus_traps == 0 / unlabeled == 0"]
    Boot --> DarkGuard["FrameLuminanceGuard\nZero Bright-Flash Transitions"]
    Boot --> LocalTts["LocalScreenReader & Offline TTS\nPrivate Field / Secret Masking"]
    Boot --> Overlays["Control Center & Quick Drawer\nTab / Shift+Tab / Enter / Esc"]

    Familiar["Familiar Onboarding (#313)\n6 Reversible Layouts + Branding Guard"] --> Translator["Multi-Layout Shortcut Translator\nUS / ISO-ES / DE / FR + Conflict Guard"]
    Translator --> Protected["ADR-0007 & A11y Protection\nCtrl+Alt+Del / Prompt / Super+Alt+S / Super+Plus"]

    Generations["Generations Complexity (#348)\nEssential -> Standard -> Advanced -> Pro -> Dev -> Architect"] --> SingleImpl["Single Underlying Action Impl\nsingle_action_implementation == true"]
    Generations --> Reach["Guaranteed Reachability\nA11y / Capture / Recovery / Approvals"]
    Generations --> AuthInv["ADR-0002 Authority Invariance\npreset_grants_privilege() == false"]

    Broker["RBus Broker (service:ui)\nui.experience_profile & ui.shortcut_translate"] --> AuthInv
    Broker --> Translator
```

### 1.1 Module & Responsibility Split

| Scope | Module / File | Responsibility |
| --- | --- | --- |
| Boot-to-Rescue A11y, Dark Startup & Local Semantic TTS (`#284`) | `crates/ui/src/a11y_boot.rs` (`audit.rs`, `screen_reader.rs`, `light_sensitive.rs`, `overlay_nav.rs`), `crates/ui/src/compositor/{a11y,control_center,quick_drawer,shell_state,keyboard_focus}.rs` | `A11Y_BOOT_SCHEMA`, `A11ySurfaceKind` 6-surface focus auditor (`Installer`, `Login`, `Desktop`, `TrustedPrompt`, `Settings`, `Rescue`), `LocalScreenReader` + offline `SpokenCue` / `OfflineCaptionLine` / `AssistiveInputAdapter` (`OfflineCaptions`, `OfflineVoice`, `EyeTracking`, `SwitchControl`), strict private-field & secret redaction (`"hidden input"` / `"[REDACTED]"`), `LightSensitiveProfile` (`ColorFilter`, 100–300% magnifier, 100–250% text scale, reduced motion, document dimming, `MEDICAL_GUARANTEE_CLAIMED = false`), `DARK_BOOT_SAFE_BG`, `FrameLuminanceGuard`, and keyboard `Tab` / `Shift+Tab` / `Enter` / `Space` / `Left` / `Right` / `Esc` navigation for Control Center & Quick Drawer. |
| Reversible Familiar Profiles (`#313`) | `crates/ui/src/experience_profiles.rs`, `crates/ui/src/experience_profiles/familiar.rs` | `EXPERIENCE_SCHEMA = "rustic-experience-v1"`, `FamiliarLayout::{StandardRustic, TraditionalTaskbar, Dock, WorkspaceOriented, Minimalist, Professional}`, non-mutating `preview_familiar_layout`, `apply_familiar_layout`, `revert_last_familiar_layout`, `reset_familiar_defaults` (preserving theme, font size, scale, a11y, documents, and original RusticOS Aurora Forge branding), `OnboardingTutorial`, `merge_preferences_on_upgrade`, and `run_first_session_fixture`. |
| Multi-Layout Shortcut Translator (`#313`) | `crates/ui/src/experience_profiles/shortcuts.rs` | `KeyboardLayout::{Us, IsoEs, De, Fr}`, `canonicalize_shortcut`, `translate_shortcut_or_query`, `detect_shortcut_conflict` (`ReservedTrustedSystem`, `AssistiveTechnology`, `AppBinding`), `assign_custom_binding`, `suggest_safe_alternatives`, and localized `screen_reader_shortcut_label`. |
| 6 Generations Complexity Presets (`#348`) | `crates/ui/src/experience_profiles/generations.rs` | `ComplexityPreset::{Essential, Standard, Advanced, Professional, Developer, Architect}`, `preset_grants_privilege() == false`, `verify_preset_authority_invariance`, `build_surface_model` (`Settings` & `Files`), `verify_guaranteed_reachability`, `complete_files_task_keyboard`, `complete_recovery_flow_keyboard`, `set_per_user_override`, `instant_reset_experience` (`Super+Alt+0`), `search_settings_route`, and `compare_novice_and_expert_tasks`. |
| Live Broker RBus Actions (`#313` + `#348`) | `apps/rbus-broker/src/engine/{ui_a11y_ops,dispatch_routes,call_requirements,schema}.rs` | Exposes `ui.experience_profile` (`READ` for query/preview; `WRITE` for apply/reset, explicitly emitting `authority_unchanged: true` and `preset_grants_privilege: false`) and `ui.shortcut_translate` (`READ`, multi-layout conflict + a11y labels) on `service:ui` without modifying `AuthorityTable`. |

---

## 2. Offline / 0% AI Keyboard-Only Workflows

Every workflow in `#284`, `#313`, and `#348` executes 100% offline with zero AI/LLM models, zero network calls, and full `--no-default-features` Clean Edition compatibility:

1. **Boot-to-Rescue Mouse-Free Journey (`#284`):**
   - Enable `LightSensitiveProfile` and dark startup surface early so `OsHandoff -> Login -> Desktop -> ThemeChange -> Wake -> CrashRecovery` transitions emit zero bright fallback frames (`bright_flash_frames == 0`).
   - Navigate Installer, Login, Desktop (including Control Center and Quick Drawer via `Tab` / `Shift+Tab` / `Enter` / `Space` / `Esc`), Trusted System Prompt (`ADR-0007`), Settings, and Rescue exclusively via keyboard while receiving deterministic `LocalScreenReader` cues.
   - Any password field, `/vault` path, or token (`sk-`, `ghp_`, `Bearer `, `password=`, `SECRET:`) is masked (`"hidden input"` / redacted) before reaching `spoken_log` or `screen_reader_log`.
2. **Reversible Familiar Onboarding & Shortcut Translation (`#313`):**
   - Run `preview_familiar_layout(&state, FamiliarLayout::TraditionalTaskbar)` (or `ui.experience_profile op=preview`) to inspect layout deltas without mutating preferences or RusticOS Aurora Forge branding (`preserves_rustic_branding: true`).
   - Step through `OnboardingTutorial` entirely via keyboard (`Next`, `Back`, `SelectLayout`, `SelectPreset`, `Activate`, `Skip`, `Replay`).
   - Translate legacy chords (`Ctrl+Shift+Esc` -> `sysmon`, `Win+E` -> `files`, `Cmd+Space` / `Win+S` -> `launcher`, `PrtSc` / `ImprPant` / `Cmd+Shift+4` -> `screenshot`, `Alt+Tab` -> `window_switch`) or natural queries (`"administrador de tareas"`, `"task manager"`) across `US`, `ISO-ES`, `DE`, and `FR` layouts.
   - Assign available custom bindings (e.g. `Ctrl+Alt+M` -> `sysmon`), or reset anytime via `reset_familiar_defaults` (`ui.experience_profile op=reset`) without losing theme, font size, scale, accessibility settings, or user documents.
3. **Privilege-Independent Complexity Presets (`#348`):**
   - Switch freely across `Essential`, `Standard`, `Advanced`, `Professional`, `Developer`, and `Architect` — all 6 presets map onto the exact same canonical actions (`single_action_implementation: true`).
   - Complete Files (`vfs.list` -> `vfs.mkdir` -> `vfs.rename`) and Recovery (`snap.rollback` -> `approval.list`) workflows strictly via keyboard in every preset.
   - Reach less-common expert settings (e.g. `sys.driver_domains`, `audit.tail`) even from `Essential` via `search_settings_route` (`Ctrl+K`), or restore Standard defaults instantly with `Super+Alt+0` (`instant_reset_experience`).
   - Across ALL 6 presets on both Settings and Files, **Accessibility (`ui.a11y_config`)**, **Active Capture / Privacy Status (`sys.privacy_radar`)**, **Recovery (`snap.rollback`)**, and **Protected Approvals (`approval.list`)** remain unconditionally keyboard-reachable.

---

## 3. Negative Cases & Fail-Closed Security Invariants

| Negative Case | Issue | Trigger | Guaranteed Fail-Closed Result |
| --- | --- | --- | --- |
| **Focus trap or unlabeled control** | `#284` | Missing name/role or cyclic trap on any Boot-to-Rescue surface | `audit_surface_accessibility` fails the surface check (`focus_traps > 0` or `unlabeled_controls > 0`); verified surfaces enforce `focus_traps == 0 && unlabeled_controls == 0`. |
| **Unexpected bright fallback frame** | `#284` | Bright white/high-luminance frame injected during boot handoff, wake, theme change, or crash recovery | `FrameLuminanceGuard` rejects the transition and increments `bright_flash_frames > 0`. |
| **Secret / password vocalization leak** | `#284` | Password input, `/vault/...` path, or token (`sk-`, `ghp_`, `Bearer `, `password=`, `SECRET:`) focused under screen reader / TTS | Masked immediately (`"hidden input"` / redacted); secret plaintext NEVER appears in spoken cues or `screen_reader_log`. |
| **Assistive adapter spoofing Trusted Prompt** | `#284` | Offline caption/voice/eye-tracking `AssistiveInputAdapter` attempts to confirm an armed `ADR-0007` Trusted System Prompt | Routed through the standard action API (`InputOrigin::Synthetic`); blocked unconditionally from confirming hardware-only Trusted Prompts. |
| **Reserved trusted shortcut override** | `#313` | User or profile attempts to bind `Ctrl+Alt+Del` (`Ctrl+Alt+Supr`), `Esc`, `Enter`, `Super+Alt+Esc`, or hijack `Alt+Tab` | Rejected (`accepted: false`, `overridable: false`, `ShortcutConflictKind::ReservedTrustedSystem`, `ADR-0007`) with conflict-free `safe_alternatives` and localized screen-reader notice. |
| **Assistive technology shortcut override** | `#313` | Attempt to bind `Super+Alt+S` (screen reader), `Super+Plus` / `Super+Más` (magnifier), `Super+Minus`, `Super+Alt+H`, `Super+Alt+D`, or `Super+Alt+T` | Rejected (`accepted: false`, `overridable: false`, `ShortcutConflictKind::AssistiveTechnology`) with safe alternatives and localized screen-reader notice. |
| **Upgrade collision with new reserved chord** | `#313` | Schema upgrade (`v1 -> v2`) introduces a new `ADR-0007` reserved chord colliding with a legacy custom binding | `merge_preferences_on_upgrade` preserves unrelated prefs & non-conflicting bindings, flags updated-default overlaps for review, and quarantines colliding reserved shortcuts (`quarantined: true`). |
| **`Essential -> Architect` privilege escalation** | `#348` | Restricted non-admin account (holding only `service:ui READ|WRITE`) switches complexity preset to `Architect` | `preset_grants_privilege() == false`, `authority_unchanged: true`, broker `AuthorityTable` grants remain byte-identical, and protected `service:sys` / `service:pkg` / `/vault` operations continue failing with `RBusError::Denied` without disclosing restricted data. |
| **Hiding mandatory safety/a11y controls** | `#348` | Per-user `ComplexityOverride` attempts to hide Accessibility, Capture/Privacy, Recovery, or Protected Approvals | Rejected with `ExperienceError::MandatoryControlProtected`; all 4 controls remain primary keyboard-reachable in all 6 presets. |

---

## 4. Reproduction & Verification Steps

Run from the repository root with the Rust toolchain on `PATH`:

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# 1. Formatting and strict workspace lints (host targets)
cargo fmt --all -- --check
cargo clippy -p rustic-ui -p rustic-rbus-broker --all-targets --locked -- -D warnings

# 2. Full UI + Broker unit & acceptance suites (default features)
cargo test -p rustic-ui -p rustic-rbus-broker --locked

# 3. Clean Edition (0% AI, --no-default-features) verification
cargo test -p rustic-rbus-broker --no-default-features --locked
cargo test -p rustic-ui --no-default-features --test familiar_and_generations --locked
cargo test -p rustic-ui --no-default-features --test a11y_boot_to_rescue --locked

# 4. Bare-metal #![no_std] target verification (x86_64-unknown-none)
cargo clippy -p rustic-ui -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings

# 5. Modularity ceilings and architectural invariant guards
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

### Live Broker Smoke Scenarios (`service:ui`)

- **Preview without mutation:** `ui.experience_profile` with `op="preview"`, `layout="dock"`, `preset="architect"` -> `applied=false`, `authority_unchanged=true`, `preset_grants_privilege=false`.
- **Apply & verify non-escalation:** `ui.experience_profile` with `op="apply"`, `layout="traditional_taskbar"`, `preset="architect"` on a non-admin caller holding only `service:ui (READ|WRITE)` -> `applied=true`, `authority_unchanged=true`; subsequent `sys.power` and `pkg.install` calls return `Err(RBusError::Denied)`.
- **Localized shortcut translation & conflict guard:** `ui.shortcut_translate` with `query="Ctrl+Shift+Esc"`, `keymap="es"` -> `native_command="sysmon"`, `localized_name="Monitor del sistema"`; `query="Ctrl+Alt+Del"` -> `conflict_kind="reserved_trusted_system"`, `overridable=false`; `query="Super+Alt+S"` -> `conflict_kind="assistive_technology"`, `overridable=false`.

---

## 5. Honest Scope & Limitations

1. **No Medical or Clinical Guarantees (`medical_guarantee_claimed: false`):**
   The light-sensitive profile, dark startup defaults, reduced motion, color filters, magnification, and document dimming are **user comfort and accessibility preferences only**. RusticOS makes no medical, neurological, photosensitive-epilepsy, or clinical safety claims.
2. **Display & Firmware Handoff Boundaries (`DisplayControlBoundary`):**
   - **Covered by RusticOS software compositor:** `PixelLuminanceAdjustment` and `GuestFramebuffer` surfaces after kernel/compositor handoff (dark boot surface, login, desktop, overlays, theme switch, wake, and crash recovery transitions audited by `FrameLuminanceGuard`).
   - **Outside RusticOS software pixel control:** `FirmwarePreHandoff` (motherboard UEFI/BIOS splash screens and pre-GOP firmware resets), `PhysicalBacklightHw` (panel PWM flicker, minimum hardware backlight floor, or uncalibrated OLED/LCD voltage curves without a hardware backlight driver), and external `HdrPipeline` / monitor OSD tone-mapping.
3. **Validation Evidence Boundary:**
   - **Verified deterministically on host:** Pure `#![no_std]` unit and acceptance fixtures (`crates/ui/tests/a11y_boot_to_rescue.rs`, `crates/ui/tests/familiar_and_generations.rs`, and `apps/rbus-broker` `ui_a11y_ops` tests) plus `x86_64-unknown-none` `no_std` compilation checks.
   - **Booted QEMU vs Physical Hardware:** Booted QEMU tests validate virtualized GOP/VirtIO-GPU framebuffer and keyboard paths, not physical monitor backlight response, real ACPI display drivers, hardware braille displays, or real audio TTS playback on untested bare-metal laptops.
4. **Offline Prototype TTS & Assistive Adapters:**
   `LocalScreenReader` emits deterministic structured semantic speech cues (`SpokenCue`) and routes `AssistiveInputAdapter` events strictly through the standard `ADR-0007` action boundary; neural/cloud speech synthesis is intentionally excluded to preserve 0% AI offline operation and privacy.
