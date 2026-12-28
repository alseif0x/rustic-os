# SPDX-License-Identifier: Apache-2.0
"""Four-Domain Daily-Work Workflow Harness (#316) for RusticOS.

Defines versioned workflow manifests (`rustic-workflow-manifest-v1`, schema v1)
and a deterministic local execution harness covering all four `#316` user
journeys:

  1. `development` — Complete local verifiable developer journey executed on
     disposable local git repositories (`git init --bare`, `git clone`, code
     fix, compile + unit test artifact check, human-vs-agent diff comparison,
     and local bare-remote push/verify), repeatable after simulated profile
     updates with zero external network or machine dependencies.
  2. `office` — Partially supported: native UTF-8 Markdown/CSV/HTML/text edit
     and formula verification executes locally; LibreOffice DOCX/XLSX/PDF
     round-trip honestly reports `first_blocker =
     "guest_app_domain_office_bundle_not_installed"`, and optional WebRTC call
     reports `tier3_external_hardware_and_network`.
  3. `music` — Partially supported / Tier-3 hardware gated: native 48 kHz
     16-bit PCM RIFF `.wav` generation & header/RMS/checksum verification
     executes locally; physical USB RT audio + MIDI + DAW plugin chain
     honestly reports `first_blocker =
     "tier3_physical_midi_and_rt_audio_hardware_required"` (`#344` / `#287`).
  4. `business` — Partially supported / external sandbox & DNIe gated: native
     synthetic invoice/ledger JSON arithmetic & SHA-256 verification executes
     locally with zero real PII or transactions; Odoo sandbox reports
     `first_blocker = "external_odoo_sandbox_not_configured"` and Spanish DNIe
     + AutoFirma reports `tier3_physical_dnie_smartcard_and_autofirma_required`.

Every native step inspects actual artifact contents (NEVER process exit code
alone). Uses Python 3 standard library modules only. Performs zero real
submissions, zero production writes, zero private certificates, zero paid
transactions, and zero external network calls.
"""

from __future__ import annotations

from collections.abc import Mapping
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import html
import io
import json
import math
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time
from types import MappingProxyType
from typing import Any
import wave

ROOT = Path(__file__).resolve().parents[2]

WORKFLOW_FORMAT = "rustic-workflow-manifest-v1"
SCHEMA_VERSION = 1

VALID_EXECUTION_PATHS: tuple[str, ...] = (
    "native",
    "guest",
    "browser",
    "remote",
    "unsupported",
)
VALID_STEP_STATUSES: tuple[str, ...] = (
    "passed",
    "failed",
    "blocked",
    "skipped",
)
WORKFLOW_IDS: tuple[str, ...] = (
    "development",
    "office",
    "music",
    "business",
)

REQUIRED_STEP_FIELDS: tuple[str, ...] = (
    "step_id",
    "description",
    "execution_path",
    "blocking",
    "prerequisites",
    "expected_artifact",
    "quality_check",
    "cleanup",
)


class WorkflowHarnessError(ValueError):
    """Raised when a workflow manifest or harness invocation is invalid."""


@dataclass(frozen=True)
class WorkflowStepSpec:
    """Immutable specification of one step in a `#316` workflow manifest."""

    step_id: str
    description: str
    execution_path: str
    blocking: bool
    prerequisites: tuple[str, ...]
    expected_artifact: str
    quality_check: str
    cleanup: str
    optional: bool = False
    blocker_id: str | None = None
    blocker_detail: str = ""
    linked_issues: tuple[str, ...] = ()

    def to_manifest_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "step_id": self.step_id,
            "description": self.description,
            "execution_path": self.execution_path,
            "blocking": self.blocking,
            "optional": self.optional,
            "prerequisites": list(self.prerequisites),
            "expected_artifact": self.expected_artifact,
            "quality_check": self.quality_check,
            "cleanup": self.cleanup,
        }
        if self.blocker_id is not None:
            payload["expected_blocker"] = self.blocker_id
        if self.blocker_detail:
            payload["blocker_detail"] = self.blocker_detail
        if self.linked_issues:
            payload["linked_issues"] = list(self.linked_issues)
        return payload


@dataclass(frozen=True)
class WorkflowManifestSpec:
    """Immutable specification of one `#316` daily-work workflow."""

    workflow_id: str
    title: str
    domain: str
    support_tier: str
    summary: str
    steps: tuple[WorkflowStepSpec, ...]

    def to_manifest_dict(self) -> dict[str, Any]:
        return {
            "format": WORKFLOW_FORMAT,
            "schema_version": SCHEMA_VERSION,
            "workflow_id": self.workflow_id,
            "title": self.title,
            "domain": self.domain,
            "support_tier": self.support_tier,
            "summary": self.summary,
            "safety_attestations": _safety_attestations(),
            "steps": [step.to_manifest_dict() for step in self.steps],
        }


def _safety_attestations() -> dict[str, bool]:
    return {
        "disposable_workspace_only": True,
        "zero_real_submissions": True,
        "zero_production_writes": True,
        "zero_private_certificates": True,
        "zero_paid_transactions": True,
        "zero_external_network_calls": True,
    }


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"/home/[A-Za-z0-9._-]+"), "/home/<redacted>"),
    (re.compile(r"/Users/[A-Za-z0-9._-]+"), "/Users/<redacted>"),
    (re.compile(r"[A-Za-z]:[\\/]Users[\\/][A-Za-z0-9._-]+"), "C:/Users/<redacted>"),
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL),
        "<redacted_private_key>",
    ),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE), "Bearer <redacted>"),
    (re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{8,}\b"), "<redacted_token>"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{8,}\b"), "<redacted_token>"),
)


def redact_workflow_report(value: Any) -> Any:
    """Recursively redact host home directories and secret tokens from reports."""
    if isinstance(value, str):
        out = value
        for pattern, replacement in _REDACT_PATTERNS:
            out = pattern.sub(replacement, out)
        return out
    if isinstance(value, Mapping):
        return {str(k): redact_workflow_report(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_workflow_report(item) for item in value]
    if isinstance(value, tuple):
        return [redact_workflow_report(item) for item in value]
    if isinstance(value, Path):
        return redact_workflow_report(value.as_posix())
    return value


# ---------------------------------------------------------------------------
# Versioned 4-Domain Workflow Manifest Definitions (#316)
# ---------------------------------------------------------------------------

WORKFLOW_SPECS: tuple[WorkflowManifestSpec, ...] = (
    WorkflowManifestSpec(
        workflow_id="development",
        title="Software Development End-to-End Local Journey",
        domain="development",
        support_tier="complete_local_verifiable",
        summary=(
            "Complete offline local developer journey executed inside a disposable "
            "TemporaryDirectory: real bare git remote + clone, concrete source fix, "
            "compilation & test oracle inspecting exact output artifact bytes, "
            "human-vs-agent diff parity check, and local bare-remote push verification."
        ),
        steps=(
            WorkflowStepSpec(
                step_id="dev_clone_repo",
                description="Initialize a disposable local bare git remote, seed fixture commit, and clone into working repo.",
                execution_path="native",
                blocking=True,
                prerequisites=("git_cli", "disposable_tempdir"),
                expected_artifact="workspace/.git + workspace/src/calculator.py (initial buggy commit)",
                quality_check="Verify 40-hex HEAD SHA, git worktree integrity, and exact seeded buggy source SHA-256.",
                cleanup="TemporaryDirectory removes bare remote and cloned workspace automatically.",
            ),
            WorkflowStepSpec(
                step_id="dev_apply_fix",
                description="Apply concrete discount-sign bug fix in src/calculator.py and inspect git diff.",
                execution_path="native",
                blocking=True,
                prerequisites=("dev_clone_repo",),
                expected_artifact="workspace/src/calculator.py (patched) + unified git diff",
                quality_check="Verify exact fixed source bytes, expected unified diff hunks, and zero edits outside src/calculator.py.",
                cleanup="Contained inside disposable TemporaryDirectory.",
            ),
            WorkflowStepSpec(
                step_id="dev_build_and_test",
                description="Compile src/calculator.py and run unit fixture writing build/test_report.json.",
                execution_path="native",
                blocking=True,
                prerequisites=("python3_stdlib", "dev_apply_fix"),
                expected_artifact="workspace/build/test_report.json + compiled bytecode",
                quality_check=(
                    "Inspect build/test_report.json bytes directly (never exit code alone): verify "
                    "computed_totals == [90.0, 150.0, 50.0], passed == True, and matching source_sha256."
                ),
                cleanup="Contained inside disposable TemporaryDirectory.",
            ),
            WorkflowStepSpec(
                step_id="dev_review_human_vs_agent",
                description="Compare change produced with vs without an agent across two isolated disposable checkouts.",
                execution_path="native",
                blocking=True,
                prerequisites=("dev_build_and_test",),
                expected_artifact="deterministic human-vs-agent parity diff report",
                quality_check=(
                    "Verify byte-for-byte identical fixed source SHA-256 between human-only and "
                    "agent-assisted checkouts and zero unauthorized edits to unrelated files."
                ),
                cleanup="Both disposable checkouts removed with TemporaryDirectory.",
            ),
            WorkflowStepSpec(
                step_id="dev_publish_local_remote",
                description="Commit verified fix and push to disposable local bare git remote (zero external network).",
                execution_path="native",
                blocking=True,
                prerequisites=("dev_review_human_vs_agent",),
                expected_artifact="remote.git refs/heads/main commit + src/calculator.py blob",
                quality_check=(
                    "Independently inspect remote.git via git rev-parse and git show refs/heads/main:src/calculator.py "
                    "confirming exact remote commit SHA and exact committed file content bytes."
                ),
                cleanup="Disposable bare remote removed with TemporaryDirectory.",
            ),
        ),
    ),
    WorkflowManifestSpec(
        workflow_id="office",
        title="Office Productivity & Collaboration Journey",
        domain="office",
        support_tier="partially_supported_guest_blocked",
        summary=(
            "Partially supported office journey: native UTF-8 Markdown, CSV formula "
            "arithmetic, and HTML/plain-text export run and verify locally; LibreOffice "
            "DOCX/XLSX/PDF pagination requires the optional Linux App-Domain bundle "
            "(M101-M103), and WebRTC video call is optional Tier-3 hardware/network."
        ),
        steps=(
            WorkflowStepSpec(
                step_id="office_local_doc_csv_html",
                description="Edit local UTF-8 document, verify CSV formula table arithmetic, and export HTML + plain text.",
                execution_path="native",
                blocking=True,
                prerequisites=("python3_stdlib", "disposable_tempdir"),
                expected_artifact="quarterly_summary.md + budget.csv + quarterly_summary.html + quarterly_summary.txt",
                quality_check=(
                    "Parse budget.csv verifying row sum == 1250.00, inspect UTF-8 Markdown/text content, "
                    "verify HTML5 structure with exact rendered totals and zero unescaped script tags."
                ),
                cleanup="TemporaryDirectory removes all disposable office documents.",
            ),
            WorkflowStepSpec(
                step_id="office_libreoffice_docx_xlsx_pdf",
                description="Round-trip DOCX/XLSX through LibreOffice inside Linux App-Domain and verify PDF pagination.",
                execution_path="guest",
                blocking=True,
                prerequisites=("linux_app_domain_m101_m103", "libreoffice_guest_bundle"),
                expected_artifact="roundtrip.docx + roundtrip.xlsx + paginated.pdf",
                quality_check="Inspect exported DOCX/XLSX XML contents and PDF page count/text extraction.",
                cleanup="Disposable guest workspace unmount.",
                blocker_id="guest_app_domain_office_bundle_not_installed",
                blocker_detail=(
                    "RusticOS Linux App-Domain runtime (M101-M103) exists, but no local Linux "
                    "App-Domain bundle containing LibreOffice is installed in offline CI."
                ),
                linked_issues=("#316",),
            ),
            WorkflowStepSpec(
                step_id="office_webrtc_test_call",
                description="Optional consented WebRTC audio/video test call in browser.",
                execution_path="browser",
                blocking=False,
                optional=True,
                prerequisites=("physical_camera_mic", "consented_external_webrtc_peer"),
                expected_artifact="webrtc_ice_media_stats.json",
                quality_check="Verify ICE connection state and bidirectional RTP packet counts.",
                cleanup="Close test peer connection and revoke ephemeral media permissions.",
                blocker_id="tier3_external_hardware_and_network",
                blocker_detail=(
                    "Optional Tier-3 browser step requires physical audio/video peripherals and "
                    "a consented external WebRTC signaling peer outside offline CI."
                ),
                linked_issues=("#316",),
            ),
        ),
    ),
    WorkflowManifestSpec(
        workflow_id="music",
        title="Music Creation & Low-Latency Audio Journey",
        domain="music",
        support_tier="partially_supported_tier3_hardware_gated",
        summary=(
            "Partially supported / Tier-3 hardware-gated music journey: native 48 kHz "
            "16-bit PCM RIFF .wav synthesis and header/waveform/checksum verification "
            "run locally; physical USB audio interface, MIDI controller, and RT DAW "
            "plugin chain remain gated on Tier-3 hardware (#344 / #287)."
        ),
        steps=(
            WorkflowStepSpec(
                step_id="music_local_wav_pcm_fixture",
                description="Generate a 48 kHz 16-bit mono PCM RIFF .wav tone fixture and verify header + sample RMS.",
                execution_path="native",
                blocking=True,
                prerequisites=("python3_stdlib", "disposable_tempdir"),
                expected_artifact="test_tone_440hz.wav (48 kHz, 16-bit mono PCM, 4,800 frames)",
                quality_check=(
                    "Inspect raw RIFF/WAVE/fmt/data bytes, verify 48000 Hz / 1 ch / 16-bit / 4800 frames, "
                    "compute PCM RMS confirming non-silent 440 Hz sine energy, and verify deterministic SHA-256."
                ),
                cleanup="TemporaryDirectory removes generated .wav fixture.",
            ),
            WorkflowStepSpec(
                step_id="music_rt_audio_midi_daw_chain",
                description="Record and monitor through physical USB audio interface, MIDI controller, and low-latency DAW plugins.",
                execution_path="unsupported",
                blocking=True,
                prerequisites=("physical_usb_audio_interface", "physical_midi_controller", "rt_audio_scheduler"),
                expected_artifact="rt_xrun_latency_capture.json + rendered_mix.wav",
                quality_check="Verify measured round-trip audio latency, zero xruns, and MIDI note event capture.",
                cleanup="Release audio device and discard disposable capture buffer.",
                blocker_id="tier3_physical_midi_and_rt_audio_hardware_required",
                blocker_detail=(
                    "Requires physical USB audio interface, physical MIDI controller, and Tier-3 "
                    "real-time audio / plugin host validation tracked in #344 and #287."
                ),
                linked_issues=("#344", "#287", "#316"),
            ),
        ),
    ),
    WorkflowManifestSpec(
        workflow_id="business",
        title="Small-Business ERP & e-Government Compliance Journey",
        domain="business",
        support_tier="partially_supported_external_and_dnie_gated",
        summary=(
            "Partially supported business journey: native synthetic invoice/ledger JSON "
            "arithmetic and SHA-256 checksum verification run locally with zero real PII "
            "or transactions; Odoo sandbox sync and Spanish DNIe/AutoFirma certificate "
            "signing honestly report concrete blockers with zero private certs or real filings."
        ),
        steps=(
            WorkflowStepSpec(
                step_id="business_synthetic_invoice_ledger",
                description="Generate and validate a synthetic local invoice/ledger JSON export and SHA-256 manifest.",
                execution_path="native",
                blocking=True,
                prerequisites=("python3_stdlib", "disposable_tempdir"),
                expected_artifact="synthetic_ledger.json + synthetic_ledger.sha256",
                quality_check=(
                    "Parse synthetic_ledger.json verifying synthetic_fixture==True, zero real PII/certs, "
                    "exact line-item subtotal/VAT/grand_total math, and matching SHA-256 checksum."
                ),
                cleanup="TemporaryDirectory removes synthetic ledger and checksum files.",
            ),
            WorkflowStepSpec(
                step_id="business_odoo_sandbox_sync",
                description="Reconcile synthetic draft invoice against a disposable external Odoo sandbox instance.",
                execution_path="remote",
                blocking=True,
                prerequisites=("configured_odoo_sandbox_endpoint", "disposable_sandbox_credentials"),
                expected_artifact="odoo_sandbox_receipt.json",
                quality_check="Verify sandbox draft invoice ID and zero mutations against production ERP.",
                cleanup="Archive/delete disposable sandbox draft record.",
                blocker_id="external_odoo_sandbox_not_configured",
                blocker_detail=(
                    "No external disposable Odoo sandbox endpoint is configured in offline CI; "
                    "zero network calls, zero production writes, and zero paid transactions occurred."
                ),
                linked_issues=("#316",),
            ),
            WorkflowStepSpec(
                step_id="business_dnie_autofirma_sign",
                description="Sign synthetic test document using physical Spanish DNIe smartcard and AutoFirma.",
                execution_path="unsupported",
                blocking=True,
                prerequisites=("physical_dnie_smartcard_reader", "autofirma_runtime", "human_pin_entry"),
                expected_artifact="signed_synthetic_test.xsig (offline validation only, zero government submission)",
                quality_check="Verify XAdES/PAdES signature structure on synthetic fixture without submitting.",
                cleanup="Clear ephemeral signing workspace; zero private certificates stored in repo or CI.",
                blocker_id="tier3_physical_dnie_smartcard_and_autofirma_required",
                blocker_detail=(
                    "Requires physical Spanish DNIe smartcard hardware, PC/SC reader, and AutoFirma "
                    "runtime. Routine CI enforces zero private certificates and zero real submissions."
                ),
                linked_issues=("#316",),
            ),
        ),
    ),
)

WORKFLOW_SPECS_BY_ID: Mapping[str, WorkflowManifestSpec] = MappingProxyType(
    {spec.workflow_id: spec for spec in WORKFLOW_SPECS}
)


def validate_workflow_manifest(doc: Mapping[str, Any]) -> dict[str, Any]:
    """Validate a workflow manifest document fail-closed against `rustic-workflow-manifest-v1`."""
    if not isinstance(doc, Mapping):
        raise WorkflowHarnessError("workflow manifest must be a JSON object")
    if doc.get("format") != WORKFLOW_FORMAT:
        raise WorkflowHarnessError(
            f"format mismatch: expected {WORKFLOW_FORMAT!r}, got {doc.get('format')!r}"
        )
    sv = doc.get("schema_version")
    if type(sv) is not int or sv != SCHEMA_VERSION:
        raise WorkflowHarnessError(
            f"schema_version mismatch: expected strict int {SCHEMA_VERSION}, got {sv!r}"
        )
    wid = doc.get("workflow_id")
    if not isinstance(wid, str) or not wid.strip():
        raise WorkflowHarnessError("workflow_id must be a non-empty string")
    steps = doc.get("steps")
    if not isinstance(steps, list) or not steps:
        raise WorkflowHarnessError(f"workflow {wid!r} must declare a non-empty list of steps")

    seen_ids: set[str] = set()
    for idx, step in enumerate(steps):
        if not isinstance(step, Mapping):
            raise WorkflowHarnessError(f"step[{idx}] in {wid!r} must be an object")
        for req_key in REQUIRED_STEP_FIELDS:
            if req_key not in step:
                raise WorkflowHarnessError(f"step[{idx}] in {wid!r} missing required key {req_key!r}")
        sid = step["step_id"]
        if not isinstance(sid, str) or not sid.strip():
            raise WorkflowHarnessError(f"step[{idx}].step_id in {wid!r} must be a non-empty string")
        if sid in seen_ids:
            raise WorkflowHarnessError(f"duplicate step_id {sid!r} in workflow {wid!r}")
        seen_ids.add(sid)

        ep = step["execution_path"]
        if ep not in VALID_EXECUTION_PATHS:
            raise WorkflowHarnessError(
                f"step {sid!r} has invalid execution_path {ep!r}; expected one of {VALID_EXECUTION_PATHS}"
            )
        if type(step["blocking"]) is not bool:
            raise WorkflowHarnessError(f"step {sid!r}.blocking must be a strict boolean")
        if not isinstance(step["prerequisites"], list):
            raise WorkflowHarnessError(f"step {sid!r}.prerequisites must be a list")
        for text_key in ("description", "expected_artifact", "quality_check", "cleanup"):
            if not isinstance(step[text_key], str) or not step[text_key].strip():
                raise WorkflowHarnessError(f"step {sid!r}.{text_key} must be a non-empty string")

    return {"valid": True, "workflow_id": wid, "step_count": len(steps)}


def list_workflow_manifests() -> dict[str, Any]:
    """Return the versioned catalog of all 4 `#316` workflow manifests."""
    manifests = {spec.workflow_id: spec.to_manifest_dict() for spec in WORKFLOW_SPECS}
    for manifest in manifests.values():
        validate_workflow_manifest(manifest)
    return {
        "format": WORKFLOW_FORMAT,
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": _now_utc_iso(),
        "workflow_ids": list(WORKFLOW_IDS),
        "safety_attestations": _safety_attestations(),
        "workflows": manifests,
    }


# ---------------------------------------------------------------------------
# Concrete Fixtures & Real Local Native Execution Engines
# ---------------------------------------------------------------------------

_DEV_CALCULATOR_BUGGY = (
    "# SPDX-License-Identifier: Apache-2.0\n"
    "\"\"\"Disposable local development fixture module for #316 workflow harness.\"\"\"\n\n"
    "def compute_total(items: list[tuple[float, int]], discount_pct: float) -> float:\n"
    "    subtotal = sum(price * qty for price, qty in items)\n"
    "    factor = 1.0 + (discount_pct / 100.0)  # BUG: adds discount instead of subtracting\n"
    "    return round(subtotal * factor, 2)\n"
)

_DEV_CALCULATOR_FIXED = (
    "# SPDX-License-Identifier: Apache-2.0\n"
    "\"\"\"Disposable local development fixture module for #316 workflow harness.\"\"\"\n\n"
    "def compute_total(items: list[tuple[float, int]], discount_pct: float) -> float:\n"
    "    subtotal = sum(price * qty for price, qty in items)\n"
    "    factor = 1.0 - (discount_pct / 100.0)\n"
    "    return round(subtotal * factor, 2)\n"
)

_DEV_CALCULATOR_CORRUPT = (
    "# SPDX-License-Identifier: Apache-2.0\n"
    "\"\"\"Corrupted fixture used for negative quality_check tests.\"\"\"\n\n"
    "def compute_total(items: list[tuple[float, int]], discount_pct: float) -> float:\n"
    "    subtotal = sum(price * qty for price, qty in items)\n"
    "    factor = 1.0 - (discount_pct / 200.0)  # WRONG discount formula\n"
    "    return round(subtotal * factor, 2)\n"
)

_DEV_TEST_RUNNER_PY = (
    "# SPDX-License-Identifier: Apache-2.0\n"
    "import hashlib\n"
    "import json\n"
    "from pathlib import Path\n"
    "import sys\n\n"
    "ROOT = Path(__file__).resolve().parents[1]\n"
    "sys.path.insert(0, str(ROOT / 'src'))\n"
    "import calculator  # noqa: E402\n\n"
    "vectors = [\n"
    "    ([(50.0, 2)], 10.0, 90.0),\n"
    "    ([(40.0, 5)], 25.0, 150.0),\n"
    "    ([(25.0, 2)], 0.0, 50.0),\n"
    "]\n"
    "computed = [calculator.compute_total(items, disc) for items, disc, _ in vectors]\n"
    "expected = [exp for _, _, exp in vectors]\n"
    "passed = computed == expected\n"
    "src_bytes = (ROOT / 'src' / 'calculator.py').read_bytes()\n"
    "report = {\n"
    "    'passed': passed,\n"
    "    'computed_totals': computed,\n"
    "    'expected_totals': expected,\n"
    "    'source_sha256': hashlib.sha256(src_bytes).hexdigest(),\n"
    "}\n"
    "out = ROOT / 'build' / 'test_report.json'\n"
    "out.parent.mkdir(parents=True, exist_ok=True)\n"
    "out.write_text(json.dumps(report, indent=2) + '\\n', encoding='utf-8')\n"
    "sys.exit(0 if passed else 1)\n"
)

_DEV_README_MD = (
    "# Disposable RusticOS Development Fixture\n\n"
    "Local-only git repository exercised by `tools/workflow_harness.py` (#316).\n"
)


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_AUTHOR_NAME"] = "RusticOS Workflow Harness"
    env["GIT_AUTHOR_EMAIL"] = "workflow-harness@rusticos.local"
    env["GIT_COMMITTER_NAME"] = "RusticOS Workflow Harness"
    env["GIT_COMMITTER_EMAIL"] = "workflow-harness@rusticos.local"
    return env


def _run_git(args: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "git",
            "-c",
            "user.name=RusticOS Workflow Harness",
            "-c",
            "user.email=workflow-harness@rusticos.local",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
            *args,
        ],
        cwd=cwd,
        env=_git_env(),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _make_step_result(
    spec: WorkflowStepSpec,
    *,
    status: str,
    elapsed_ms: float,
    quality_check_passed: bool,
    quality_detail: str,
    process_exit_code: int | None = None,
    artifact_sha256: str | None = None,
    blocker_id: str | None = None,
    blocker_detail: str = "",
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        **spec.to_manifest_dict(),
        "status": status,
        "elapsed_ms": round(max(0.0, elapsed_ms), 3),
        "process_exit_code": process_exit_code,
        "quality_check_passed": quality_check_passed,
        "quality_detail": quality_detail,
        "artifact_sha256": artifact_sha256,
        "blocker_id": blocker_id,
        "blocker_detail": blocker_detail,
        "evidence": evidence or {},
    }
    return out


def _execute_blocked_step(spec: WorkflowStepSpec) -> dict[str, Any]:
    return _make_step_result(
        spec,
        status="blocked",
        elapsed_ms=0.0,
        quality_check_passed=False,
        quality_detail=f"Step blocked before execution: {spec.blocker_id}",
        process_exit_code=None,
        artifact_sha256=None,
        blocker_id=spec.blocker_id,
        blocker_detail=spec.blocker_detail,
        evidence={"linked_issues": list(spec.linked_issues)},
    )


def _run_development_pass(
    spec: WorkflowManifestSpec,
    *,
    profile_state: str,
    inject_corruption: Mapping[str, str],
) -> dict[str, Any]:
    """Execute the full 5-step real local git development journey in a disposable tempdir."""
    steps_by_id = {s.step_id: s for s in spec.steps}
    results: list[dict[str, Any]] = []
    pass_t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix=f"rustic-wf-dev-{profile_state}-") as tmp:
        tmp_dir = Path(tmp)
        bare_remote = tmp_dir / "remote.git"
        seed_repo = tmp_dir / "seed"
        work_repo = tmp_dir / "workspace"
        human_repo = tmp_dir / "workspace_human_only"
        profile_cfg = tmp_dir / "profile_state.json"
        profile_cfg.write_text(
            json.dumps({"profile_state": profile_state, "isolated": True}) + "\n",
            encoding="utf-8",
        )

        # ---- Step 1: Clone disposable local git fixture repository ----
        s1 = steps_by_id["dev_clone_repo"]
        t0 = time.perf_counter()
        bare_remote.mkdir(parents=True, exist_ok=True)
        seed_repo.mkdir(parents=True, exist_ok=True)
        p_bare = _run_git(["init", "--bare"], cwd=bare_remote)
        p_seed = _run_git(["init"], cwd=seed_repo)
        (seed_repo / "src").mkdir(parents=True, exist_ok=True)
        (seed_repo / "tests").mkdir(parents=True, exist_ok=True)
        (seed_repo / "src" / "calculator.py").write_text(_DEV_CALCULATOR_BUGGY, encoding="utf-8")
        (seed_repo / "tests" / "test_calculator.py").write_text(_DEV_TEST_RUNNER_PY, encoding="utf-8")
        (seed_repo / "README.md").write_text(_DEV_README_MD, encoding="utf-8")
        p_add = _run_git(["add", "."], cwd=seed_repo)
        p_commit = _run_git(["commit", "-m", "seed: initial buggy discount fixture"], cwd=seed_repo)
        p_remote = _run_git(["remote", "add", "origin", str(bare_remote)], cwd=seed_repo)
        p_push = _run_git(["push", "-u", "origin", "main"], cwd=seed_repo)
        p_clone = _run_git(["clone", str(bare_remote), str(work_repo)], cwd=tmp_dir)
        p_head = _run_git(["rev-parse", "HEAD"], cwd=work_repo) if work_repo.is_dir() else p_clone
        head_sha = p_head.stdout.strip()
        cloned_calc = work_repo / "src" / "calculator.py"
        if inject_corruption.get("dev_clone_repo") == "corrupt_clone":
            cloned_calc.write_text("# corrupted clone\n", encoding="utf-8")
        cloned_bytes = cloned_calc.read_bytes() if cloned_calc.is_file() else b""
        cloned_sha = _sha256_bytes(cloned_bytes)
        expected_buggy_sha = _sha256_text(_DEV_CALCULATOR_BUGGY)
        s1_rc = max(
            abs(p.returncode)
            for p in (p_bare, p_seed, p_add, p_commit, p_remote, p_push, p_clone, p_head)
        )
        s1_ok = (
            s1_rc == 0
            and (work_repo / ".git").is_dir()
            and len(head_sha) == 40
            and cloned_sha == expected_buggy_sha
        )
        results.append(
            _make_step_result(
                s1,
                status="passed" if s1_ok else "failed",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                process_exit_code=s1_rc,
                quality_check_passed=s1_ok,
                quality_detail=(
                    f"Verified local bare clone HEAD={head_sha[:12]} and exact buggy fixture SHA-256."
                    if s1_ok
                    else f"Clone content check failed (rc={s1_rc}, head={head_sha!r}, sha_match={cloned_sha == expected_buggy_sha})."
                ),
                artifact_sha256=cloned_sha,
                evidence={"initial_head_sha": head_sha, "profile_state": profile_state},
            )
        )

        # ---- Step 2: Apply concrete fix & verify diff contents ----
        s2 = steps_by_id["dev_apply_fix"]
        t0 = time.perf_counter()
        if inject_corruption.get("dev_apply_fix") == "wrong_formula":
            patched_src = _DEV_CALCULATOR_CORRUPT
        else:
            patched_src = _DEV_CALCULATOR_FIXED
        cloned_calc.write_text(patched_src, encoding="utf-8")
        p_diff = _run_git(["diff", "--", "src/calculator.py"], cwd=work_repo)
        p_status = _run_git(["status", "--porcelain"], cwd=work_repo)
        changed_files = [
            line[3:].strip() for line in p_status.stdout.splitlines() if len(line) >= 4
        ]
        patched_sha = _sha256_bytes(cloned_calc.read_bytes())
        expected_fixed_sha = _sha256_text(_DEV_CALCULATOR_FIXED)
        diff_has_fix = (
            "-    factor = 1.0 + (discount_pct / 100.0)" in p_diff.stdout
            and "+    factor = 1.0 - (discount_pct / 100.0)" in p_diff.stdout
        )
        s2_ok = (
            p_diff.returncode == 0
            and p_status.returncode == 0
            and diff_has_fix
            and patched_sha == expected_fixed_sha
            and changed_files == ["src/calculator.py"]
        )
        results.append(
            _make_step_result(
                s2,
                status="passed" if s2_ok else "failed",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                process_exit_code=p_diff.returncode,
                quality_check_passed=s2_ok,
                quality_detail=(
                    "Verified exact diff hunk and fixed src/calculator.py SHA-256 with zero extraneous edits."
                    if s2_ok
                    else f"Fix content/diff verification failed (diff_has_fix={diff_has_fix}, sha_match={patched_sha == expected_fixed_sha}, changed={changed_files})."
                ),
                artifact_sha256=patched_sha,
                evidence={"changed_files": changed_files, "diff_bytes": len(p_diff.stdout.encode("utf-8"))},
            )
        )

        # ---- Step 3: Compile & run fixture check inspecting output artifact bytes ----
        s3 = steps_by_id["dev_build_and_test"]
        t0 = time.perf_counter()
        p_compile = subprocess.run(
            [sys.executable, "-m", "py_compile", "src/calculator.py"],
            cwd=work_repo,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        p_test = subprocess.run(
            [sys.executable, "tests/test_calculator.py"],
            cwd=work_repo,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        report_path = work_repo / "build" / "test_report.json"
        # Negative-test hook: corrupt artifact content even if test process exited 0!
        if inject_corruption.get("dev_build_and_test") == "corrupt_report" and report_path.is_file():
            corrupted = json.loads(report_path.read_text(encoding="utf-8"))
            corrupted["computed_totals"] = [110.0, 250.0, 50.0]
            report_path.write_text(json.dumps(corrupted, indent=2) + "\n", encoding="utf-8")

        report_bytes = report_path.read_bytes() if report_path.is_file() else b""
        report_sha = _sha256_bytes(report_bytes) if report_bytes else None
        parsed_report: dict[str, Any] = {}
        parse_err = ""
        try:
            parsed_report = json.loads(report_bytes.decode("utf-8"))
        except Exception as exc:
            parse_err = str(exc)

        s3_rc = max(abs(p_compile.returncode), abs(p_test.returncode))
        s3_content_ok = (
            not parse_err
            and parsed_report.get("passed") is True
            and parsed_report.get("computed_totals") == [90.0, 150.0, 50.0]
            and parsed_report.get("expected_totals") == [90.0, 150.0, 50.0]
            and parsed_report.get("source_sha256") == expected_fixed_sha
        )
        s3_ok = s3_rc == 0 and s3_content_ok
        results.append(
            _make_step_result(
                s3,
                status="passed" if s3_ok else "failed",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                process_exit_code=s3_rc,
                quality_check_passed=s3_ok,
                quality_detail=(
                    "Compiled cleanly and verified build/test_report.json artifact vectors [90.0, 150.0, 50.0] + source SHA-256."
                    if s3_ok
                    else (
                        f"Output artifact quality check failed despite exit_code={s3_rc}: "
                        f"computed={parsed_report.get('computed_totals')!r}, parse_err={parse_err!r}"
                    )
                ),
                artifact_sha256=report_sha,
                evidence={
                    "computed_totals": parsed_report.get("computed_totals"),
                    "source_sha256": parsed_report.get("source_sha256"),
                },
            )
        )

        # ---- Step 4: Review change with vs without an agent ----
        s4 = steps_by_id["dev_review_human_vs_agent"]
        t0 = time.perf_counter()
        p_hclone = _run_git(["clone", str(bare_remote), str(human_repo)], cwd=tmp_dir)
        human_calc = human_repo / "src" / "calculator.py"
        if human_calc.is_file():
            human_calc.write_text(_DEV_CALCULATOR_FIXED, encoding="utf-8")
        if inject_corruption.get("dev_review_human_vs_agent") == "unauthorized_edit":
            (work_repo / "README.md").write_text(_DEV_README_MD + "unauthorized edit\n", encoding="utf-8")
        p_hdiff = _run_git(["diff", "--", "src/calculator.py"], cwd=human_repo) if human_repo.is_dir() else p_hclone
        p_adiff = _run_git(["diff", "--", "src/calculator.py"], cwd=work_repo)
        p_astat = _run_git(["status", "--porcelain", "--untracked-files=no"], cwd=work_repo)
        tracked_modified = [
            line[3:].strip() for line in p_astat.stdout.splitlines() if len(line) >= 4
        ]
        human_sha = _sha256_bytes(human_calc.read_bytes()) if human_calc.is_file() else ""
        agent_sha = _sha256_bytes(cloned_calc.read_bytes()) if cloned_calc.is_file() else ""
        s4_rc = max(abs(p_hclone.returncode), abs(p_hdiff.returncode), abs(p_adiff.returncode))
        s4_ok = (
            s4_rc == 0
            and human_sha == agent_sha == expected_fixed_sha
            and p_hdiff.stdout == p_adiff.stdout
            and tracked_modified == ["src/calculator.py"]
        )
        results.append(
            _make_step_result(
                s4,
                status="passed" if s4_ok else "failed",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                process_exit_code=s4_rc,
                quality_check_passed=s4_ok,
                quality_detail=(
                    "Human-only and agent-assisted checkouts produced byte-identical src/calculator.py and git diff with zero unauthorized edits."
                    if s4_ok
                    else f"Human-vs-agent review mismatch (human_sha==agent_sha: {human_sha == agent_sha}, tracked_modified={tracked_modified})."
                ),
                artifact_sha256=agent_sha,
                evidence={
                    "human_sha256": human_sha,
                    "agent_sha256": agent_sha,
                    "tracked_modified": tracked_modified,
                },
            )
        )

        # ---- Step 5: Push/publish to disposable local bare remote & verify remote content ----
        s5 = steps_by_id["dev_publish_local_remote"]
        t0 = time.perf_counter()
        p_stage = _run_git(["add", "src/calculator.py"], cwd=work_repo)
        p_cm = _run_git(["commit", "-m", f"fix: subtract discount percentage ({profile_state})"], cwd=work_repo)
        p_local_sha = _run_git(["rev-parse", "HEAD"], cwd=work_repo)
        p_push2 = _run_git(["push", "origin", "HEAD:refs/heads/main"], cwd=work_repo)
        p_rem_sha = _run_git(["--git-dir", str(bare_remote), "rev-parse", "refs/heads/main"], cwd=tmp_dir)
        p_rem_show = _run_git(
            ["--git-dir", str(bare_remote), "show", "refs/heads/main:src/calculator.py"],
            cwd=tmp_dir,
        )
        local_commit = p_local_sha.stdout.strip()
        remote_commit = p_rem_sha.stdout.strip()
        remote_content = p_rem_show.stdout
        if inject_corruption.get("dev_publish_local_remote") == "corrupt_remote_blob":
            remote_content = "# corrupted remote blob\n"
        remote_blob_sha = _sha256_text(remote_content)
        s5_rc = max(
            abs(p.returncode)
            for p in (p_stage, p_cm, p_local_sha, p_push2, p_rem_sha, p_rem_show)
        )
        s5_ok = (
            s5_rc == 0
            and len(local_commit) == 40
            and local_commit == remote_commit
            and remote_commit != head_sha
            and remote_blob_sha == expected_fixed_sha
        )
        results.append(
            _make_step_result(
                s5,
                status="passed" if s5_ok else "failed",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                process_exit_code=s5_rc,
                quality_check_passed=s5_ok,
                quality_detail=(
                    f"Verified local bare remote refs/heads/main={remote_commit[:12]} and exact remote src/calculator.py bytes."
                    if s5_ok
                    else f"Remote publish verification failed (rc={s5_rc}, commit_match={local_commit == remote_commit}, blob_match={remote_blob_sha == expected_fixed_sha})."
                ),
                artifact_sha256=remote_blob_sha,
                evidence={
                    "local_commit_sha": local_commit,
                    "remote_commit_sha": remote_commit,
                    "remote_blob_sha256": remote_blob_sha,
                    "local_bare_remote_only": True,
                },
            )
        )

    total_ms = round((time.perf_counter() - pass_t0) * 1000.0, 3)
    failed = [r["step_id"] for r in results if r["status"] == "failed"]
    return {
        "profile_state": profile_state,
        "status": "passed" if not failed else "failed",
        "elapsed_ms": total_ms,
        "failure_points": failed,
        "first_blocker": None,
        "blockers": [],
        "committed_artifact_sha256": results[-1]["artifact_sha256"],
        "zero_external_machine_dependency": True,
        "steps": results,
    }


def _run_office_pass(
    spec: WorkflowManifestSpec,
    *,
    profile_state: str,
    inject_corruption: Mapping[str, str],
) -> dict[str, Any]:
    """Execute native office doc/CSV/HTML check and honestly report guest/browser blockers."""
    steps_by_id = {s.step_id: s for s in spec.steps}
    results: list[dict[str, Any]] = []
    pass_t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix=f"rustic-wf-office-{profile_state}-") as tmp:
        tmp_dir = Path(tmp)
        s1 = steps_by_id["office_local_doc_csv_html"]
        t0 = time.perf_counter()

        rows = [
            ("Hardware Maintenance", 450.00),
            ("Backup Storage", 325.50),
            ("Documentation Review", 474.50),
        ]
        computed_total = round(sum(amount for _, amount in rows), 2)

        md_path = tmp_dir / "quarterly_summary.md"
        md_content = (
            "# RusticOS Quarterly Office Summary\n\n"
            "- UTF-8 check: planificación y auditoría — 100% local\n"
            f"- Verified total: {computed_total:.2f} EUR\n"
        )
        md_path.write_text(md_content, encoding="utf-8")

        csv_path = tmp_dir / "budget.csv"
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(["item", "amount_eur", "formula_note"])
        for label, amount in rows:
            writer.writerow([label, f"{amount:.2f}", "line_item"])
        total_written = 999.99 if inject_corruption.get("office_local_doc_csv_html") == "bad_csv_total" else computed_total
        writer.writerow(["TOTAL", f"{total_written:.2f}", "=SUM(B2:B4)"])
        csv_path.write_text(buf.getvalue(), encoding="utf-8")

        html_rows = "\n".join(
            f"      <tr><td>{html.escape(label)}</td><td>{amount:.2f}</td></tr>"
            for label, amount in rows
        )
        html_path = tmp_dir / "quarterly_summary.html"
        html_content = (
            "<!DOCTYPE html>\n"
            "<html lang=\"en\">\n"
            "<head><meta charset=\"utf-8\"><title>RusticOS Office Summary</title></head>\n"
            "<body>\n"
            "  <h1>RusticOS Quarterly Office Summary</h1>\n"
            "  <table>\n"
            f"{html_rows}\n"
            f"      <tr><td><strong>TOTAL</strong></td><td><strong>{computed_total:.2f}</strong></td></tr>\n"
            "  </table>\n"
            "</body>\n"
            "</html>\n"
        )
        html_path.write_text(html_content, encoding="utf-8")

        txt_path = tmp_dir / "quarterly_summary.txt"
        txt_path.write_text(f"TOTAL={computed_total:.2f} EUR\n", encoding="utf-8")

        # Independent content verification (never trusting write success alone).
        parsed_rows = list(csv.DictReader(csv_path.read_text(encoding="utf-8").splitlines()))
        line_sum = round(
            sum(float(r["amount_eur"]) for r in parsed_rows if r["item"] != "TOTAL"),
            2,
        )
        recorded_total = next((float(r["amount_eur"]) for r in parsed_rows if r["item"] == "TOTAL"), -1.0)
        html_read = html_path.read_text(encoding="utf-8")
        md_read = md_path.read_text(encoding="utf-8")
        txt_read = txt_path.read_text(encoding="utf-8")

        s1_ok = (
            abs(line_sum - 1250.00) < 1e-6
            and abs(recorded_total - line_sum) < 1e-6
            and "planificación y auditoría" in md_read
            and "<!DOCTYPE html>" in html_read
            and "1250.00" in html_read
            and "<script" not in html_read.lower()
            and "TOTAL=1250.00 EUR" in txt_read
        )
        bundle_sha = _sha256_text(md_read + "\0" + csv_path.read_text(encoding="utf-8") + "\0" + html_read)
        results.append(
            _make_step_result(
                s1,
                status="passed" if s1_ok else "failed",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                process_exit_code=0,
                quality_check_passed=s1_ok,
                quality_detail=(
                    f"Verified UTF-8 Markdown, CSV formula sum ({line_sum:.2f} == {recorded_total:.2f}), and HTML5/text exports."
                    if s1_ok
                    else f"Office artifact verification failed (line_sum={line_sum:.2f}, recorded_total={recorded_total:.2f})."
                ),
                artifact_sha256=bundle_sha,
                evidence={"csv_line_sum": line_sum, "csv_recorded_total": recorded_total},
            )
        )

    results.append(_execute_blocked_step(steps_by_id["office_libreoffice_docx_xlsx_pdf"]))
    results.append(_execute_blocked_step(steps_by_id["office_webrtc_test_call"]))

    total_ms = round((time.perf_counter() - pass_t0) * 1000.0, 3)
    failed = [r["step_id"] for r in results if r["status"] == "failed"]
    blocking_blockers = [r["blocker_id"] for r in results if r["status"] == "blocked" and r["blocking"] and r["blocker_id"]]
    all_blockers = [r["blocker_id"] for r in results if r["status"] == "blocked" and r["blocker_id"]]
    status = "failed" if failed else ("blocked" if blocking_blockers else "passed")
    return {
        "profile_state": profile_state,
        "status": status,
        "elapsed_ms": total_ms,
        "failure_points": failed,
        "first_blocker": blocking_blockers[0] if blocking_blockers else None,
        "blockers": all_blockers,
        "committed_artifact_sha256": results[0]["artifact_sha256"],
        "zero_external_machine_dependency": True,
        "steps": results,
    }


def _run_music_pass(
    spec: WorkflowManifestSpec,
    *,
    profile_state: str,
    inject_corruption: Mapping[str, str],
) -> dict[str, Any]:
    """Execute native 48 kHz 16-bit RIFF WAV synthesis check and honestly report Tier-3 audio/MIDI blocker."""
    steps_by_id = {s.step_id: s for s in spec.steps}
    results: list[dict[str, Any]] = []
    pass_t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix=f"rustic-wf-music-{profile_state}-") as tmp:
        tmp_dir = Path(tmp)
        s1 = steps_by_id["music_local_wav_pcm_fixture"]
        t0 = time.perf_counter()

        sample_rate = 48_000
        num_frames = 4_800  # 0.1 s deterministic 440 Hz PCM fixture.
        freq_hz = 440.0
        amplitude = 0 if inject_corruption.get("music_local_wav_pcm_fixture") == "silent_wav" else 16_000
        samples = [
            int(round(amplitude * math.sin(2.0 * math.pi * freq_hz * idx / sample_rate)))
            for idx in range(num_frames)
        ]
        pcm_bytes = struct.pack(f"<{num_frames}h", *samples)

        wav_path = tmp_dir / "test_tone_440hz.wav"
        with wave.open(str(wav_path), "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(sample_rate)
            wf.writeframes(pcm_bytes)

        raw_wav = wav_path.read_bytes()
        wav_sha = _sha256_bytes(raw_wav)

        # Independent RIFF/WAVE header + PCM sample RMS inspection.
        riff_ok = raw_wav[:4] == b"RIFF" and raw_wav[8:12] == b"WAVE" and b"fmt " in raw_wav[:44] and b"data" in raw_wav[:64]
        with wave.open(str(wav_path), "rb") as rf:
            ch = rf.getnchannels()
            sw = rf.getsampwidth()
            sr = rf.getframerate()
            nf = rf.getnframes()
            read_pcm = rf.readframes(nf)
        unpacked = struct.unpack(f"<{nf}h", read_pcm) if len(read_pcm) == nf * 2 else ()
        rms = math.sqrt(sum(v * v for v in unpacked) / len(unpacked)) if unpacked else 0.0
        s1_ok = (
            riff_ok
            and ch == 1
            and sw == 2
            and sr == 48_000
            and nf == 4_800
            and rms > 5_000.0
        )
        results.append(
            _make_step_result(
                s1,
                status="passed" if s1_ok else "failed",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                process_exit_code=0,
                quality_check_passed=s1_ok,
                quality_detail=(
                    f"Verified RIFF/WAVE 48kHz/16-bit/mono PCM ({nf} frames, RMS={rms:.1f}, bytes={len(raw_wav)})."
                    if s1_ok
                    else f"WAV fixture check failed (riff_ok={riff_ok}, sr={sr}, nf={nf}, rms={rms:.1f})."
                ),
                artifact_sha256=wav_sha,
                evidence={
                    "sample_rate_hz": sr,
                    "channels": ch,
                    "sample_width_bytes": sw,
                    "frame_count": nf,
                    "pcm_rms": round(rms, 2),
                    "wav_bytes": len(raw_wav),
                },
            )
        )

    results.append(_execute_blocked_step(steps_by_id["music_rt_audio_midi_daw_chain"]))

    total_ms = round((time.perf_counter() - pass_t0) * 1000.0, 3)
    failed = [r["step_id"] for r in results if r["status"] == "failed"]
    blocking_blockers = [r["blocker_id"] for r in results if r["status"] == "blocked" and r["blocking"] and r["blocker_id"]]
    return {
        "profile_state": profile_state,
        "status": "failed" if failed else ("blocked" if blocking_blockers else "passed"),
        "elapsed_ms": total_ms,
        "failure_points": failed,
        "first_blocker": blocking_blockers[0] if blocking_blockers else None,
        "blockers": blocking_blockers,
        "committed_artifact_sha256": results[0]["artifact_sha256"],
        "zero_external_machine_dependency": True,
        "steps": results,
    }


def _run_business_pass(
    spec: WorkflowManifestSpec,
    *,
    profile_state: str,
    inject_corruption: Mapping[str, str],
) -> dict[str, Any]:
    """Execute synthetic local invoice/ledger JSON check and honestly report Odoo & DNIe blockers."""
    steps_by_id = {s.step_id: s for s in spec.steps}
    results: list[dict[str, Any]] = []
    pass_t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix=f"rustic-wf-biz-{profile_state}-") as tmp:
        tmp_dir = Path(tmp)
        s1 = steps_by_id["business_synthetic_invoice_ledger"]
        t0 = time.perf_counter()

        line_items = [
            {"sku": "SYNTH-001", "description": "Synthetic workstation setup", "qty": 2, "unit_cents": 25_000},
            {"sku": "SYNTH-002", "description": "Synthetic support plan", "qty": 1, "unit_cents": 10_000},
        ]
        subtotal_cents = sum(item["qty"] * item["unit_cents"] for item in line_items)
        vat_rate_pct = 21
        vat_cents = (subtotal_cents * vat_rate_pct) // 100
        grand_total_cents = subtotal_cents + vat_cents

        ledger_doc = {
            "synthetic_fixture": True,
            "zero_real_pii": True,
            "zero_real_transactions": True,
            "zero_private_certificates": True,
            "invoice_id": "SYNTH-INV-2026-0001",
            "currency": "EUR",
            "issuer": "SYNTHETIC EXAMPLE ENTITY (NON-PRODUCTION)",
            "line_items": line_items,
            "subtotal_cents": subtotal_cents,
            "vat_rate_pct": vat_rate_pct,
            "vat_cents": vat_cents,
            "grand_total_cents": grand_total_cents,
        }
        ledger_path = tmp_dir / "synthetic_ledger.json"
        ledger_bytes = (json.dumps(ledger_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        ledger_path.write_bytes(ledger_bytes)

        expected_sha = _sha256_bytes(ledger_bytes)
        written_sha = "0" * 64 if inject_corruption.get("business_synthetic_invoice_ledger") == "bad_checksum" else expected_sha
        checksum_path = tmp_dir / "synthetic_ledger.sha256"
        checksum_path.write_text(f"{written_sha}  synthetic_ledger.json\n", encoding="utf-8")

        # Independent ledger content + arithmetic + checksum verification.
        raw_read = ledger_path.read_bytes()
        actual_sha = _sha256_bytes(raw_read)
        recorded_sha = checksum_path.read_text(encoding="utf-8").split()[0]
        parsed = json.loads(raw_read.decode("utf-8"))
        recomputed_sub = sum(int(i["qty"]) * int(i["unit_cents"]) for i in parsed["line_items"])
        recomputed_vat = (recomputed_sub * int(parsed["vat_rate_pct"])) // 100
        recomputed_total = recomputed_sub + recomputed_vat
        s1_ok = (
            parsed.get("synthetic_fixture") is True
            and parsed.get("zero_real_pii") is True
            and parsed.get("zero_real_transactions") is True
            and parsed.get("zero_private_certificates") is True
            and parsed.get("subtotal_cents") == recomputed_sub == 60_000
            and parsed.get("vat_cents") == recomputed_vat == 12_600
            and parsed.get("grand_total_cents") == recomputed_total == 72_600
            and actual_sha == recorded_sha
            and "PRIVATE KEY" not in raw_read.decode("utf-8")
        )
        results.append(
            _make_step_result(
                s1,
                status="passed" if s1_ok else "failed",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                process_exit_code=0,
                quality_check_passed=s1_ok,
                quality_detail=(
                    f"Verified synthetic ledger JSON math (subtotal=600.00, VAT 21%=126.00, total=726.00 EUR) and SHA-256."
                    if s1_ok
                    else f"Synthetic ledger verification failed (sha_match={actual_sha == recorded_sha}, total={parsed.get('grand_total_cents')})."
                ),
                artifact_sha256=actual_sha,
                evidence={
                    "subtotal_cents": recomputed_sub,
                    "vat_cents": recomputed_vat,
                    "grand_total_cents": recomputed_total,
                    "sha256_verified": actual_sha == recorded_sha,
                },
            )
        )

    results.append(_execute_blocked_step(steps_by_id["business_odoo_sandbox_sync"]))
    results.append(_execute_blocked_step(steps_by_id["business_dnie_autofirma_sign"]))

    total_ms = round((time.perf_counter() - pass_t0) * 1000.0, 3)
    failed = [r["step_id"] for r in results if r["status"] == "failed"]
    blocking_blockers = [r["blocker_id"] for r in results if r["status"] == "blocked" and r["blocking"] and r["blocker_id"]]
    return {
        "profile_state": profile_state,
        "status": "failed" if failed else ("blocked" if blocking_blockers else "passed"),
        "elapsed_ms": total_ms,
        "failure_points": failed,
        "first_blocker": blocking_blockers[0] if blocking_blockers else None,
        "blockers": blocking_blockers,
        "committed_artifact_sha256": results[0]["artifact_sha256"],
        "zero_external_machine_dependency": True,
        "steps": results,
    }


_WORKFLOW_RUNNERS = {
    "development": _run_development_pass,
    "office": _run_office_pass,
    "music": _run_music_pass,
    "business": _run_business_pass,
}


def run_workflow(
    workflow_id: str,
    *,
    repeat_after_update: bool = False,
    inject_corruption: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Execute one `#316` workflow manifest (clean profile, and optionally after simulated profile update)."""
    if workflow_id not in WORKFLOW_SPECS_BY_ID:
        raise WorkflowHarnessError(
            f"unknown workflow {workflow_id!r}; expected one of {WORKFLOW_IDS}"
        )
    spec = WORKFLOW_SPECS_BY_ID[workflow_id]
    manifest = spec.to_manifest_dict()
    validate_workflow_manifest(manifest)

    corruption_map = dict(inject_corruption or {})
    runner = _WORKFLOW_RUNNERS[workflow_id]

    profile_states = ("clean_profile", "after_profile_update") if repeat_after_update else ("clean_profile",)
    passes: list[dict[str, Any]] = []
    for pstate in profile_states:
        passes.append(runner(spec, profile_state=pstate, inject_corruption=corruption_map))

    statuses = [p["status"] for p in passes]
    if "failed" in statuses:
        overall_status = "failed"
    elif "blocked" in statuses:
        overall_status = "blocked"
    else:
        overall_status = "passed"

    first_pass = passes[0]
    artifact_shas = [p["committed_artifact_sha256"] for p in passes]
    reproducible_match = len(passes) < 2 or (
        artifact_shas[0] is not None and artifact_shas[0] == artifact_shas[1]
    )

    report = {
        "format": WORKFLOW_FORMAT,
        "schema_version": SCHEMA_VERSION,
        "workflow_id": spec.workflow_id,
        "title": spec.title,
        "domain": spec.domain,
        "support_tier": spec.support_tier,
        "generated_at_utc": _now_utc_iso(),
        "repeat_after_update": repeat_after_update,
        "status": overall_status,
        "first_blocker": first_pass["first_blocker"],
        "blockers": first_pass["blockers"],
        "failure_points": [fp for p in passes for fp in p["failure_points"]],
        "total_elapsed_ms": round(sum(p["elapsed_ms"] for p in passes), 3),
        "reproducible_artifacts_match": reproducible_match,
        "zero_external_machine_dependency": all(p["zero_external_machine_dependency"] for p in passes),
        "safety_attestations": _safety_attestations(),
        "passes": passes,
        "redacted": True,
    }
    return redact_workflow_report(report)


def run_workflow_suite(
    workflow: str = "all",
    *,
    repeat_after_update: bool = False,
    inject_corruption: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Run one workflow or all 4 `#316` daily-work workflows and aggregate honest status."""
    if workflow == "all":
        selected = WORKFLOW_IDS
    elif workflow in WORKFLOW_SPECS_BY_ID:
        selected = (workflow,)
    else:
        raise WorkflowHarnessError(
            f"unknown workflow {workflow!r}; expected 'all' or one of {WORKFLOW_IDS}"
        )

    workflows_out: dict[str, dict[str, Any]] = {}
    for wid in selected:
        workflows_out[wid] = run_workflow(
            wid,
            repeat_after_update=repeat_after_update,
            inject_corruption=inject_corruption,
        )

    any_failed = any(w["status"] == "failed" for w in workflows_out.values())
    all_passed = all(w["status"] == "passed" for w in workflows_out.values())
    if any_failed:
        suite_status = "failed"
    elif all_passed:
        suite_status = "passed"
    else:
        suite_status = "partial_with_honest_blockers"

    summary_rows: dict[str, dict[str, Any]] = {}
    for wid, w in workflows_out.items():
        first_steps = w["passes"][0]["steps"]
        summary_rows[wid] = {
            "status": w["status"],
            "support_tier": w["support_tier"],
            "native_steps_passed": sum(
                1 for s in first_steps if s["execution_path"] == "native" and s["status"] == "passed"
            ),
            "native_steps_total": sum(1 for s in first_steps if s["execution_path"] == "native"),
            "blocked_steps": sum(1 for s in first_steps if s["status"] == "blocked"),
            "failed_steps": sum(1 for s in first_steps if s["status"] == "failed"),
            "first_blocker": w["first_blocker"],
            "blockers": w["blockers"],
            "total_elapsed_ms": w["total_elapsed_ms"],
            "reproducible_artifacts_match": w["reproducible_artifacts_match"],
        }

    report = {
        "format": WORKFLOW_FORMAT,
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": _now_utc_iso(),
        "selected_workflows": list(selected),
        "repeat_after_update": repeat_after_update,
        "overall_status": suite_status,
        "unexpected_failures": sum(len(w["failure_points"]) for w in workflows_out.values()),
        "safety_attestations": _safety_attestations(),
        "summary": summary_rows,
        "workflows": workflows_out,
        "redacted": True,
    }
    return redact_workflow_report(report)


__all__ = [
    "REQUIRED_STEP_FIELDS",
    "ROOT",
    "SCHEMA_VERSION",
    "VALID_EXECUTION_PATHS",
    "VALID_STEP_STATUSES",
    "WORKFLOW_FORMAT",
    "WORKFLOW_IDS",
    "WORKFLOW_SPECS",
    "WORKFLOW_SPECS_BY_ID",
    "WorkflowHarnessError",
    "WorkflowManifestSpec",
    "WorkflowStepSpec",
    "list_workflow_manifests",
    "redact_workflow_report",
    "run_workflow",
    "run_workflow_suite",
    "validate_workflow_manifest",
]
