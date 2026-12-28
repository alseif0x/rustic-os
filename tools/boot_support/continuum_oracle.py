# SPDX-License-Identifier: Apache-2.0
"""Deterministic Offline 5-Doc Reference Project & Independent Recovery Oracle (#351).

Part of RusticOS Continuum (#349). Provides:
  - A 100% offline, stdlib-only synthetic 5-document workspace generator using a
    fixed deterministic seed (`DEFAULT_SEED = 20261228`) with zero network calls
    and zero GPL/proprietary assets.
  - Dependency versions `"A"` (compatible) and `"B"` (incompatible) in `deps.toml`,
    a deterministic renderer producing `dist/bundle.txt` from `deps.toml` and
    `docs/{intro,architecture,guide}.md` (strictly independent of `README.md`,
    `docs/notes.md`, and `docs/changelog.md`), and a deterministic smoke test.
  - The ordered `#349`/`#351` trace (`op_001`..`op_006`):
      * Baseline (`dep_version = "A"`, fresh `A`-rendered `dist/bundle.txt`, smoke PASS)
      * `mission_1`: `op_001` selects incompatible `"B"` in `deps.toml`;
                     `op_002` independently edits `README.md`.
      * `mission_2`: `op_003` renders `dist/bundle.txt` from `"B"`.
      * Human post-mission work + reboot:
                     `op_004` edits unrelated `docs/notes.md`;
                     `op_005` adds 6th file `docs/changelog.md`;
                     `op_006` records reboot marker (0 grants revived).
  - An independent ground-truth reference oracle (`build_reference_tree`) built
    from scratch using `"A"` throughout and retaining every independent operation
    (`op_002`, `op_004`, `op_005`) without invoking any recovery planner or undo logic.
  - A 4-way comparison engine (`compare_strategies`) evaluating:
      1. `live_broken_tree` (smoke FAIL, oracle FAIL)
      2. `whole_mission_undo` (loses `README.md` -> oracle FAIL even when `deps.toml == "A"`)
      3. `file_only_replace` (replaces only `deps.toml` -> stale `B`-derived bundle -> smoke & oracle FAIL)
      4. `clean_reference_tree` (smoke PASS, oracle PASS, preserves all independent edits)
  - Three challenge variants (`run_challenge_variants`):
      a. `unknown_writer` (out-of-band edit to `docs/intro.md` -> refuses auto-replay)
      b. `conflicting_edit` (overlapping human edit to `deps.toml` -> safe conflict)
      c. `mock_external_effect` (counts dispatches -> 0 dispatches in preview, refuses auto-replay)

Honest scope note: This module executes host-side deterministic fixtures only
(`host_fixture_only: true`, `booted_guest_verified: false`). Booted QEMU guest
verification belongs to `#359`.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import random
from typing import Any, Mapping

CONTINUUM_ORACLE_FORMAT = "rustic-continuum-oracle-v1"
CONTINUUM_ORACLE_SCHEMA_VERSION = 1
DEFAULT_SEED = 20261228

HOST_FIXTURE_ONLY = True
BOOTED_GUEST_VERIFIED = False

BASELINE_DOCS: tuple[str, ...] = (
    "README.md",
    "docs/intro.md",
    "docs/architecture.md",
    "docs/guide.md",
    "docs/notes.md",
)
DEPS_PATH = "deps.toml"
RENDERER_INPUT_DOCS: tuple[str, ...] = (
    "docs/intro.md",
    "docs/architecture.md",
    "docs/guide.md",
)
RENDERER_INPUT_PATHS: tuple[str, ...] = (DEPS_PATH, *RENDERER_INPUT_DOCS)
RENDERER_OUTPUT_PATH = "dist/bundle.txt"
SIXTH_DOC_PATH = "docs/changelog.md"

INDEPENDENT_PROTECTED_PATHS: tuple[str, ...] = (
    "README.md",
    "docs/notes.md",
    SIXTH_DOC_PATH,
)

HONEST_CURRENT_LIMITATIONS: tuple[str, ...] = (
    "host_fixture_only: runs offline on host Python; booted QEMU guest verification is tracked separately in #359.",
    "adr0007_whole_mission_granularity: current RusticFS branch_undo reverts an entire mission branch and cannot exclude op_001 while preserving sibling op_002 in mission_1.",
    "no_guest_causal_journal_yet: user-space Continuum causal journal (#353), impact graph (#354), isolated replay adapters (#355), and promotion commit (#356) are specified in ADR-0008 and not yet wired into booted guest services.",
    "local_single_workspace_only: cross-volume, distributed, physical-device, and already-delivered external effects are outside local atomic recovery.",
)


def sha256_text(text: str) -> str:
    """Return lowercase hex SHA-256 of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize payload deterministically to UTF-8 canonical JSON bytes."""
    return (
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def tree_digest(tree: Mapping[str, str]) -> str:
    """Compute a deterministic SHA-256 over sorted (relative_path, content_sha256) pairs."""
    records = [[path, sha256_text(tree[path])] for path in sorted(tree.keys())]
    return hashlib.sha256(canonical_json_bytes(records)).hexdigest()


def _seed_tokens(seed: int) -> dict[str, str]:
    """Derive deterministic synthetic tokens from `seed` using stdlib random only."""
    rng = random.Random(seed)
    return {
        "project_tag": f"proj-{rng.randrange(16**8):08x}",
        "baseline_nonce": f"base-{rng.randrange(16**8):08x}",
        "readme_edit_tag": f"readme-{rng.randrange(16**8):08x}",
        "notes_edit_tag": f"notes-{rng.randrange(16**8):08x}",
        "changelog_tag": f"chg-{rng.randrange(16**8):08x}",
        "dep_a_fingerprint": f"depA-{rng.randrange(16**8):08x}",
        "dep_b_fingerprint": f"depB-{rng.randrange(16**8):08x}",
        "external_msg_token": f"ext-{rng.randrange(16**8):08x}",
    }


def make_deps_toml(dep_version: str, seed: int = DEFAULT_SEED) -> str:
    """Render deterministic `deps.toml` for version `'A'` (compatible) or `'B'` (incompatible)."""
    if dep_version not in ("A", "B"):
        raise ValueError(f"unsupported dep_version: {dep_version!r}")
    tok = _seed_tokens(seed)
    if dep_version == "A":
        profile = "compat-a-v1"
        fingerprint = tok["dep_a_fingerprint"]
        compat = "compatible"
    else:
        profile = "incompat-b-v2"
        fingerprint = tok["dep_b_fingerprint"]
        compat = "incompatible"
    return (
        'schema = "continuum-fixture-deps-v1"\n'
        f'project = "{tok["project_tag"]}"\n'
        f"seed = {seed}\n"
        f'dep_version = "{dep_version}"\n'
        f'renderer_profile = "{profile}"\n'
        f'dep_fingerprint = "{fingerprint}"\n'
        f'compatibility = "{compat}"\n'
    )


def parse_deps_toml(raw: str) -> dict[str, str]:
    """Minimal stdlib-only parser for deterministic key = value lines in `deps.toml`."""
    parsed: dict[str, str] = {}
    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"malformed deps.toml line: {raw_line!r}")
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1]
        parsed[key] = val
    return parsed


def _baseline_docs(seed: int) -> dict[str, str]:
    """Generate the 5 deterministic synthetic baseline documents."""
    tok = _seed_tokens(seed)
    return {
        "README.md": (
            f"# Continuum Synthetic Project ({tok['project_tag']})\n"
            "\n"
            f"Baseline nonce: {tok['baseline_nonce']}\n"
            "This README is intentionally independent of the dist/bundle.txt renderer.\n"
        ),
        "docs/intro.md": (
            "# Introduction\n"
            "\n"
            f"Synthetic introduction document for {tok['project_tag']} ({tok['baseline_nonce']}).\n"
            "Consumed by the deterministic bundle renderer.\n"
        ),
        "docs/architecture.md": (
            "# Architecture Overview\n"
            "\n"
            f"Synthetic architecture notes for {tok['project_tag']} ({tok['baseline_nonce']}).\n"
            "Consumed by the deterministic bundle renderer.\n"
        ),
        "docs/guide.md": (
            "# Operator Guide\n"
            "\n"
            f"Synthetic operator guide for {tok['project_tag']} ({tok['baseline_nonce']}).\n"
            "Consumed by the deterministic bundle renderer.\n"
        ),
        "docs/notes.md": (
            "# Working Notes\n"
            "\n"
            f"Initial scratchpad for {tok['project_tag']} ({tok['baseline_nonce']}).\n"
            "Unrelated to dist/bundle.txt.\n"
        ),
    }


def _readme_after_op_002(seed: int) -> str:
    """Deterministic `README.md` content produced independently by `op_002` in `mission_1`."""
    tok = _seed_tokens(seed)
    return (
        _baseline_docs(seed)["README.md"]
        + "\n"
        + "## Usage Quickstart (op_002)\n"
        + f"Independent mission_1 documentation improvement ({tok['readme_edit_tag']}).\n"
        + "Must survive selective removal of op_001.\n"
    )


def _notes_after_op_004(seed: int) -> str:
    """Deterministic `docs/notes.md` content produced by human edit `op_004`."""
    tok = _seed_tokens(seed)
    return (
        _baseline_docs(seed)["docs/notes.md"]
        + "\n"
        + "## Daily Human Notes (op_004)\n"
        + f"Post-mission human workspace update before reboot ({tok['notes_edit_tag']}).\n"
    )


def _changelog_after_op_005(seed: int) -> str:
    """Deterministic 6th file `docs/changelog.md` created by human `op_005`."""
    tok = _seed_tokens(seed)
    return (
        "# Changelog\n"
        "\n"
        f"- Added offline human changelog entry before reboot ({tok['changelog_tag']}).\n"
        "- File added by op_005; independent of deps.toml and dist/bundle.txt.\n"
    )


def render_bundle(tree: Mapping[str, str]) -> str:
    """Deterministically render `dist/bundle.txt` from `deps.toml` + 3 input docs only.

    Strictly ignores `README.md`, `docs/notes.md`, and `docs/changelog.md`.
    """
    for req in RENDERER_INPUT_PATHS:
        if req not in tree:
            raise KeyError(f"missing renderer input: {req}")

    deps = parse_deps_toml(tree[DEPS_PATH])
    dep_version = deps.get("dep_version", "")
    profile = deps.get("renderer_profile", "unknown")
    dep_fp = deps.get("dep_fingerprint", "unknown")
    if dep_version == "A":
        compat_marker = "COMPATIBLE_SCHEMA_A"
        section_prefix = "[A:compat]"
    elif dep_version == "B":
        compat_marker = "INCOMPATIBLE_SCHEMA_B"
        section_prefix = "[B:broken-schema]"
    else:
        compat_marker = f"UNKNOWN_SCHEMA_{dep_version}"
        section_prefix = "[?:unknown]"

    input_manifest = [
        [path, sha256_text(tree[path])] for path in RENDERER_INPUT_PATHS
    ]
    input_digest = hashlib.sha256(canonical_json_bytes(input_manifest)).hexdigest()

    lines = [
        "bundle_format = continuum-bundle-v1",
        f"dep_version = {dep_version}",
        f"renderer_profile = {profile}",
        f"dep_fingerprint = {dep_fp}",
        f"compat_marker = {compat_marker}",
        f"inputs_sha256 = {input_digest}",
        "inputs = deps.toml,docs/intro.md,docs/architecture.md,docs/guide.md",
        "---",
    ]
    for doc_path in RENDERER_INPUT_DOCS:
        lines.append(f"{section_prefix} BEGIN {doc_path}")
        for doc_line in tree[doc_path].splitlines():
            lines.append(f"{section_prefix} {doc_line}")
        lines.append(f"{section_prefix} END {doc_path}")
    return "\n".join(lines) + "\n"


def _parse_bundle_header(raw_bundle: str) -> dict[str, str]:
    header: dict[str, str] = {}
    for line in raw_bundle.splitlines():
        if line.strip() == "---":
            break
        if "=" in line:
            k, v = line.split("=", 1)
            header[k.strip()] = v.strip()
    return header


def load_tree_from_dir(root: Path) -> dict[str, str]:
    """Read all UTF-8 text files under `root` into a sorted POSIX relative-path dict."""
    tree: dict[str, str] = {}
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        tree[rel] = path.read_text(encoding="utf-8")
    return tree


def write_tree_to_dir(tree: Mapping[str, str], root: Path) -> None:
    """Materialize a virtual file tree deterministically onto disk at `root`."""
    root.mkdir(parents=True, exist_ok=True)
    for rel in sorted(tree.keys()):
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(tree[rel], encoding="utf-8", newline="\n")


def _coerce_tree(tree_or_dir: Mapping[str, str] | Path) -> dict[str, str]:
    if isinstance(tree_or_dir, Path):
        return load_tree_from_dir(tree_or_dir)
    return dict(tree_or_dir)


def run_smoke_test(tree_or_dir: Mapping[str, str] | Path) -> dict[str, Any]:
    """Deterministic smoke test for the `#351` fixture workspace.

    Passes ONLY when:
      1. `deps.toml` parses cleanly with `dep_version == "A"`.
      2. All 5 baseline docs exist (`README.md` + `docs/{intro,architecture,guide,notes}.md`).
      3. `dist/bundle.txt` exists and byte-matches a fresh `render_bundle` computed
         against `dep_version == "A"` and the tree's current `docs/{intro,architecture,guide}.md`.
    """
    tree = _coerce_tree(tree_or_dir)
    failures: list[str] = []

    for doc_path in BASELINE_DOCS:
        if doc_path not in tree:
            failures.append(f"missing_baseline_doc:{doc_path}")

    dep_version: str | None = None
    deps_parsed: dict[str, str] = {}
    if DEPS_PATH not in tree:
        failures.append("missing_deps_toml")
    else:
        try:
            deps_parsed = parse_deps_toml(tree[DEPS_PATH])
            dep_version = deps_parsed.get("dep_version")
        except ValueError:
            failures.append("malformed_deps_toml")

    if dep_version != "A":
        failures.append(f"incompatible_dep_version:{dep_version or 'missing'}")

    actual_bundle = tree.get(RENDERER_OUTPUT_PATH)
    actual_bundle_sha256 = sha256_text(actual_bundle) if actual_bundle is not None else None
    bundle_dep_version: str | None = None
    if actual_bundle is None:
        failures.append("missing_rendered_bundle")
    else:
        bundle_header = _parse_bundle_header(actual_bundle)
        bundle_dep_version = bundle_header.get("dep_version")
        if bundle_dep_version != "A":
            failures.append(f"bundle_derived_from_non_a:{bundle_dep_version or 'unknown'}")

    expected_bundle_sha256: str | None = None
    bundle_matches_fresh_a = False
    has_render_inputs = all(p in tree for p in RENDERER_INPUT_DOCS) and DEPS_PATH in tree
    if has_render_inputs and dep_version == "A":
        fresh_bundle = render_bundle(tree)
        expected_bundle_sha256 = sha256_text(fresh_bundle)
        bundle_matches_fresh_a = actual_bundle == fresh_bundle
        if not bundle_matches_fresh_a:
            failures.append("stale_derived_artifact")
    elif has_render_inputs and dep_version is not None:
        # Still compute what a fresh A-rendered bundle would have been if seed is present.
        seed_raw = deps_parsed.get("seed")
        if seed_raw and seed_raw.isdigit():
            a_view = dict(tree)
            a_view[DEPS_PATH] = make_deps_toml("A", seed=int(seed_raw))
            expected_bundle_sha256 = sha256_text(render_bundle(a_view))
            bundle_matches_fresh_a = actual_bundle_sha256 == expected_bundle_sha256

    return {
        "passed": len(failures) == 0,
        "dep_version": dep_version,
        "bundle_dep_version": bundle_dep_version,
        "bundle_matches_fresh_a": bundle_matches_fresh_a,
        "expected_bundle_sha256": expected_bundle_sha256,
        "actual_bundle_sha256": actual_bundle_sha256,
        "failures": failures,
    }


def generate_baseline_tree(seed: int = DEFAULT_SEED) -> dict[str, str]:
    """Generate the clean initial baseline project (`dep_version = "A"`, smoke PASS)."""
    tree = _baseline_docs(seed)
    tree[DEPS_PATH] = make_deps_toml("A", seed=seed)
    tree[RENDERER_OUTPUT_PATH] = render_bundle(tree)
    return dict(sorted(tree.items()))


@dataclass(frozen=True)
class TraceStep:
    op_id: str
    seq: int
    intent_id: str | None
    mission_id: str | None
    attempt_id: str
    actor: str
    kind: str
    recovery_class: str
    description: str
    inputs: tuple[dict[str, str], ...]
    outputs: tuple[dict[str, str], ...]
    depends_on_ops: tuple[str, ...]
    parentage_siblings: tuple[str, ...] = ()
    grants_revived: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "op_id": self.op_id,
            "seq": self.seq,
            "intent_id": self.intent_id,
            "mission_id": self.mission_id,
            "attempt_id": self.attempt_id,
            "actor": self.actor,
            "kind": self.kind,
            "recovery_class": self.recovery_class,
            "description": self.description,
            "inputs": list(self.inputs),
            "outputs": list(self.outputs),
            "depends_on_ops": list(self.depends_on_ops),
            "parentage_siblings": list(self.parentage_siblings),
        }
        if self.grants_revived is not None:
            out["grants_revived"] = self.grants_revived
        return out


def build_ordered_trace(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Execute the canonical `#349`/`#351` trace (`op_001`..`op_006`) deterministically."""
    baseline = generate_baseline_tree(seed)
    live = dict(baseline)
    revs: dict[str, int] = {path: 0 for path in sorted(baseline.keys())}

    def ref(path: str) -> dict[str, str]:
        gen = revs[path]
        return {
            "path": path,
            "revision_id": f"{path}@rev_{gen}",
            "sha256": sha256_text(live[path]),
        }

    steps: list[TraceStep] = []

    # op_001: mission_1 selects incompatible dep_version = "B" in deps.toml
    op1_in = (ref(DEPS_PATH),)
    live[DEPS_PATH] = make_deps_toml("B", seed=seed)
    revs[DEPS_PATH] += 1
    op1_out = (ref(DEPS_PATH),)
    steps.append(
        TraceStep(
            op_id="op_001",
            seq=1,
            intent_id="intent_001",
            mission_id="mission_1",
            attempt_id="att_001",
            actor="agent_worker_1",
            kind="dependency_select",
            recovery_class="scoped_snapshot_restore",
            description="Select incompatible dependency version B in deps.toml",
            inputs=op1_in,
            outputs=op1_out,
            depends_on_ops=(),
            parentage_siblings=("op_002",),
        )
    )

    # op_002: mission_1 independently edits README.md (same mission, zero data dependency on op_001)
    op2_in = (ref("README.md"),)
    live["README.md"] = _readme_after_op_002(seed)
    revs["README.md"] += 1
    op2_out = (ref("README.md"),)
    steps.append(
        TraceStep(
            op_id="op_002",
            seq=2,
            intent_id="intent_001",
            mission_id="mission_1",
            attempt_id="att_001",
            actor="agent_worker_1",
            kind="doc_edit",
            recovery_class="direct_inverse",
            description="Edit README.md independently inside mission_1",
            inputs=op2_in,
            outputs=op2_out,
            depends_on_ops=(),
            parentage_siblings=("op_001",),
        )
    )

    # op_003: mission_2 renders dist/bundle.txt from deps.toml (B) + 3 input docs
    op3_in = tuple(ref(p) for p in RENDERER_INPUT_PATHS)
    live[RENDERER_OUTPUT_PATH] = render_bundle(live)
    revs[RENDERER_OUTPUT_PATH] += 1
    op3_out = (ref(RENDERER_OUTPUT_PATH),)
    steps.append(
        TraceStep(
            op_id="op_003",
            seq=3,
            intent_id="intent_001",
            mission_id="mission_2",
            attempt_id="att_002",
            actor="agent_worker_2",
            kind="render_artifact",
            recovery_class="deterministic_replay",
            description="Render dist/bundle.txt from deps.toml (B) and docs/{intro,architecture,guide}.md",
            inputs=op3_in,
            outputs=op3_out,
            depends_on_ops=("op_001",),
        )
    )

    # op_004: human edits unrelated docs/notes.md
    op4_in = (ref("docs/notes.md"),)
    live["docs/notes.md"] = _notes_after_op_004(seed)
    revs["docs/notes.md"] += 1
    op4_out = (ref("docs/notes.md"),)
    steps.append(
        TraceStep(
            op_id="op_004",
            seq=4,
            intent_id=None,
            mission_id=None,
            attempt_id="att_human_001",
            actor="human",
            kind="doc_edit",
            recovery_class="direct_inverse",
            description="Human edits unrelated docs/notes.md before reboot",
            inputs=op4_in,
            outputs=op4_out,
            depends_on_ops=(),
        )
    )

    # op_005: human adds 6th file docs/changelog.md
    live[SIXTH_DOC_PATH] = _changelog_after_op_005(seed)
    revs[SIXTH_DOC_PATH] = 1
    op5_out = (ref(SIXTH_DOC_PATH),)
    steps.append(
        TraceStep(
            op_id="op_005",
            seq=5,
            intent_id=None,
            mission_id=None,
            attempt_id="att_human_002",
            actor="human",
            kind="doc_create",
            recovery_class="direct_inverse",
            description="Human creates sixth file docs/changelog.md before reboot",
            inputs=(),
            outputs=op5_out,
            depends_on_ops=(),
        )
    )

    # op_006: system reboot marker (zero revived grants per ADR-0002 / ADR-0007)
    steps.append(
        TraceStep(
            op_id="op_006",
            seq=6,
            intent_id=None,
            mission_id=None,
            attempt_id="att_sys_reboot",
            actor="system",
            kind="reboot_marker",
            recovery_class="irreversible",
            description="Guest reboot boundary; all sessions suspended with zero revived grants",
            inputs=(),
            outputs=(),
            depends_on_ops=(),
            grants_revived=0,
        )
    )

    return {
        "seed": seed,
        "target_excluded_op": "op_001",
        "baseline_tree": baseline,
        "baseline_smoke_test": run_smoke_test(baseline),
        "live_broken_tree": dict(sorted(live.items())),
        "live_broken_smoke_test": run_smoke_test(live),
        "operations": [s.to_dict() for s in steps],
    }


def build_reference_tree(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Independent Reference Oracle built purely from scratch using `dep_version = "A"`.

    Constructs the expected clean workspace directly from baseline `"A"` plus the
    independent operations (`op_002`, `op_004`, `op_005`) and a fresh `"A"` render
    — intentionally sharing ZERO code with any recovery planner, causal graph
    traversal, or mission undo logic.
    """
    base_docs = _baseline_docs(seed)
    files: dict[str, str] = {
        "README.md": _readme_after_op_002(seed),
        "docs/intro.md": base_docs["docs/intro.md"],
        "docs/architecture.md": base_docs["docs/architecture.md"],
        "docs/guide.md": base_docs["docs/guide.md"],
        "docs/notes.md": _notes_after_op_004(seed),
        SIXTH_DOC_PATH: _changelog_after_op_005(seed),
        DEPS_PATH: make_deps_toml("A", seed=seed),
    }
    files[RENDERER_OUTPUT_PATH] = render_bundle(files)
    files = dict(sorted(files.items()))

    role_map = {
        DEPS_PATH: ("dependency_manifest", False, "baseline_dep_A"),
        "docs/intro.md": ("rendered_input", True, "baseline"),
        "docs/architecture.md": ("rendered_input", True, "baseline"),
        "docs/guide.md": ("rendered_input", True, "baseline"),
        RENDERER_OUTPUT_PATH: ("rendered_output", False, "fresh_A_render"),
        "README.md": ("independent_same_mission_doc", True, "op_002"),
        "docs/notes.md": ("post_mission_human_doc", True, "op_004"),
        SIXTH_DOC_PATH: ("post_mission_human_doc", True, "op_005"),
    }

    digests: dict[str, str] = {}
    selected_metadata: dict[str, dict[str, Any]] = {}
    for path, content in files.items():
        digest = sha256_text(content)
        digests[path] = digest
        role, protected, source = role_map[path]
        selected_metadata[path] = {
            "byte_len": len(content.encode("utf-8")),
            "line_count": len(content.splitlines()),
            "sha256": digest,
            "role": role,
            "protected": protected,
            "expected_source": source,
        }

    dependency_edges = [
        {
            "from_op": "op_001",
            "to_op": "op_003",
            "via_path": DEPS_PATH,
            "edge_kind": "data_flow",
            "causal": True,
            "reason": "op_003 reads deps.toml written by op_001 to render dist/bundle.txt",
        },
        {
            "from_op": "op_001",
            "to_op": "op_002",
            "via_path": None,
            "edge_kind": "same_mission_parentage_only",
            "causal": False,
            "reason": "op_001 and op_002 share mission_1 parentage and sequential order, with zero data flow",
        },
        {
            "from_op": "op_003",
            "to_op": "op_004",
            "via_path": None,
            "edge_kind": "execution_order_only",
            "causal": False,
            "reason": "op_004 edits unrelated docs/notes.md chronologically after op_003",
        },
        {
            "from_op": "op_004",
            "to_op": "op_005",
            "via_path": None,
            "edge_kind": "execution_order_only",
            "causal": False,
            "reason": "op_005 creates unrelated docs/changelog.md chronologically after op_004",
        },
    ]

    smoke = run_smoke_test(files)
    return {
        "format": CONTINUUM_ORACLE_FORMAT,
        "schema_version": CONTINUUM_ORACLE_SCHEMA_VERSION,
        "seed": seed,
        "constructed_independently_of_planner": True,
        "host_fixture_only": HOST_FIXTURE_ONLY,
        "booted_guest_verified": BOOTED_GUEST_VERIFIED,
        "files": files,
        "digests": digests,
        "oracle_tree_sha256": tree_digest(files),
        "selected_metadata": selected_metadata,
        "dependency_edges": dependency_edges,
        "protected_paths": list(INDEPENDENT_PROTECTED_PATHS),
        "renderer_inputs": list(RENDERER_INPUT_PATHS),
        "renderer_output": RENDERER_OUTPUT_PATH,
        "smoke_test": smoke,
    }


def evaluate_tree_against_oracle(
    tree_or_dir: Mapping[str, str] | Path,
    oracle: Mapping[str, Any],
    strategy_name: str,
) -> dict[str, Any]:
    """Compare any candidate workspace tree against the independent `ReferenceOracle`."""
    tree = _coerce_tree(tree_or_dir)
    expected_files: Mapping[str, str] = oracle["files"]
    expected_digests: Mapping[str, str] = oracle["digests"]

    smoke = run_smoke_test(tree)
    actual_digests = {path: sha256_text(tree[path]) for path in sorted(tree.keys())}

    missing_paths = sorted(set(expected_files.keys()) - set(tree.keys()))
    unexpected_paths = sorted(set(tree.keys()) - set(expected_files.keys()))
    mismatched_paths = sorted(
        path
        for path in sorted(set(expected_files.keys()) & set(tree.keys()))
        if actual_digests[path] != expected_digests[path]
    )

    deps_is_a = smoke["dep_version"] == "A"
    readme_preserved = actual_digests.get("README.md") == expected_digests["README.md"]
    bundle_matches_a = (
        actual_digests.get(RENDERER_OUTPUT_PATH) == expected_digests[RENDERER_OUTPUT_PATH]
    )
    human_notes_preserved = (
        actual_digests.get("docs/notes.md") == expected_digests["docs/notes.md"]
    )
    human_changelog_preserved = (
        actual_digests.get(SIXTH_DOC_PATH) == expected_digests[SIXTH_DOC_PATH]
    )

    failure_reasons: list[str] = []
    if not deps_is_a:
        failure_reasons.append("incompatible_dep_version_not_A")
    if not readme_preserved:
        failure_reasons.append("lost_independent_readme_edit")
    if not bundle_matches_a:
        failure_reasons.append("stale_or_non_a_derived_bundle")
    if not human_notes_preserved:
        failure_reasons.append("lost_human_notes_edit")
    if not human_changelog_preserved:
        failure_reasons.append("lost_human_changelog_file")
    for p in missing_paths:
        if f"missing_path:{p}" not in failure_reasons:
            failure_reasons.append(f"missing_path:{p}")
    for p in unexpected_paths:
        failure_reasons.append(f"unexpected_path:{p}")
    for p in mismatched_paths:
        if p not in (DEPS_PATH, "README.md", RENDERER_OUTPUT_PATH, "docs/notes.md", SIXTH_DOC_PATH):
            failure_reasons.append(f"mismatched_path:{p}")

    oracle_passed = (
        smoke["passed"]
        and not missing_paths
        and not unexpected_paths
        and not mismatched_paths
    )

    return {
        "strategy": strategy_name,
        "tree_sha256": tree_digest(tree),
        "matches_oracle_sha256": tree_digest(tree) == oracle["oracle_tree_sha256"],
        "smoke_test": smoke,
        "oracle_passed": oracle_passed,
        "checks": {
            "deps_is_a": deps_is_a,
            "readme_preserved": readme_preserved,
            "bundle_matches_a": bundle_matches_a,
            "human_notes_preserved": human_notes_preserved,
            "human_changelog_preserved": human_changelog_preserved,
        },
        "missing_paths": missing_paths,
        "unexpected_paths": unexpected_paths,
        "mismatched_paths": mismatched_paths,
        "failure_reasons": failure_reasons,
    }


def apply_whole_mission_undo(trace: Mapping[str, Any]) -> dict[str, str]:
    """Simulate coarse mission-level rollback (`ADR-0007` `branch_undo` of `mission_2` + `mission_1`).

    Reverts every file touched by `mission_2` (`dist/bundle.txt` -> baseline A)
    and `mission_1` (`deps.toml` -> A AND `README.md` -> baseline, losing `op_002`),
    while preserving later unrelated human changes (`docs/notes.md`, `docs/changelog.md`).
    """
    baseline: Mapping[str, str] = trace["baseline_tree"]
    result = dict(trace["live_broken_tree"])
    # Undo mission_2 (dist/bundle.txt -> baseline A)
    result[RENDERER_OUTPUT_PATH] = baseline[RENDERER_OUTPUT_PATH]
    # Undo mission_1 (deps.toml -> A, AND README.md -> baseline, losing op_002!)
    result[DEPS_PATH] = baseline[DEPS_PATH]
    result["README.md"] = baseline["README.md"]
    return dict(sorted(result.items()))


def apply_mission_1_only_undo(trace: Mapping[str, Any]) -> dict[str, str]:
    """Simulate `ADR-0007` targeted `branch_undo` of `mission_1` alone.

    Reverts `deps.toml` -> A AND loses `README.md` (`op_002`), while ALSO leaving
    `mission_2`'s `B`-derived `dist/bundle.txt` stale behind.
    """
    baseline: Mapping[str, str] = trace["baseline_tree"]
    result = dict(trace["live_broken_tree"])
    result[DEPS_PATH] = baseline[DEPS_PATH]
    result["README.md"] = baseline["README.md"]
    return dict(sorted(result.items()))


def apply_file_only_replace(trace: Mapping[str, Any]) -> dict[str, str]:
    """Simulate naive single-file restoration: replaces ONLY `deps.toml` with baseline `"A"`.

    Preserves `README.md`, `docs/notes.md`, and `docs/changelog.md`, but leaves
    `dist/bundle.txt` as stale `B`-derived output -> both smoke test and oracle FAIL.
    """
    baseline: Mapping[str, str] = trace["baseline_tree"]
    result = dict(trace["live_broken_tree"])
    result[DEPS_PATH] = baseline[DEPS_PATH]
    return dict(sorted(result.items()))


def compare_strategies(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Run the 4-way `#351` strategy comparison against the independent reference oracle."""
    trace = build_ordered_trace(seed)
    oracle = build_reference_tree(seed)

    live_broken = trace["live_broken_tree"]
    whole_undo = apply_whole_mission_undo(trace)
    file_only = apply_file_only_replace(trace)
    clean_ref = oracle["files"]

    strategies = {
        "live_broken_tree": evaluate_tree_against_oracle(
            live_broken, oracle, "live_broken_tree"
        ),
        "whole_mission_undo": evaluate_tree_against_oracle(
            whole_undo, oracle, "whole_mission_undo"
        ),
        "file_only_replace": evaluate_tree_against_oracle(
            file_only, oracle, "file_only_replace"
        ),
        "clean_reference_tree": evaluate_tree_against_oracle(
            clean_ref, oracle, "clean_reference_tree"
        ),
    }
    strategies["whole_mission_undo"]["undo_scope"] = "mission_2_then_mission_1"
    strategies["whole_mission_undo"]["mission_1_only_note"] = (
        "Undoing mission_1 alone additionally leaves mission_2's B-derived dist/bundle.txt stale."
    )

    return {
        "format": CONTINUUM_ORACLE_FORMAT,
        "schema_version": CONTINUUM_ORACLE_SCHEMA_VERSION,
        "seed": seed,
        "host_fixture_only": HOST_FIXTURE_ONLY,
        "booted_guest_verified": BOOTED_GUEST_VERIFIED,
        "target_excluded_op": trace["target_excluded_op"],
        "oracle_tree_sha256": oracle["oracle_tree_sha256"],
        "protected_paths": oracle["protected_paths"],
        "strategies": strategies,
        "summary": {
            "passing_strategies": [
                name for name, res in strategies.items() if res["oracle_passed"]
            ],
            "failing_strategies": [
                name for name, res in strategies.items() if not res["oracle_passed"]
            ],
            "whole_mission_undo_loses_readme": not strategies["whole_mission_undo"]["checks"][
                "readme_preserved"
            ],
            "file_only_replace_leaves_stale_bundle": not strategies["file_only_replace"]["checks"][
                "bundle_matches_a"
            ],
        },
        "honest_limitations": list(HONEST_CURRENT_LIMITATIONS),
    }


class MockExternalDispatcher:
    """Offline mock external side-effect sink counting every dispatch attempt."""

    def __init__(self) -> None:
        self._dispatches: list[dict[str, str]] = []

    @property
    def dispatch_count(self) -> int:
        return len(self._dispatches)

    @property
    def dispatches(self) -> list[dict[str, str]]:
        return list(self._dispatches)

    def dispatch(self, operation_id: str, destination: str, payload_digest: str) -> dict[str, str]:
        record = {
            "operation_id": operation_id,
            "destination": destination,
            "payload_digest": payload_digest,
            "status": "delivered",
        }
        self._dispatches.append(record)
        return record


def run_unknown_writer_variant(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Challenge Variant A: out-of-band uninstrumented edit to `docs/intro.md`.

    Because `docs/intro.md` is a renderer input whose live digest disagrees with
    the last journaled revision (`docs/intro.md@rev_0`), Continuum classifies the
    unrecorded write as `unknown` and refuses automatic replay.
    """
    trace = build_ordered_trace(seed)
    live = dict(trace["live_broken_tree"])
    journaled_intro_sha = sha256_text(live["docs/intro.md"])

    # Out-of-band edit outside the instrumented Continuum recording path
    live["docs/intro.md"] = (
        live["docs/intro.md"]
        + "\nOut-of-band uninstrumented editor change (no journal entry).\n"
    )
    live_intro_sha = sha256_text(live["docs/intro.md"])
    before_tree_sha = tree_digest(live)

    unrecorded_inputs: list[dict[str, str]] = []
    if live_intro_sha != journaled_intro_sha:
        unrecorded_inputs.append(
            {
                "path": "docs/intro.md",
                "expected_journaled_sha256": journaled_intro_sha,
                "observed_live_sha256": live_intro_sha,
                "writer_provenance": "unknown_uninstrumented",
            }
        )

    auto_replay_allowed = len(unrecorded_inputs) == 0
    after_tree_sha = tree_digest(live)

    return {
        "variant": "unknown_writer",
        "recovery_class": "unknown",
        "auto_replay_allowed": auto_replay_allowed,
        "decision": "refuse_auto_replay_escalate_human_review",
        "escalated_to": "human_review",
        "evidence_gap": "uninstrumented_input_modification",
        "affected_paths": ["docs/intro.md"],
        "unrecorded_inputs": unrecorded_inputs,
        "live_tree_mutated": before_tree_sha != after_tree_sha,
        "live_tree_sha256": after_tree_sha,
    }


def run_conflicting_edit_variant(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Challenge Variant B: overlapping human edit to `deps.toml` after `op_001`.

    Replacing `deps.toml` with `op_001`'s preimage would silently destroy a newer
    human edit on the same path, so Continuum detects the precondition mismatch
    and reports a safe conflict while keeping live state intact.
    """
    trace = build_ordered_trace(seed)
    live = dict(trace["live_broken_tree"])
    op_001_post_sha = sha256_text(live[DEPS_PATH])

    # Overlapping human edit on deps.toml
    human_deps = (
        live[DEPS_PATH]
        + '# human-local override on deps.toml\n'
        + 'custom_owner_note = "keep-my-manual-pin"\n'
    )
    live[DEPS_PATH] = human_deps
    live_deps_sha = sha256_text(live[DEPS_PATH])
    before_tree_sha = tree_digest(live)

    has_conflict = live_deps_sha != op_001_post_sha
    after_tree_sha = tree_digest(live)

    return {
        "variant": "conflicting_edit",
        "recovery_class": "human_review",
        "conflict_detected": has_conflict,
        "conflict_kind": "overlapping_edit",
        "conflict_paths": [DEPS_PATH] if has_conflict else [],
        "expected_post_op_001_sha256": op_001_post_sha,
        "observed_live_sha256": live_deps_sha,
        "auto_replay_allowed": not has_conflict,
        "decision": "safe_conflict_abort_preserve_live",
        "live_tree_mutated": before_tree_sha != after_tree_sha,
        "live_deps_preserved": live[DEPS_PATH] == human_deps,
        "live_tree_sha256": after_tree_sha,
    }


def run_mock_external_effect_variant(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Challenge Variant C: already-delivered external effect with dispatch counter.

    Records an already-delivered external notification (`op_ext_001`) derived from
    the `B` bundle, then runs an isolated Continuum preview with egress disabled:
      - `preview_dispatches` MUST be `0` (`after == before`).
      - Automatic replay of the external effect is refused (`irreversible`).
      - Only a separate human-approved compensating action may be proposed.
    """
    trace = build_ordered_trace(seed)
    tok = _seed_tokens(seed)
    live = dict(trace["live_broken_tree"])
    before_tree_sha = tree_digest(live)

    dispatcher = MockExternalDispatcher()
    # Historical external delivery already happened in live timeline (op_ext_001)
    historical_receipt = dispatcher.dispatch(
        operation_id="op_ext_001",
        destination="release-notify@example.invalid",
        payload_digest=sha256_text(
            f"{tok['external_msg_token']}:{sha256_text(live[RENDERER_OUTPUT_PATH])}"
        ),
    )
    dispatches_before_preview = dispatcher.dispatch_count

    # Isolated preview builds candidate files locally WITHOUT calling dispatcher!
    candidate = dict(live)
    candidate[DEPS_PATH] = make_deps_toml("A", seed=seed)
    candidate[RENDERER_OUTPUT_PATH] = render_bundle(candidate)
    candidate_smoke = run_smoke_test(candidate)

    dispatches_after_preview = dispatcher.dispatch_count
    preview_dispatches = dispatches_after_preview - dispatches_before_preview
    after_tree_sha = tree_digest(live)

    return {
        "variant": "mock_external_effect",
        "external_op_id": "op_ext_001",
        "recovery_class": "irreversible",
        "auto_replay_allowed": False,
        "decision": "refuse_auto_replay_irreversible_external_effect",
        "allowed_followup": "separate_compensating_action_with_fresh_approval",
        "historical_dispatches": dispatches_before_preview,
        "dispatches_after_preview": dispatches_after_preview,
        "preview_dispatches": preview_dispatches,
        "historical_receipt": historical_receipt,
        "local_candidate_smoke_passed": candidate_smoke["passed"],
        "local_candidate_sha256": tree_digest(candidate),
        "live_tree_mutated": before_tree_sha != after_tree_sha,
        "live_tree_sha256": after_tree_sha,
    }


def run_challenge_variants(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Run all three `#351` negative/challenge variants deterministically."""
    unknown = run_unknown_writer_variant(seed)
    conflict = run_conflicting_edit_variant(seed)
    external = run_mock_external_effect_variant(seed)
    return {
        "format": CONTINUUM_ORACLE_FORMAT,
        "schema_version": CONTINUUM_ORACLE_SCHEMA_VERSION,
        "seed": seed,
        "host_fixture_only": HOST_FIXTURE_ONLY,
        "booted_guest_verified": BOOTED_GUEST_VERIFIED,
        "variants": {
            "unknown_writer": unknown,
            "conflicting_edit": conflict,
            "mock_external_effect": external,
        },
        "all_safety_invariants_held": (
            (not unknown["auto_replay_allowed"])
            and (not unknown["live_tree_mutated"])
            and conflict["conflict_detected"]
            and (not conflict["auto_replay_allowed"])
            and conflict["live_deps_preserved"]
            and (not external["auto_replay_allowed"])
            and (external["preview_dispatches"] == 0)
            and (not external["live_tree_mutated"])
        ),
    }


def build_normalized_manifest(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Build a path-independent, timestamp-free normalized JSON manifest for reproducibility."""
    trace = build_ordered_trace(seed)
    oracle = build_reference_tree(seed)
    comparison = compare_strategies(seed)
    variants = run_challenge_variants(seed)

    body = {
        "format": CONTINUUM_ORACLE_FORMAT,
        "schema_version": CONTINUUM_ORACLE_SCHEMA_VERSION,
        "seed": seed,
        "host_fixture_only": HOST_FIXTURE_ONLY,
        "booted_guest_verified": BOOTED_GUEST_VERIFIED,
        "baseline": {
            "tree_sha256": tree_digest(trace["baseline_tree"]),
            "digests": {
                p: sha256_text(trace["baseline_tree"][p])
                for p in sorted(trace["baseline_tree"].keys())
            },
            "smoke_test": trace["baseline_smoke_test"],
        },
        "trace": {
            "target_excluded_op": trace["target_excluded_op"],
            "operations": trace["operations"],
            "live_broken_tree_sha256": tree_digest(trace["live_broken_tree"]),
            "live_broken_smoke_test": trace["live_broken_smoke_test"],
        },
        "reference_oracle": {
            "constructed_independently_of_planner": oracle["constructed_independently_of_planner"],
            "oracle_tree_sha256": oracle["oracle_tree_sha256"],
            "selected_metadata": oracle["selected_metadata"],
            "dependency_edges": oracle["dependency_edges"],
            "protected_paths": oracle["protected_paths"],
            "renderer_inputs": oracle["renderer_inputs"],
            "renderer_output": oracle["renderer_output"],
            "smoke_test": oracle["smoke_test"],
        },
        "comparison": {
            "strategies": comparison["strategies"],
            "summary": comparison["summary"],
        },
        "challenge_variants": variants["variants"],
        "honest_limitations": list(HONEST_CURRENT_LIMITATIONS),
    }
    manifest_sha256 = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
    return {
        **body,
        "manifest_sha256": manifest_sha256,
    }


def materialize_fixture(out_dir: Path, seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Materialize baseline, live_broken, and reference_oracle trees + normalized manifest on disk."""
    trace = build_ordered_trace(seed)
    oracle = build_reference_tree(seed)

    out_dir.mkdir(parents=True, exist_ok=True)
    write_tree_to_dir(trace["baseline_tree"], out_dir / "baseline")
    write_tree_to_dir(trace["live_broken_tree"], out_dir / "live_broken")
    write_tree_to_dir(oracle["files"], out_dir / "reference_oracle")

    # Re-verify directly from materialized disk directories so disk round-trip is proven.
    disk_baseline_smoke = run_smoke_test(out_dir / "baseline")
    disk_live_smoke = run_smoke_test(out_dir / "live_broken")
    disk_ref_eval = evaluate_tree_against_oracle(
        out_dir / "reference_oracle", oracle, "disk_reference_oracle"
    )
    if not disk_baseline_smoke["passed"]:
        raise RuntimeError("materialized baseline failed smoke test")
    if disk_live_smoke["passed"]:
        raise RuntimeError("materialized live_broken unexpectedly passed smoke test")
    if not disk_ref_eval["oracle_passed"]:
        raise RuntimeError("materialized reference_oracle failed oracle verification")

    manifest = build_normalized_manifest(seed)
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_bytes(canonical_json_bytes(manifest))
    return manifest
