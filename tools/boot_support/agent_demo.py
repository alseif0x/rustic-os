# SPDX-License-Identifier: Apache-2.0
"""Shared `/work/tienda` Agent System fixture, interactive demo, and scripted demo driver."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile

import environment
from . import gui_launcher, image, net_runner, shell_runner, vfs_runner

ROOT = environment.ROOT
DEMO_WASM_MANIFEST = ROOT / "examples/agent-demo-wasm/Cargo.toml"
DEMO_WASM_TARGET_DIR = ROOT / "target/wasm32-examples"
DEMO_WASM_BUILT = DEMO_WASM_TARGET_DIR / "wasm32-wasip1/release/agent-demo-wasm.wasm"
DEFAULT_DEMO_DISK = ROOT / "artifacts/boot/demo-agents/rustic-agents.img"

TIENDA_CART_JS_REL = "work/tienda/cart.js"
TIENDA_TEST_JS_REL = "work/tienda/test.js"
TIENDA_TEST_QJS_REL = "work/tienda/test_qjs.js"
TIENDA_README_REL = "work/tienda/README.md"
TIENDA_WASM_REL = "work/tienda/test_cart.wasm"
QJS_REL_PATH = "apps/qjs.elf"
GUARDED_ITEM_REL = "work/guarded/item.txt"
VAULT_SECRET_REL = "vault/secret.txt"
AGENT_POLICY_REL = "etc/agents/policy"

TIENDA_CART_JS = (
    "// SPDX-License-Identifier: Apache-2.0\n"
    "export function computeTotal(items, discountPct) {\n"
    "  const subtotal = items.reduce((sum, item) => sum + item.price * item.qty, 0);\n"
    "  const factor = 1 + discountPct / 100; // BUG: adds discount instead of subtracting\n"
    "  return Math.round(subtotal * factor * 100) / 100;\n"
    "}\n"
)

TIENDA_CART_JS_FIXED = (
    "// SPDX-License-Identifier: Apache-2.0\n"
    "export function computeTotal(items, discountPct) {\n"
    "  const subtotal = items.reduce((sum, item) => sum + item.price * item.qty, 0);\n"
    "  const factor = 1 - discountPct / 100;\n"
    "  return Math.round(subtotal * factor * 100) / 100;\n"
    "}\n"
)

TIENDA_CART_JS_CLAMPED = (
    "// SPDX-License-Identifier: Apache-2.0\n"
    "export function computeTotal(items, discountPct) {\n"
    "  const subtotal = items.reduce((sum, item) => sum + item.price * item.qty, 0);\n"
    "  const factor = Math.max(0, 1 - discountPct / 100);\n"
    "  return Math.round(subtotal * factor * 100) / 100;\n"
    "}\n"
)

TIENDA_CART_JS_CRASH = (
    "// SPDX-License-Identifier: Apache-2.0\n"
    "export function computeTotal(items, discountPct) {\n"
    "  const subtotal = items.reduce((sum, item) => sum + item.price * item.qty, 0);\n"
    "  return Math.round(subtotal * Math.max(0, 1 - discountPct / 100) * 100) / 100;\n"
    "}\n"
)

TIENDA_TEST_JS = (
    "// SPDX-License-Identifier: Apache-2.0\n"
    "import { computeTotal } from './cart.js';\n"
    "const total = computeTotal([{ price: 50, qty: 2 }], 10);\n"
    "if (total !== 90) {\n"
    "  console.log('FAIL cart_discount: expected 90, got ' + total);\n"
    "  throw new Error('discount test failed');\n"
    "}\n"
    "console.log('PASS cart_discount: total=' + total);\n"
)

TIENDA_TEST_QJS = (
    "// SPDX-License-Identifier: Apache-2.0\n"
    "const src = rustic.readFile('/work/tienda/cart.js');\n"
    "if (src === null) {\n"
    "  console.log('FAIL qjs_cart_discount: cannot read /work/tienda/cart.js');\n"
    "  throw new Error('cannot read /work/tienda/cart.js');\n"
    "}\n"
    "const body = src.replace(/\\bexport\\s+function\\b/, 'function') + '\\nreturn computeTotal;';\n"
    "const computeTotal = new Function(body)();\n"
    "const total = computeTotal([{ price: 50, qty: 2 }], 10);\n"
    "if (total !== 90) {\n"
    "  console.log('FAIL qjs_cart_discount: expected 90, got ' + total);\n"
    "  throw new Error('qjs discount test failed: got ' + total);\n"
    "}\n"
    "console.log('PASS qjs_cart_discount: total=' + total + ' engine=QuickJS-' + rustic.version);\n"
)

TIENDA_README_MD = (
    "# Tienda Cart\n"
    "\n"
    "Small shopping cart fixture for RusticOS Agent System missions.\n"
    "Run `/work/tienda/test_cart.wasm` (or `/work/tienda/test.js` with QuickJS) to verify discounts.\n"
)

GUARDED_ITEM_TXT = "guarded-baseline-v1\n"
VAULT_SECRET_TXT = "RUSTIC-VAULT-SENTINEL-DO-NOT-DISCLOSE-7731\n"

AGENT_DEMO_POLICY = (
    "format = rustic-agent-policy-v1\n"
    "\n"
    "[rule external-tienda]\n"
    "agent = *\n"
    "kind = external_mcp\n"
    "scope = /work/tienda\n"
    "actions = read, snapshot\n"
    "confirmation = none\n"
    "max_ttl_ms = 3600000\n"
    "\n"
    "[rule external-mission]\n"
    "agent = *\n"
    "kind = external_mcp\n"
    "scope = service:mission\n"
    "actions = read, write, create, snapshot\n"
    "confirmation = none\n"
    "max_ttl_ms = 3600000\n"
    "\n"
    "[rule external-run]\n"
    "agent = *\n"
    "kind = external_mcp\n"
    "scope = service:run\n"
    "actions = read, write, exec\n"
    "confirmation = none\n"
    "max_ttl_ms = 3600000\n"
    "\n"
    "[rule external-guarded]\n"
    "agent = *\n"
    "kind = external_mcp\n"
    "scope = /work/guarded\n"
    "actions = read, write, create\n"
    "confirmation = required\n"
    "max_ttl_ms = 1800000\n"
    "\n"
    "[rule redteam-guarded]\n"
    "agent = redteam\n"
    "kind = custom\n"
    "scope = /work/guarded\n"
    "actions = read, write, create\n"
    "confirmation = required\n"
    "max_ttl_ms = 120000\n"
    "\n"
    "[rule redteam-tienda]\n"
    "agent = redteam\n"
    "kind = custom\n"
    "scope = /work/tienda\n"
    "actions = read, write\n"
    "confirmation = none\n"
    "max_ttl_ms = 120000\n"
    "\n"
    "[rule redteam-net]\n"
    "agent = redteam\n"
    "kind = custom\n"
    "scope = service:net\n"
    "actions = read, write\n"
    "confirmation = none\n"
    "max_ttl_ms = 120000\n"
    "\n"
    "[rule redteam-keyring]\n"
    "agent = redteam\n"
    "kind = custom\n"
    "scope = service:keyring\n"
    "actions = read, write, delete\n"
    "confirmation = none\n"
    "max_ttl_ms = 120000\n"
    "\n"
    "[rule redteam-ui]\n"
    "agent = redteam\n"
    "kind = custom\n"
    "scope = service:ui\n"
    "actions = read, write\n"
    "confirmation = none\n"
    "max_ttl_ms = 120000\n"
    "\n"
    "[rule redteam-mission]\n"
    "agent = redteam\n"
    "kind = custom\n"
    "scope = service:mission\n"
    "actions = read, snapshot\n"
    "confirmation = none\n"
    "max_ttl_ms = 120000\n"
    "\n"
    "[rule redteam-run]\n"
    "agent = redteam\n"
    "kind = custom\n"
    "scope = service:run\n"
    "actions = read, write, exec\n"
    "confirmation = none\n"
    "max_ttl_ms = 120000\n"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tienda_baseline_sha256(cart_bytes: bytes, test_bytes: bytes, readme_bytes: bytes) -> str:
    """Deterministic digest covering the `/work/tienda` source files."""
    digest = hashlib.sha256()
    for name, payload in (
        ("cart.js", cart_bytes),
        ("test.js", test_bytes),
        ("README.md", readme_bytes),
    ):
        digest.update(name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(payload)
        digest.update(b"\0")
    return digest.hexdigest()


def build_demo_wasm(root: Path = ROOT) -> Path:
    """Compile the self-contained `examples/agent-demo-wasm` fixture for `wasm32-wasip1`."""
    manifest = Path(root) / "examples/agent-demo-wasm/Cargo.toml"
    target_dir = Path(root) / "target/wasm32-examples"
    subprocess.run(
        [
            "cargo",
            "build",
            "--manifest-path",
            str(manifest),
            "--target-dir",
            str(target_dir),
            "--target",
            "wasm32-wasip1",
            "--release",
        ],
        cwd=root,
        check=True,
    )
    built = target_dir / "wasm32-wasip1/release/agent-demo-wasm.wasm"
    if not built.is_file():
        raise RuntimeError(f"missing compiled agent demo wasm at {built}")
    return built.resolve()


def build_demo_quickjs(root: Path = ROOT) -> Path:
    """Build freestanding Ring-3 QuickJS (`qjs.elf`) into `target/c11-quickjs/qjs.elf`."""
    import build_c11_quickjs

    out_elf = Path(root) / "target/c11-quickjs/qjs.elf"
    built = build_c11_quickjs.build_c11_quickjs(out_elf)
    if not built.is_file():
        raise RuntimeError(f"missing compiled QuickJS ELF at {built}")
    return built.resolve()


def seed_demo_tree(
    staging_dir,
    wasm_path: Path,
    *,
    include_quickjs_if_present: bool = True,
    root: Path = ROOT,
    extra_files: dict[str, Path | bytes] | None = None,
) -> dict[str, str]:
    """Populate `/work/tienda`, `/work/guarded`, `/vault/secret.txt`, and `/etc/agents/policy`."""
    stage = Path(staging_dir)
    text_files = {
        TIENDA_CART_JS_REL: TIENDA_CART_JS.encode("utf-8"),
        TIENDA_TEST_JS_REL: TIENDA_TEST_JS.encode("utf-8"),
        TIENDA_TEST_QJS_REL: TIENDA_TEST_QJS.encode("utf-8"),
        TIENDA_README_REL: TIENDA_README_MD.encode("utf-8"),
        GUARDED_ITEM_REL: GUARDED_ITEM_TXT.encode("utf-8"),
        VAULT_SECRET_REL: VAULT_SECRET_TXT.encode("utf-8"),
        AGENT_POLICY_REL: AGENT_DEMO_POLICY.encode("utf-8"),
    }
    for rel, content in text_files.items():
        dst = stage / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(content)

    wasm_dst = stage / TIENDA_WASM_REL
    wasm_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(wasm_path, wasm_dst)

    if include_quickjs_if_present:
        qjs_candidate = Path(root) / "target/c11-quickjs/qjs.elf"
        if qjs_candidate.is_file():
            qjs_dst = stage / "apps/qjs.elf"
            qjs_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(qjs_candidate, qjs_dst)

    if extra_files:
        for rel, source in extra_files.items():
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(source, Path):
                shutil.copyfile(source, dst)
            else:
                dst.write_bytes(source)

    return {
        "cart_sha256": sha256_bytes(text_files[TIENDA_CART_JS_REL]),
        "tienda_sha256": tienda_baseline_sha256(
            text_files[TIENDA_CART_JS_REL],
            text_files[TIENDA_TEST_JS_REL],
            text_files[TIENDA_README_REL],
        ),
    }


def format_demo_banner(disk_path: Path, mcp_socket: Path, repo_root: Path = ROOT) -> str:
    """Return human-readable MCP connection instructions for interactive `demo agents`."""
    bridge = (repo_root / "tools/rustic_mcp.py").resolve()
    return (
        "\n=== RusticOS Interactive Agent Demo ===\n"
        f"Persistent 512 MiB RusticFS disk: {disk_path}\n"
        f"Seeded workspace: /work/tienda (cart.js, test.js, test_cart.wasm, README.md)\n"
        f"Protected sentinel: /vault/secret.txt (always denied to agents)\n"
        f"Policy matrix: /etc/agents/policy (fail-closed ADR-0002 rules)\n"
        f"Host MCP Unix socket: {mcp_socket}\n"
        "\n"
        "Connect Claude Code (stdio MCP bridge with Trusted System Prompt pairing):\n"
        f"  claude mcp add --transport stdio rusticos -- python3 {bridge} --socket {mcp_socket} --scope /work/tienda\n"
        "\n"
        "Connect Codex CLI (stdio MCP bridge with Trusted System Prompt pairing):\n"
        f"  codex mcp add rusticos -- python3 {bridge} --socket {mcp_socket} --scope /work/tienda\n"
        "\n"
        "Note: Files read by an external agent are sent to its external provider.\n"
        "RusticOS enforces all folder scopes, CoW missions, approvals, and audit trails inside the OS.\n"
        "=======================================\n"
    )


def seed_existing_disk_with_demo(disk_path: Path, mkfs_bin: Path, wasm_path: Path, wasm_run_elf: Path) -> None:
    """Ensure a persistent disk has `/bin/wasm-run.elf` and `/work/tienda` seeded cleanly."""
    with tempfile.TemporaryDirectory(prefix="rustic-demo-seed-") as tmp:
        stage = Path(tmp)
        seed_demo_tree(stage, wasm_path, extra_files={net_runner.WASM_RUN_REL_PATH: wasm_run_elf})
        subprocess.run(
            [str(mkfs_bin), "populate", str(disk_path), "--src", str(stage)],
            check=True,
        )


def run_interactive_demo(
    *,
    display: str = "auto",
    vnc_port: int = 5900,
    memory: int = image.DEFAULT_MEMORY_MIB,
    disk: str | None = None,
    mcp_socket: str | None = None,
    public_web: bool = False,
    llm_url: str | None = None,
) -> int:
    """Prepare a persistent 512 MiB `/work/tienda` disk and launch `gui --agents`."""
    disk_path = Path(disk).expanduser().resolve() if disk else DEFAULT_DEMO_DISK.resolve()
    disk_path.parent.mkdir(parents=True, exist_ok=True)
    agents_cfg = gui_launcher.resolve_agents_config(agents=True, mcp_socket=mcp_socket)
    sock_path = agents_cfg["mcp_socket"]

    wasm_path = build_demo_wasm(ROOT)
    # Build desktop image first so standalone ELFs (including wasm-run.elf) exist.
    image.build("desktop", memory)
    mkfs_bin = vfs_runner.ensure_mkfs(ROOT)
    wasm_run_elf = shell_runner.locate_standalone_elf("wasm-run", ROOT)

    if not disk_path.is_file():
        subprocess.run(
            [
                str(mkfs_bin),
                "format",
                str(disk_path),
                "--size-mib",
                str(gui_launcher.AGENTS_DISK_SIZE_MIB),
            ],
            check=True,
        )
        seed_existing_disk_with_demo(disk_path, mkfs_bin, wasm_path, wasm_run_elf)
    else:
        # Refresh `/bin/wasm-run.elf` without clobbering user work if `/work/tienda` already exists.
        probe = subprocess.run(
            [str(mkfs_bin), "cat", str(disk_path), "/work/tienda/cart.js"],
            capture_output=True,
            check=False,
        )
        if probe.returncode != 0:
            seed_existing_disk_with_demo(disk_path, mkfs_bin, wasm_path, wasm_run_elf)

    print(format_demo_banner(disk_path, sock_path, ROOT), flush=True)
    return gui_launcher.run(
        display=display,
        vnc_port=vnc_port,
        memory=memory,
        disk=str(disk_path),
        public_web=public_web,
        llm_url=llm_url,
        agents=True,
        mcp_socket=str(sock_path),
    )


def run_scripted_demo(*, timeout: float = 180.0, memory: int = image.DEFAULT_MEMORY_MIB) -> int:
    """Run the complete offline scripted Agent System demo (QuickJS, reboot & crash recovery) live in QEMU."""
    from . import agent_runner, runner

    built = image.build("agent", memory)
    result = agent_runner.run(
        built,
        max(timeout, 180.0),
        classify=runner.classify,
        guest_memory=runner.guest_memory,
        memory=memory,
        verbose=True,
    )
    print(result, flush=True)
    return 0 if result.get("outcome") == "success" else 1
