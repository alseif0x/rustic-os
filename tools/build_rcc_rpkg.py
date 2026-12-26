#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and Ed25519-sign the M73 self-hosting `rcc-toolchain.rpkg` package."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT), str(ROOT / "tools")):
    if p not in sys.path:
        sys.path.insert(0, p)

from tools import application, build_c11_smoke
from tools.boot_support import vfs_runner

# Deterministic development signing seed for reproducible CI/QA verification.
DEFAULT_SEED_HEX = "7373737373737373737373737373737373737373737373737373737373737373"

SAMPLE_HELLO_C = """/* SPDX-License-Identifier: Apache-2.0 */
/* Sample C program bundled in `rcc-toolchain.rpkg` for self-hosted `cc` verification. */
#define TARGET 10

int fib(int n) {
    if (n <= 1) {
        return n;
    }
    return fib(n - 1) + fib(n - 2);
}

int main(void) {
    puts("Hello from self-hosted RusticOS rcc!");
    print("fib(10)=");
    print_int(fib(TARGET));
    puts("");
    return 0;
}
"""


def build_rcc_rpkg(
    out_dir: Path | None = None,
    version: str = "4.0.0",
    seed_hex: str = DEFAULT_SEED_HEX,
) -> tuple[Path, Path]:
    """Build `/bin/rcc.elf`, `/bin/c11-smoke.elf`, and sign `rcc-toolchain.rpkg`."""
    if out_dir is None:
        out_dir = ROOT / "target/packages"
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Build native Ring-3 `/bin/rcc.elf` and freestanding C11 `/bin/c11-smoke.elf`.
    native_dir = application.build_one(ROOT, None, False, "rcc", None)
    rcc_elf = native_dir / "rcc.elf"
    c11_elf = build_c11_smoke.build_c11_smoke()
    mkfs = vfs_runner.ensure_mkfs(ROOT)

    rpkg_path = out_dir / "rcc-toolchain.rpkg"
    pub_path = out_dir / "rcc-toolchain.pub"

    with tempfile.TemporaryDirectory(prefix="rustic-rcc-pkg-") as tmp:
        hello_c = Path(tmp) / "hello.c"
        hello_c.write_text(SAMPLE_HELLO_C, encoding="utf-8")

        subprocess.run(
            [str(mkfs), "pubkey", "--seed-hex", seed_hex, "--out", str(pub_path)],
            cwd=ROOT,
            check=True,
        )
        subprocess.run(
            [
                str(mkfs),
                "pkg-sign",
                str(rpkg_path),
                "--seed-hex",
                seed_hex,
                "--name",
                "rcc-toolchain",
                "--version",
                version,
                "--exec-file",
                f"/bin/rcc.elf={rcc_elf}",
                "--exec-file",
                f"/bin/c11-smoke.elf={c11_elf}",
                "--file",
                f"/work/hello.c={hello_c}",
            ],
            cwd=ROOT,
            check=True,
        )
        subprocess.run(
            [str(mkfs), "pkg-verify", str(rpkg_path), "--pubkey", str(pub_path)],
            cwd=ROOT,
            check=True,
        )

    return rpkg_path, pub_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "target/packages")
    parser.add_argument("--version", default="4.0.0")
    parser.add_argument("--seed-hex", default=DEFAULT_SEED_HEX)
    args = parser.parse_args()
    rpkg, pub = build_rcc_rpkg(args.out_dir, args.version, args.seed_hex)
    digest = hashlib.sha256(rpkg.read_bytes()).hexdigest()
    print(f"pkg={rpkg} bytes={rpkg.stat().st_size} sha256={digest} pub={pub}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
