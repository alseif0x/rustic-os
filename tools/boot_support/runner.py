# SPDX-License-Identifier: Apache-2.0
"""Run the reference VM and distinguish guest results from harness failures."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

import environment
from . import harness_report
from .image import OUTPUT, build, memory_supported
from .scenarios import EXPECTED, reached

MODE_FLOOR = {
    "desktop": 180,
    "net": 60,
    "agent": 180,
    "agent-redteam": 180,
    "continuum": 180,
}
SMP_CPUS = 2


def classify(returncode, timed_out, serial, build_id):
    if timed_out:
        return "timeout"
    if (
        returncode == 33
        and f"RUSTIC SUCCESS component=boot build={build_id}" in serial.splitlines()
        and "RUSTIC PANIC" not in serial
        and "RUSTIC FATAL" not in serial
        and "RUSTIC EXCEPTION" not in serial
    ):
        return "success"
    if returncode == 35 and "RUSTIC PANIC" in serial:
        return "panic"
    if returncode == 37 and "RUSTIC FATAL" in serial:
        return "fatal"
    if returncode == 39 and f"RUSTIC EXCEPTION build={build_id} " in serial:
        return "exception"
    return "unexpected"


def guest_memory(metadata):
    """Guest RAM in MiB. Every image records its own profile; older fixtures,
    built before #48, are the reference 256 MiB one."""
    return metadata.get("memory_mib", 256)


def run(image, timeout, memory=None):
    from . import (
        agent_redteam_runner,
        agent_runner,
        block_runner,
        continuum_runner,
        desktop_runner,
        hardware_runner,
        net_runner,
        nvme_runner,
        rbus_runner,
        shell_runner,
        vfs_runner,
    )
    from .block_evidence import MODES as BLOCK_MODES

    metadata = json.loads((Path(image).resolve().parent / "image.json").read_text())
    if memory is not None and (
        not memory_supported(metadata["mode"], memory) or memory != guest_memory(metadata)
    ):
        raise RuntimeError(f"{metadata['mode']} cannot run the {memory} MiB profile")
    timeout = max(timeout, MODE_FLOOR.get(metadata["mode"], 0))
    if metadata["mode"] == "agent":
        return agent_runner.run(
            image, timeout, classify=classify, guest_memory=guest_memory, memory=memory
        )
    if metadata["mode"] == "agent-redteam":
        return agent_redteam_runner.run(
            image, timeout, classify=classify, guest_memory=guest_memory, memory=memory
        )
    if metadata["mode"] == "continuum":
        return continuum_runner.run(
            image, timeout, classify=classify, guest_memory=guest_memory, memory=memory
        )
    if metadata["mode"] == "desktop":
        return desktop_runner.run(
            image, timeout, classify=classify, guest_memory=guest_memory, memory=memory
        )
    if metadata["mode"] == "hardware":
        return hardware_runner.run(image, timeout, run_once)
    if metadata["mode"] == "net":
        return net_runner.run(
            image, timeout, classify=classify, guest_memory=guest_memory, memory=memory
        )
    if metadata["mode"] == "nvme":
        return nvme_runner.run(image, timeout, run_once)
    if metadata["mode"] == "rbus":
        return rbus_runner.run(
            image, timeout, classify=classify, guest_memory=guest_memory, memory=memory
        )
    if metadata["mode"] == "shell":
        return shell_runner.run(
            image, timeout, classify=classify, guest_memory=guest_memory, memory=memory
        )
    if metadata["mode"] == "vfs":
        return vfs_runner.run(image, timeout, run_once)
    if metadata["mode"] in BLOCK_MODES:
        return block_runner.run(image, timeout, run_once)
    return run_once(image, timeout, memory=memory)


def run_once(image, timeout, storage=(), output=None, on_start=None, memory=None):
    image = Path(image).resolve()
    directory = output or image.parent
    metadata_path = image.parent / "image.json"
    if not metadata_path.is_file():
        raise RuntimeError(f"no image metadata beside {image}")
    metadata = json.loads(metadata_path.read_text())
    if environment.digest(image) != metadata["image_sha256"]:
        raise RuntimeError("image changed since construction")
    config = environment.CONFIG
    memory = memory or guest_memory(metadata)
    timeout = max(timeout, MODE_FLOOR.get(metadata["mode"], 0))
    serial_path = directory / "serial.log"
    serial_path.write_text("")
    started = time.monotonic()
    timed_out = False
    with tempfile.TemporaryDirectory(prefix="rustic-ovmf-") as temporary:
        variables = Path(temporary) / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", variables)
        command = [
            "qemu-system-x86_64",
            "-machine",
            config["machine"],
            "-accel",
            config["accelerator"],
            "-cpu",
            config["cpu"],
            "-smp",
            str(SMP_CPUS),
            "-m",
            f"{memory}M",
            "-drive",
            "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
            "-drive",
            f"if=pflash,format=raw,file={variables}",
            "-drive",
            f"if=virtio,format=raw,readonly=on,file={image}",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-display",
            "none",
            "-serial",
            f"file:{serial_path}",
            "-monitor",
            "none",
            "-nic",
            "none",
            "-no-reboot",
        ]
        command += list(storage)
        with (directory / "qemu.log").open("w") as log:
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
            try:
                if on_start is not None:
                    on_start()
                returncode = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                process.kill()
                returncode = process.wait()
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
    serial = serial_path.read_text(errors="replace") if serial_path.exists() else ""
    outcome = classify(returncode, timed_out, serial, metadata["build_id"])
    result = {
        "outcome": outcome,
        "returncode": returncode,
        "timed_out": timed_out,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "timeout_seconds": timeout,
        "command": command,
        "build_id": metadata["build_id"],
        "image_sha256": metadata["image_sha256"],
        "memory_mib": memory,
    }
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{metadata['mode']}: {outcome} ({result['elapsed_seconds']}s)", flush=True)
    return result


def suite(timeout):
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / "suite.json").unlink(missing_ok=True)
    harness_report.clear_reports(OUTPUT)
    suite_run_id = harness_report.new_suite_run_id()
    results = []
    for mode, expected in EXPECTED.items():
        result = run(build(mode), timeout)
        mode_directory = OUTPUT / mode
        serial_path = mode_directory / "serial.log"
        serial = serial_path.read_text(errors="replace")
        # A loader failure that hangs cannot pass the deliberate-hang fixture.
        reached_fixture = reached(mode, serial)
        harness_report.write_report(
            mode_directory / "harness.json",
            suite_run_id,
            mode,
            expected,
            result,
            reached_fixture,
            result_path=mode_directory / "result.json",
            serial_path=serial_path,
        )
        if result["outcome"] != expected or not reached_fixture:
            raise RuntimeError(
                f"{mode}: expected {expected}, got {result}; inspect {mode_directory}"
            )
        results.append({"mode": mode, **result})
    (OUTPUT / "suite.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"All {len(EXPECTED)} boot scenarios verified.", flush=True)
