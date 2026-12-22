# SPDX-License-Identifier: Apache-2.0
"""Drive the interactive v2 serial shell over QEMU stdio and record transcript evidence."""
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import tempfile
import time

import environment

SHELL_PROMPT = "rustic> "
SHELL_SCRIPT = ("help", "echo hello-v2", "ps", "uptime", "exit")
SMP_CPUS = 2


def run(image, timeout, *, classify, guest_memory, memory=None):
    image = Path(image).resolve()
    directory = image.parent
    metadata_path = directory / "image.json"
    if not metadata_path.is_file():
        raise RuntimeError(f"no image metadata beside {image}")
    metadata = json.loads(metadata_path.read_text())
    if environment.digest(image) != metadata["image_sha256"]:
        raise RuntimeError("image changed since construction")
    config = environment.CONFIG
    memory = memory or guest_memory(metadata)
    serial_path = directory / "serial.log"
    serial_path.write_text("")
    started = time.monotonic()
    deadline = started + timeout
    timed_out = False
    raw = bytearray()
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
            "stdio",
            "-monitor",
            "none",
            "-nic",
            "none",
            "-no-reboot",
        ]
        with (directory / "qemu.log").open("w") as log:
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=log,
            )
            try:
                stdout_fd = process.stdout.fileno()
                step = 0
                expected_prompts = 1
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        process.kill()
                        break
                    readable, _, _ = select.select([stdout_fd], [], [], min(0.05, remaining))
                    if readable:
                        chunk = os.read(stdout_fd, 4096)
                        if not chunk:
                            break
                        raw.extend(chunk)
                        transcript = raw.decode("utf-8", errors="replace")
                        if step < len(SHELL_SCRIPT) and transcript.count(SHELL_PROMPT) >= expected_prompts:
                            try:
                                process.stdin.write((SHELL_SCRIPT[step] + "\n").encode("ascii"))
                                process.stdin.flush()
                            except OSError:
                                pass
                            step += 1
                            expected_prompts += 1
                            if step == len(SHELL_SCRIPT):
                                try:
                                    process.stdin.close()
                                except OSError:
                                    pass
                    elif process.poll() is not None:
                        break
                returncode = process.wait(timeout=max(0.5, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out = True
                process.kill()
                returncode = process.wait()
            finally:
                for stream in (process.stdin, process.stdout):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                if process.poll() is None:
                    process.kill()
                    process.wait()
    serial = raw.decode("utf-8", errors="replace")
    serial_path.write_text(serial)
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
