# SPDX-License-Identifier: Apache-2.0
"""Comprehensive host unit & integration tests for M96 Driver-Domain builder,
micro-Linux 6.12 LTS kconfig, static C11 `rustic-dd-agent`, and `DD-CTRL v1` wire parity."""
from __future__ import annotations

import gzip
import io
import json
import os
from pathlib import Path
import pty
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import tty
import unittest
import zlib

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import build_driver_domain as dd_builder
import build_wifi_driver_domain as wifi_builder

DD_MAGIC = b"RDDC"
DD_VERSION = 1
DD_OP_PING = 0x0001
DD_OP_PONG = 0x0002
DD_OP_EVENT_READY = 0x0003
DD_OP_HEALTH_REQ = 0x0010
DD_OP_HEALTH_RESP = 0x0011
DD_OP_PCI_LIST_REQ = 0x0012
DD_OP_PCI_LIST_RESP = 0x0013
DD_OP_NET_CONNECT_REQ = 0x0022
DD_OP_NET_STATUS_REQ = 0x0025
DD_OP_NET_STATUS_RESP = 0x0026
DD_OP_BLOCK_LIST_REQ = 0x0040
DD_OP_BLOCK_LIST_RESP = 0x0041
DD_OP_BLOCK_READ_REQ = 0x0042
DD_OP_BLOCK_READ_RESP = 0x0043
DD_OP_BLOCK_WRITE_REQ = 0x0044
DD_OP_BLOCK_WRITE_RESP = 0x0045
DD_OP_BLOCK_FLUSH_REQ = 0x0046
DD_OP_BLOCK_FLUSH_RESP = 0x0047
DD_OP_BLOCK_DISCARD_REQ = 0x0048
DD_OP_BLOCK_DISCARD_RESP = 0x0049
DD_OP_AUDIO_LIST_REQ = 0x0050
DD_OP_AUDIO_LIST_RESP = 0x0051
DD_OP_AUDIO_PCM_TX_REQ = 0x0052
DD_OP_AUDIO_PCM_TX_RESP = 0x0053
DD_OP_AUDIO_SET_VOL_REQ = 0x0054
DD_OP_AUDIO_SET_VOL_RESP = 0x0055
DD_OP_AUDIO_CAPTURE_REQ = 0x0056
DD_OP_AUDIO_CAPTURE_RESP = 0x0057
DD_OP_INPUT_LIST_REQ = 0x0060
DD_OP_INPUT_LIST_RESP = 0x0061
DD_OP_INPUT_EVENTS_PUSH = 0x0062
DD_OP_INPUT_POLL_REQ = 0x0063
DD_OP_SHUTDOWN_REQ = 0x00FF

DD_AUDIO_STATUS_OK = 0
DD_AUDIO_STATUS_INVALID = 1
DD_AUDIO_STATUS_IO = 2
DD_AUDIO_STATUS_UNSUPPORTED = 3
DD_AUDIO_CAP_STOP = 0
DD_AUDIO_CAP_START = 1
DD_AUDIO_CAP_READ = 2
DD_AUDIO_CAP_FLAG_CAPTURING = 1 << 1
DD_AUDIO_CAP_FLAG_LOOPBACK = 1 << 2

DD_BLK_STATUS_OK = 0
DD_BLK_STATUS_INVALID = 1
DD_BLK_STATUS_RANGE = 2
DD_BLK_STATUS_IO = 3
DD_BLK_STATUS_UNSUPPORTED = 4


def encode_dd_ctrl(opcode: int, seq: int, payload: bytes = b"") -> bytes:
    """Reference Python `DD-CTRL v1` encoder using stdlib `zlib.crc32`."""
    hdr = struct.pack("<4sBBHII", DD_MAGIC, DD_VERSION, 0, opcode, seq, len(payload))
    body = hdr + payload
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + struct.pack("<I", crc)


def decode_dd_ctrl_stream(buf: bytearray) -> list[tuple[int, int, bytes]]:
    """Reference Python `DD-CTRL v1` streaming decoder."""
    frames: list[tuple[int, int, bytes]] = []
    while len(buf) >= 20:
        idx = buf.find(DD_MAGIC)
        if idx < 0:
            del buf[:-3]
            break
        if idx > 0:
            del buf[:idx]
        if len(buf) < 16:
            break
        _magic, ver, flags, opcode, seq, plen = struct.unpack_from("<4sBBHII", buf, 0)
        if ver != DD_VERSION or flags != 0 or plen > 8192:
            del buf[:1]
            continue
        total = 20 + plen
        if len(buf) < total:
            break
        body = bytes(buf[: 16 + plen])
        (wire_crc,) = struct.unpack_from("<I", buf, 16 + plen)
        if (zlib.crc32(body) & 0xFFFFFFFF) != wire_crc:
            del buf[:1]
            continue
        frames.append((opcode, seq, bytes(buf[16 : 16 + plen])))
        del buf[:total]
    return frames


def _make_synthetic_bzimage(payload_len: int = 4096) -> bytes:
    setup_sects = 4
    header = bytearray((setup_sects + 1) * 512)
    header[0x1F1] = setup_sects
    struct.pack_into("<H", header, 0x1FE, dd_builder.BOOT_SECTOR_SIG)
    struct.pack_into("<I", header, 0x202, dd_builder.BOOT_HDR_MAGIC)
    struct.pack_into("<H", header, 0x206, 0x020F)
    header[0x211] = 0x01
    return bytes(header) + (b"\x90" * payload_len)


def _parse_cpio_entries(gz_bytes: bytes) -> dict[str, tuple[int, bytes]]:
    raw = gzip.decompress(gz_bytes)
    pos = 0
    entries: dict[str, tuple[int, bytes]] = {}
    while pos + 110 <= len(raw):
        magic = raw[pos : pos + 6]
        if magic != b"070701":
            raise AssertionError(f"bad cpio magic at {pos}: {magic!r}")
        mode = int(raw[pos + 14 : pos + 22], 16)
        filesize = int(raw[pos + 54 : pos + 62], 16)
        namesize = int(raw[pos + 94 : pos + 102], 16)
        name_start = pos + 110
        name = raw[name_start : name_start + namesize - 1].decode("utf-8")
        data_start = (name_start + namesize + 3) & ~3
        data_end = data_start + filesize
        data = raw[data_start:data_end]
        pos = (data_end + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries[name] = (mode, data)
    return entries


def _build_mock_sysroot(root: Path) -> None:
    (root / "proc/sys/kernel").mkdir(parents=True)
    (root / "proc/sys/kernel/osrelease").write_text("6.12.21-mock\n", encoding="utf-8")
    (root / "proc/uptime").write_text("42.50 85.00\n", encoding="utf-8")
    (root / "proc/meminfo").write_text(
        "MemTotal:       65536 kB\nMemFree:        32768 kB\nMemAvailable:   49152 kB\n",
        encoding="utf-8",
    )
    (root / "proc/modules").write_text("iwlwifi 1 0 - Live 0x0\n", encoding="utf-8")
    (root / "dev").mkdir(parents=True)
    (root / "dev/kmsg").write_text("6,0,10,-;rustic mock boot\n", encoding="utf-8")

    # Drivers
    iwl_drv = root / "sys/bus/pci/drivers/iwlwifi"
    sof_drv = root / "sys/bus/pci/drivers/sof-audio-pci-intel-tgl"
    vnet_drv = root / "sys/bus/virtio/drivers/virtio_net"
    for d in (iwl_drv, sof_drv, vnet_drv):
        d.mkdir(parents=True)

    # PCI
    pci0 = root / "sys/bus/pci/devices/0000:00:02.0"
    pci0.mkdir(parents=True)
    (pci0 / "vendor").write_text("0x8086\n", encoding="utf-8")
    (pci0 / "device").write_text("0x51f0\n", encoding="utf-8")
    (pci0 / "class").write_text("0x028000\n", encoding="utf-8")
    (pci0 / "driver").symlink_to(iwl_drv)

    # Block
    blk0 = root / "sys/block/nvme0n1"
    (blk0 / "queue").mkdir(parents=True)
    (blk0 / "device").mkdir(parents=True)
    (blk0 / "size").write_text("1000215216\n", encoding="utf-8")
    (blk0 / "queue/logical_block_size").write_text("512\n", encoding="utf-8")
    (blk0 / "device/model").write_text("WD PC SN740\n", encoding="utf-8")

    # Audio
    snd0 = root / "sys/class/sound/card0"
    (snd0 / "device").mkdir(parents=True)
    (snd0 / "id").write_text("sofhdadsp\n", encoding="utf-8")
    (snd0 / "device/driver").symlink_to(sof_drv)

    # Input
    inp0 = root / "sys/class/input/event0/device"
    inp0.mkdir(parents=True)
    (inp0 / "name").write_text("ASUE140D Touchpad\n", encoding="utf-8")
    (inp0 / "phys").write_text("i2c-ASUE140D:00\n", encoding="utf-8")

    # Net
    eth0 = root / "sys/class/net/eth0/device"
    eth0.mkdir(parents=True)
    (root / "sys/class/net/eth0/address").write_text("02:52:55:53:44:01\n", encoding="utf-8")
    (eth0 / "driver").symlink_to(vnet_drv)
    wlan0 = root / "sys/class/net/wlan0/device"
    wlan0.mkdir(parents=True)
    (root / "sys/class/net/wlan0/wireless").mkdir(parents=True)
    (root / "sys/class/net/wlan0/address").write_text("aa:bb:cc:dd:ee:ff\n", encoding="utf-8")
    (wlan0 / "driver").symlink_to(iwl_drv)

    # Bluetooth
    (root / "sys/class/bluetooth/hci0").mkdir(parents=True)


class DriverDomainTests(unittest.TestCase):
    def test_kconfig_fragment_enables_required_subsystems_and_disables_bloat(self):
        cfg_path = dd_builder.DEFAULT_KCONFIG_FRAGMENT
        self.assertTrue(cfg_path.is_file(), f"missing kconfig fragment: {cfg_path}")
        symbols = dd_builder.parse_kconfig_fragment(cfg_path)

        required_enabled = {
            "CONFIG_64BIT": "y",
            "CONFIG_SMP": "y",
            "CONFIG_X86_X2APIC": "y",
            "CONFIG_ACPI": "y",
            "CONFIG_PCI": "y",
            "CONFIG_PCI_MSI": "y",
            "CONFIG_PCIEPORTBUS": "y",
            "CONFIG_SERIAL_8250": "y",
            "CONFIG_SERIAL_8250_CONSOLE": "y",
            "CONFIG_BLK_DEV_INITRD": "y",
            "CONFIG_RD_GZIP": "y",
            "CONFIG_DEVTMPFS": "y",
            "CONFIG_DEVTMPFS_MOUNT": "y",
            "CONFIG_PROC_FS": "y",
            "CONFIG_SYSFS": "y",
            "CONFIG_TMPFS": "y",
            "CONFIG_MODULES": "y",
            "CONFIG_MODULE_UNLOAD": "y",
            "CONFIG_FW_LOADER": "y",
            "CONFIG_FW_LOADER_COMPRESS": "y",
            "CONFIG_FW_LOADER_COMPRESS_ZSTD": "y",
            "CONFIG_VIRTIO": "y",
            "CONFIG_VIRTIO_MMIO": "y",
            "CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES": "y",
            "CONFIG_VIRTIO_NET": "y",
            "CONFIG_VIRTIO_CONSOLE": "y",
            "CONFIG_VIRTIO_BLK": "y",
            "CONFIG_VIRTIO_INPUT": "y",
            "CONFIG_SND_VIRTIO": "y",
            "CONFIG_NET": "y",
            "CONFIG_PACKET": "y",
            "CONFIG_INET": "y",
            "CONFIG_WIRELESS": "y",
            "CONFIG_CFG80211": "m",
            "CONFIG_MAC80211": "m",
            "CONFIG_RFKILL": "m",
            "CONFIG_IWLWIFI": "m",
            "CONFIG_IWLMVM": "m",
            "CONFIG_RTW88": "m",
            "CONFIG_RTW89": "m",
            "CONFIG_MT7921E": "m",
            "CONFIG_ATH11K_PCI": "m",
            "CONFIG_E1000E": "m",
            "CONFIG_R8169": "m",
            "CONFIG_BT": "m",
            "CONFIG_BT_HCIBTUSB": "m",
            "CONFIG_BT_INTEL": "m",
            "CONFIG_VMD": "m",
            "CONFIG_BLK_DEV_NVME": "m",
            "CONFIG_SOUND": "y",
            "CONFIG_SND": "m",
            "CONFIG_SND_HDA_INTEL": "m",
            "CONFIG_SND_SOC_SOF_PCI": "m",
            "CONFIG_SND_SOC_SOF_INTEL_TOPLEVEL": "y",
            "CONFIG_SND_SOC_SOF_ALDERLAKE": "m",
            "CONFIG_I2C_DESIGNWARE_PCI": "m",
            "CONFIG_I2C_HID_ACPI": "m",
            "CONFIG_USB_XHCI_PCI": "m",
        }
        for sym, expected in required_enabled.items():
            self.assertEqual(
                symbols.get(sym),
                expected,
                f"rustic_dd.config must set {sym}={expected} (got {symbols.get(sym)!r})",
            )

        required_disabled = (
            "CONFIG_DRM",
            "CONFIG_EXT4_FS",
            "CONFIG_BTRFS_FS",
            "CONFIG_NFS_FS",
            "CONFIG_DEBUG_INFO",
        )
        for sym in required_disabled:
            self.assertEqual(
                symbols.get(sym),
                "n",
                f"rustic_dd.config must explicitly disable {sym} (`# {sym} is not set`)",
            )

    def test_c_agent_make_test_static_elf_and_cross_language_dd_ctrl(self):
        agent_dir = dd_builder.AGENT_SRC_DIR
        before_files = sorted(p.name for p in agent_dir.iterdir())

        with tempfile.TemporaryDirectory(prefix="rustic-dd-agent-test-") as tmp:
            build_dir = Path(tmp)
            res = subprocess.run(
                ["make", "-C", str(agent_dir), f"BUILD_DIR={build_dir}", "all", "test"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"make all test failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )
            self.assertIn("ALL 11 C AGENT UNIT TESTS PASSED", res.stdout)

            agent_bin = build_dir / "rustic-dd-agent"
            test_bin = build_dir / "test_agent"
            self.assertTrue(agent_bin.is_file())
            self.assertTrue(test_bin.is_file())

            # Validate ELF header directly: x86-64 static executable with zero PT_INTERP.
            elf_info = dd_builder.validate_static_x86_64_elf(agent_bin.read_bytes())
            self.assertIn(elf_info["e_type"], ("ET_EXEC", "ET_DYN"))
            self.assertEqual(elf_info["e_machine"], "EM_X86_64")
            self.assertEqual(elf_info["pt_interp_count"], 0)
            self.assertGreaterEqual(elf_info["pt_load_count"], 1)

            if shutil.which("file"):
                file_out = subprocess.run(
                    ["file", str(agent_bin)],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertIn("ELF 64-bit", file_out)
                self.assertIn("x86-64", file_out)
                self.assertIn("statically linked", file_out)

            # Cross-language DD-CTRL v1 verification: Python zlib.crc32 -> C dd_stream_pop.
            self.assertEqual(zlib.crc32(b"123456789") & 0xFFFFFFFF, 0xCBF43926)
            f_ping = encode_dd_ctrl(DD_OP_PING, 101, b"py-to-c-hello")
            f_bad = bytearray(encode_dd_ctrl(DD_OP_PING, 102, b"corrupt-me"))
            f_bad[-1] ^= 0x55
            f_conn = encode_dd_ctrl(DD_OP_NET_CONNECT_REQ, 103, b"RusticLab\nsecretpass")
            f_shut = encode_dd_ctrl(DD_OP_SHUTDOWN_REQ, 104, b"")
            wire_stream = b"[0.01] kernel log prefix\n" + f_ping + bytes(f_bad) + b"noise" + f_conn + f_shut

            xcheck = subprocess.run(
                [str(test_bin), "--verify-dd-ctrl-stdin"],
                input=wire_stream,
                capture_output=True,
                check=False,
            )
            self.assertEqual(xcheck.returncode, 0, xcheck.stderr.decode("utf-8", errors="replace"))
            lines = xcheck.stdout.decode("utf-8").splitlines()
            self.assertEqual(
                lines,
                [
                    "OK opcode=0x0001 seq=101 len=13 payload=py-to-c-hello",
                    "OK opcode=0x0022 seq=103 len=20 payload=RusticLab",
                    "secretpass",
                    "OK opcode=0x00ff seq=104 len=0 payload=",
                ],
            )

        # Ensure zero build artifacts were written inside the Git source directory.
        after_files = sorted(p.name for p in agent_dir.iterdir())
        self.assertEqual(before_files, after_files)

    def test_static_agent_live_pty_dd_ctrl_session(self):
        """Spawn the real static `rustic-dd-agent` binary over a PTY and verify full DD-CTRL v1 session."""
        with tempfile.TemporaryDirectory(prefix="rustic-dd-live-pty-") as tmp:
            root = Path(tmp)
            agent_bin = root / "rustic-dd-agent"
            agent_bin.write_bytes(dd_builder.compile_rustic_dd_agent())
            agent_bin.chmod(0o755)

            mock_sysroot = root / "sysroot"
            _build_mock_sysroot(mock_sysroot)

            master_fd, slave_fd = pty.openpty()
            slave_path = os.ttyname(slave_fd)
            tty.setraw(master_fd, termios.TCSANOW)
            tty.setraw(slave_fd, termios.TCSANOW)

            proc = subprocess.Popen(
                [str(agent_bin), "--hvc", slave_path, "--sysroot", str(mock_sysroot)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            rx_buf = bytearray()

            def _read_next_frame(timeout_s: float = 3.0) -> tuple[int, int, bytes]:
                deadline = os.times().elapsed + timeout_s
                while True:
                    frames = decode_dd_ctrl_stream(rx_buf)
                    if frames:
                        return frames[0]
                    rem = deadline - os.times().elapsed
                    if rem <= 0:
                        raise TimeoutError("timed out waiting for DD-CTRL v1 frame from agent")
                    r, _, _ = select.select([master_fd], [], [], min(rem, 0.2))
                    if r:
                        chunk = os.read(master_fd, 4096)
                        if chunk:
                            rx_buf.extend(chunk)

            try:
                # 1. Agent automatically emits EVENT_READY upon opening hvc device.
                op, seq, payload = _read_next_frame()
                self.assertEqual(op, DD_OP_EVENT_READY)
                self.assertEqual(seq, 1)
                self.assertEqual(
                    payload.decode("utf-8"),
                    "kernel=6.12.21-mock\npci=1\nnet=1\nbt=1\nblk=1\naudio=1\ninput=1",
                )

                # 2. PING -> PONG with matching seq and echoed payload.
                os.write(master_fd, encode_dd_ctrl(DD_OP_PING, 77, b"rustic-ping"))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq, payload), (DD_OP_PONG, 77, b"rustic-ping"))

                # 3. HEALTH_REQ -> HEALTH_RESP.
                os.write(master_fd, encode_dd_ctrl(DD_OP_HEALTH_REQ, 78))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_HEALTH_RESP, 78))
                health = payload.decode("utf-8")
                self.assertIn("uptime_ms=42500", health)
                self.assertIn("kernel=6.12.21-mock", health)
                self.assertIn("modules=1", health)
                self.assertIn("links=eth0,wlan0", health)
                self.assertIn("mem_free_kb=49152", health)

                # 4. PCI, Block, Audio, Input, Net Status queries.
                os.write(master_fd, encode_dd_ctrl(DD_OP_PCI_LIST_REQ, 79))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_PCI_LIST_RESP, 79))
                self.assertIn("0000:00:02.0 8086:51f0 028000 iwlwifi", payload.decode("utf-8"))

                os.write(master_fd, encode_dd_ctrl(DD_OP_BLOCK_LIST_REQ, 80))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_BLOCK_LIST_RESP, 80))
                self.assertEqual(payload.decode("utf-8"), "nvme0n1\t1000215216\t512\tWD PC SN740\n")

                os.write(master_fd, encode_dd_ctrl(DD_OP_AUDIO_LIST_REQ, 81))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_AUDIO_LIST_RESP, 81))
                self.assertEqual(payload.decode("utf-8"), "card0\tsofhdadsp\tsof-audio-pci-intel-tgl\n")

                os.write(master_fd, encode_dd_ctrl(DD_OP_INPUT_LIST_REQ, 82))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_INPUT_LIST_RESP, 82))
                self.assertEqual(payload.decode("utf-8"), "event0\tASUE140D Touchpad\ti2c-ASUE140D:00\n")

                os.write(master_fd, encode_dd_ctrl(DD_OP_NET_STATUS_REQ, 83))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_NET_STATUS_RESP, 83))
                self.assertEqual(
                    payload.decode("utf-8"),
                    "connected=0\nssid=\nifname=wlan0\nmac=aa:bb:cc:dd:ee:ff",
                )

                # 5. SHUTDOWN_REQ -> clean exit(0).
                os.write(master_fd, encode_dd_ctrl(DD_OP_SHUTDOWN_REQ, 84))
                rc = proc.wait(timeout=3.0)
                self.assertEqual(rc, 0)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
                os.close(master_fd)
                os.close(slave_fd)

    def test_static_agent_live_pty_block_rw_flush_discard(self):
        """Spawn the static `rustic-dd-agent` against a temp backing disk and verify READ/WRITE/FLUSH/DISCARD over PTY."""
        with tempfile.TemporaryDirectory(prefix="rustic-dd-blk-pty-") as tmp:
            root = Path(tmp)
            agent_bin = root / "rustic-dd-agent"
            agent_bin.write_bytes(dd_builder.compile_rustic_dd_agent())
            agent_bin.chmod(0o755)

            mock_sysroot = root / "sysroot"
            _build_mock_sysroot(mock_sysroot)

            disk_path = root / "vmd-backing.img"
            disk_sectors = 32
            disk_path.write_bytes(bytes((i & 0xFF) for i in range(disk_sectors * 512)))

            master_fd, slave_fd = pty.openpty()
            slave_path = os.ttyname(slave_fd)
            tty.setraw(master_fd, termios.TCSANOW)
            tty.setraw(slave_fd, termios.TCSANOW)

            env = dict(os.environ)
            env["RUSTIC_DD_BLK_FILE"] = str(disk_path)
            proc = subprocess.Popen(
                [str(agent_bin), "--hvc", slave_path, "--sysroot", str(mock_sysroot)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            rx_buf = bytearray()

            def _read_next_frame(timeout_s: float = 3.0) -> tuple[int, int, bytes]:
                deadline = os.times().elapsed + timeout_s
                while True:
                    frames = decode_dd_ctrl_stream(rx_buf)
                    if frames:
                        return frames[0]
                    rem = deadline - os.times().elapsed
                    if rem <= 0:
                        raise TimeoutError("timed out waiting for DD-CTRL v1 block frame")
                    r, _, _ = select.select([master_fd], [], [], min(rem, 0.2))
                    if r:
                        chunk = os.read(master_fd, 8192)
                        if chunk:
                            rx_buf.extend(chunk)

            try:
                # 1. EVENT_READY reports blk=1.
                op, _seq, payload = _read_next_frame()
                self.assertEqual(op, DD_OP_EVENT_READY)
                self.assertIn("blk=1", payload.decode("utf-8"))

                # 2. BLOCK_LIST_REQ lists our backing disk image.
                os.write(master_fd, encode_dd_ctrl(DD_OP_BLOCK_LIST_REQ, 200))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_BLOCK_LIST_RESP, 200))
                self.assertEqual(
                    payload.decode("utf-8"),
                    "vmd-backing.img\t32\t512\tRustic-DD-Backing\n",
                )

                # 3. WRITE 2 sectors at LBA 5 (1024B).
                pattern = bytes(((i * 29 + 7) & 0xFF) for i in range(1024))
                wreq = struct.pack("<BBHQ", 0, 0, 2, 5) + pattern
                os.write(master_fd, encode_dd_ctrl(DD_OP_BLOCK_WRITE_REQ, 201, wreq))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_BLOCK_WRITE_RESP, 201))
                self.assertEqual(
                    struct.unpack("<BBHQ", payload),
                    (DD_BLK_STATUS_OK, 0, 2, 5),
                )

                # 4. FLUSH device 0.
                os.write(master_fd, encode_dd_ctrl(DD_OP_BLOCK_FLUSH_REQ, 202, b"\x00"))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_BLOCK_FLUSH_RESP, 202))
                self.assertEqual(payload, bytes([DD_BLK_STATUS_OK]))

                # Confirm bytes persisted directly on disk image!
                raw_disk = disk_path.read_bytes()
                self.assertEqual(raw_disk[5 * 512 : 7 * 512], pattern)

                # 5. READ back 2 sectors at LBA 5 and verify byte-for-byte match.
                rreq = struct.pack("<BBHQ", 0, 0, 2, 5)
                os.write(master_fd, encode_dd_ctrl(DD_OP_BLOCK_READ_REQ, 203, rreq))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_BLOCK_READ_RESP, 203))
                self.assertEqual(len(payload), 12 + 1024)
                self.assertEqual(
                    struct.unpack("<BBHQ", payload[:12]),
                    (DD_BLK_STATUS_OK, 0, 2, 5),
                )
                self.assertEqual(payload[12:], pattern)

                # 6. DISCARD 2 sectors at LBA 5 and verify READ returns all zeros.
                dreq = struct.pack("<BBHQ", 0, 0, 2, 5)
                os.write(master_fd, encode_dd_ctrl(DD_OP_BLOCK_DISCARD_REQ, 204, dreq))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_BLOCK_DISCARD_RESP, 204))
                self.assertEqual(payload, bytes([DD_BLK_STATUS_OK]))

                os.write(master_fd, encode_dd_ctrl(DD_OP_BLOCK_READ_REQ, 205, rreq))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_BLOCK_READ_RESP, 205))
                self.assertEqual(payload[12:], b"\x00" * 1024)

                # 7. Out-of-bounds READ returns DD_BLK_STATUS_RANGE (12-byte header only).
                oob_req = struct.pack("<BBHQ", 0, 0, 4, 30)
                os.write(master_fd, encode_dd_ctrl(DD_OP_BLOCK_READ_REQ, 206, oob_req))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_BLOCK_READ_RESP, 206))
                self.assertEqual(len(payload), 12)
                self.assertEqual(
                    struct.unpack("<BBHQ", payload),
                    (DD_BLK_STATUS_RANGE, 0, 0, 30),
                )

                # 8. SHUTDOWN_REQ -> clean exit(0).
                os.write(master_fd, encode_dd_ctrl(DD_OP_SHUTDOWN_REQ, 207))
                rc = proc.wait(timeout=3.0)
                self.assertEqual(rc, 0)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
                os.close(master_fd)
                os.close(slave_fd)

    def test_static_agent_live_pty_audio_pcm_vol_and_loopback(self):
        """Spawn the static `rustic-dd-agent` with `RUSTIC_DD_AUDIO_OUT` and verify PCM TX, SET_VOL, and loopback capture over PTY."""
        with tempfile.TemporaryDirectory(prefix="rustic-dd-aud-pty-") as tmp:
            root = Path(tmp)
            agent_bin = root / "rustic-dd-agent"
            agent_bin.write_bytes(dd_builder.compile_rustic_dd_agent())
            agent_bin.chmod(0o755)

            mock_sysroot = root / "sysroot"
            _build_mock_sysroot(mock_sysroot)
            audio_out = root / "audio-sink.pcm"

            master_fd, slave_fd = pty.openpty()
            slave_path = os.ttyname(slave_fd)
            tty.setraw(master_fd, termios.TCSANOW)
            tty.setraw(slave_fd, termios.TCSANOW)

            env = dict(os.environ)
            env["RUSTIC_DD_AUDIO_OUT"] = str(audio_out)
            proc = subprocess.Popen(
                [str(agent_bin), "--hvc", slave_path, "--sysroot", str(mock_sysroot)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            rx_buf = bytearray()

            def _read_next_frame(timeout_s: float = 3.0) -> tuple[int, int, bytes]:
                deadline = os.times().elapsed + timeout_s
                while True:
                    frames = decode_dd_ctrl_stream(rx_buf)
                    if frames:
                        return frames[0]
                    rem = deadline - os.times().elapsed
                    if rem <= 0:
                        raise TimeoutError("timed out waiting for DD-CTRL v1 audio frame")
                    r, _, _ = select.select([master_fd], [], [], min(rem, 0.2))
                    if r:
                        chunk = os.read(master_fd, 8192)
                        if chunk:
                            rx_buf.extend(chunk)

            try:
                # 1. EVENT_READY reports audio=1.
                op, _seq, payload = _read_next_frame()
                self.assertEqual(op, DD_OP_EVENT_READY)
                self.assertIn("audio=1", payload.decode("utf-8"))

                # 2. AUDIO_LIST_REQ lists file-sink card.
                os.write(master_fd, encode_dd_ctrl(DD_OP_AUDIO_LIST_REQ, 300))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_AUDIO_LIST_RESP, 300))
                self.assertEqual(
                    payload.decode("utf-8"),
                    "card0\tRustic-DD-Audio-Out\tfile-sink\n",
                )

                # 3. AUDIO_SET_VOL_REQ sets 50%.
                os.write(master_fd, encode_dd_ctrl(DD_OP_AUDIO_SET_VOL_REQ, 301, bytes([50])))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_AUDIO_SET_VOL_RESP, 301))
                self.assertEqual(payload, bytes([DD_AUDIO_STATUS_OK, 50]))

                # 4. AUDIO_CAPTURE_REQ START loopback.
                os.write(
                    master_fd,
                    encode_dd_ctrl(
                        DD_OP_AUDIO_CAPTURE_REQ,
                        302,
                        struct.pack("<BBH", DD_AUDIO_CAP_START, 1, 0),
                    ),
                )
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_AUDIO_CAPTURE_RESP, 302))
                st, flags, blen = struct.unpack("<BBH", payload)
                self.assertEqual(st, DD_AUDIO_STATUS_OK)
                self.assertEqual(
                    flags & (DD_AUDIO_CAP_FLAG_CAPTURING | DD_AUDIO_CAP_FLAG_LOOPBACK),
                    DD_AUDIO_CAP_FLAG_CAPTURING | DD_AUDIO_CAP_FLAG_LOOPBACK,
                )
                self.assertEqual(blen, 0)

                # 5. AUDIO_PCM_TX_REQ sends 8 stereo frames (+20000, -10000) at 50% -> (+10000, -5000).
                raw_pcm = struct.pack("<hh", 20000, -10000) * 8
                tx_req = struct.pack("<BBBBI", 0, 50, 2, 0, 48000) + raw_pcm
                os.write(master_fd, encode_dd_ctrl(DD_OP_AUDIO_PCM_TX_REQ, 303, tx_req))
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_AUDIO_PCM_TX_RESP, 303))
                tx_st, frames_written = struct.unpack("<B3xI", payload)
                self.assertEqual((tx_st, frames_written), (DD_AUDIO_STATUS_OK, 8))

                # 6. AUDIO_CAPTURE_REQ READ returns the exact volume-scaled loopback PCM.
                os.write(
                    master_fd,
                    encode_dd_ctrl(
                        DD_OP_AUDIO_CAPTURE_REQ,
                        304,
                        struct.pack("<BBH", DD_AUDIO_CAP_READ, 1, 32),
                    ),
                )
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_AUDIO_CAPTURE_RESP, 304))
                st, _flags, blen = struct.unpack_from("<BBH", payload, 0)
                expected_scaled = struct.pack("<hh", 10000, -5000) * 8
                self.assertEqual((st, blen), (DD_AUDIO_STATUS_OK, 32))
                self.assertEqual(payload[4:], expected_scaled)
                self.assertEqual(audio_out.read_bytes(), expected_scaled)

                # 7. AUDIO_CAPTURE_REQ STOP + SHUTDOWN_REQ -> clean exit(0).
                os.write(
                    master_fd,
                    encode_dd_ctrl(
                        DD_OP_AUDIO_CAPTURE_REQ,
                        305,
                        struct.pack("<BBH", DD_AUDIO_CAP_STOP, 0, 0),
                    ),
                )
                op, seq, payload = _read_next_frame()
                self.assertEqual((op, seq), (DD_OP_AUDIO_CAPTURE_RESP, 305))
                self.assertEqual(payload[0], DD_AUDIO_STATUS_OK)

                os.write(master_fd, encode_dd_ctrl(DD_OP_SHUTDOWN_REQ, 306))
                self.assertEqual(proc.wait(timeout=3.0), 0)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
                os.close(master_fd)
                os.close(slave_fd)

    def test_static_agent_live_pty_input_evdev_poll_and_fifo_push(self):
        """Spawn the static `rustic-dd-agent` with `RUSTIC_DD_INPUT_FILE` (regular file + live FIFO) and verify evdev event delivery over PTY."""
        with tempfile.TemporaryDirectory(prefix="rustic-dd-inp-pty-") as tmp:
            root = Path(tmp)
            agent_bin = root / "rustic-dd-agent"
            agent_bin.write_bytes(dd_builder.compile_rustic_dd_agent())
            agent_bin.chmod(0o755)

            mock_sysroot = root / "sysroot"
            _build_mock_sysroot(mock_sysroot)

            # Part 1: Deterministic regular evdev file polled via DD_OP_INPUT_POLL_REQ.
            ev_file = root / "evdev.bin"
            ev_bytes = (
                struct.pack("<qqHHi", 1, 100, 1, 30, 1)
                + struct.pack("<qqHHi", 1, 200, 2, 0, -15)
                + struct.pack("<qqHHi", 1, 300, 0, 0, 0)
            )
            ev_file.write_bytes(ev_bytes)

            def _run_session(input_path: Path, use_fifo: bool) -> None:
                master_fd, slave_fd = pty.openpty()
                slave_path = os.ttyname(slave_fd)
                tty.setraw(master_fd, termios.TCSANOW)
                tty.setraw(slave_fd, termios.TCSANOW)
                fifo_writer: int | None = None
                if use_fifo:
                    os.mkfifo(input_path)
                    # Open writer side non-blocking after reader opens, or O_RDWR so open() never blocks.
                    fifo_writer = os.open(str(input_path), os.O_RDWR | os.O_NONBLOCK)

                env = dict(os.environ)
                env["RUSTIC_DD_INPUT_FILE"] = str(input_path)
                proc = subprocess.Popen(
                    [str(agent_bin), "--hvc", slave_path, "--sysroot", str(mock_sysroot)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                )
                rx_buf = bytearray()

                def _read_next_frame(timeout_s: float = 3.0) -> tuple[int, int, bytes]:
                    deadline = os.times().elapsed + timeout_s
                    while True:
                        frames = decode_dd_ctrl_stream(rx_buf)
                        if frames:
                            return frames[0]
                        rem = deadline - os.times().elapsed
                        if rem <= 0:
                            raise TimeoutError("timed out waiting for DD-CTRL v1 input frame")
                        r, _, _ = select.select([master_fd], [], [], min(rem, 0.2))
                        if r:
                            chunk = os.read(master_fd, 4096)
                            if chunk:
                                rx_buf.extend(chunk)

                try:
                    op, _seq, payload = _read_next_frame()
                    self.assertEqual(op, DD_OP_EVENT_READY)
                    self.assertIn("input=1", payload.decode("utf-8"))

                    if use_fifo:
                        assert fifo_writer is not None
                        os.write(fifo_writer, ev_bytes)
                        # Agent wakes via poll() and sends unsolicited DD_OP_INPUT_EVENTS_PUSH!
                        op, _seq, payload = _read_next_frame()
                        self.assertEqual(op, DD_OP_INPUT_EVENTS_PUSH)
                    else:
                        os.write(master_fd, encode_dd_ctrl(DD_OP_INPUT_POLL_REQ, 401))
                        op, seq, payload = _read_next_frame()
                        self.assertEqual((op, seq), (DD_OP_INPUT_EVENTS_PUSH, 401))

                    count, reserved = struct.unpack_from("<HH", payload, 0)
                    self.assertEqual((count, reserved), (3, 0))
                    evs = [
                        struct.unpack_from("<HHi", payload, 4 + i * 8)
                        for i in range(count)
                    ]
                    self.assertEqual(evs, [(1, 30, 1), (2, 0, -15), (0, 0, 0)])

                    os.write(master_fd, encode_dd_ctrl(DD_OP_SHUTDOWN_REQ, 402))
                    self.assertEqual(proc.wait(timeout=3.0), 0)
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=2.0)
                    if proc.stdout:
                        proc.stdout.close()
                    if proc.stderr:
                        proc.stderr.close()
                    if fifo_writer is not None:
                        os.close(fifo_writer)
                    os.close(master_fd)
                    os.close(slave_fd)

            _run_session(ev_file, use_fifo=False)
            _run_session(root / "evdev.fifo", use_fifo=True)

    def test_all_profiles_collect_expected_subsystems(self):
        expected_profiles = {
            "ux3402z",
            "intel-ax211",
            "intel-all",
            "net",
            "storage",
            "audio",
            "input",
            "universal",
            "broad",
        }
        self.assertEqual(set(dd_builder.PROFILES.keys()), expected_profiles)

        with tempfile.TemporaryDirectory(prefix="rustic-dd-profiles-") as tmp:
            root = Path(tmp)
            fw_dir = root / "firmware"
            mods_dir = root / "modules/6.12.0-test"

            # Populate multi-subsystem mock firmware
            fw_files = [
                "iwlwifi-so-a0-gf-a0-89.ucode.zst",
                "iwlwifi-so-a0-gf-a0.pnvm.zst",
                "intel/ibt-0040-0041.sfi.zst",
                "intel/sof/sof-adl.ri.zst",
                "intel/sof-tplg/sof-adl-rt1019.tplg.zst",
                "rtw89/rtw8852b_fw.bin.zst",
                "rtl_nic/rtl8125b-2.fw.zst",
                "unrelated-gpu.bin",
            ]
            for rel in fw_files:
                p = fw_dir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"fw:" + rel.encode("utf-8"))

            # Populate multi-subsystem mock modules
            mod_files = [
                "drivers/virtio/virtio_mmio.ko.zst",
                "drivers/char/virtio_console.ko.zst",
                "drivers/net/virtio_net.ko.zst",
                "drivers/net/wireless/intel/iwlwifi/iwlwifi.ko.zst",
                "drivers/net/ethernet/realtek/r8169.ko.zst",
                "drivers/bluetooth/btusb.ko.zst",
                "drivers/pci/controller/vmd.ko.zst",
                "drivers/nvme/host/nvme.ko.zst",
                "sound/soc/sof/snd-sof-pci.ko.zst",
                "drivers/hid/i2c-hid/i2c-hid-acpi.ko.zst",
            ]
            for rel in mod_files:
                p = mods_dir / "kernel" / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"mod:" + rel.encode("utf-8"))

            # Verify each profile picks its domain cleanly
            storage_mods = [r for r, _ in dd_builder.collect_kernel_modules(mods_dir, "storage")]
            self.assertIn("kernel/drivers/pci/controller/vmd.ko.zst", storage_mods)
            self.assertIn("kernel/drivers/nvme/host/nvme.ko.zst", storage_mods)
            self.assertNotIn("kernel/sound/soc/sof/snd-sof-pci.ko.zst", storage_mods)
            self.assertEqual(dd_builder.collect_firmware_files(fw_dir, "storage"), [])

            audio_fw = [r for r, _ in dd_builder.collect_firmware_files(fw_dir, "audio")]
            self.assertIn("intel/sof/sof-adl.ri.zst", audio_fw)
            self.assertNotIn("iwlwifi-so-a0-gf-a0-89.ucode.zst", audio_fw)

            input_mods = [r for r, _ in dd_builder.collect_kernel_modules(mods_dir, "input")]
            self.assertIn("kernel/drivers/hid/i2c-hid/i2c-hid-acpi.ko.zst", input_mods)
            self.assertNotIn("kernel/drivers/nvme/host/nvme.ko.zst", input_mods)

            net_fw = [r for r, _ in dd_builder.collect_firmware_files(fw_dir, "net")]
            self.assertIn("rtw89/rtw8852b_fw.bin.zst", net_fw)
            self.assertIn("rtl_nic/rtl8125b-2.fw.zst", net_fw)
            self.assertNotIn("intel/sof/sof-adl.ri.zst", net_fw)

            ux_fw = [r for r, _ in dd_builder.collect_firmware_files(fw_dir, "ux3402z")]
            self.assertIn("iwlwifi-so-a0-gf-a0-89.ucode.zst", ux_fw)
            self.assertIn("intel/sof/sof-adl.ri.zst", ux_fw)
            self.assertNotIn("rtw89/rtw8852b_fw.bin.zst", ux_fw)
            self.assertNotIn("unrelated-gpu.bin", ux_fw)

            univ_fw = [r for r, _ in dd_builder.collect_firmware_files(fw_dir, "universal")]
            univ_mods = [r for r, _ in dd_builder.collect_kernel_modules(mods_dir, "universal")]
            self.assertEqual(len(univ_fw), 7)  # all except unrelated-gpu.bin
            self.assertEqual(len(univ_mods), len(mod_files))

    def test_build_driver_domain_host_embeds_static_agent_and_spdx_provenance(self):
        with tempfile.TemporaryDirectory(prefix="rustic-dd-host-build-") as tmp:
            root = Path(tmp)
            kernel = root / "vmlinuz-6.12.21-test"
            kernel.write_bytes(_make_synthetic_bzimage(8192))

            fw_dir = root / "firmware"
            (fw_dir / "intel/sof").mkdir(parents=True)
            (fw_dir / "iwlwifi-so-a0-gf-a0-89.ucode.zst").write_bytes(b"iwl-fw")
            (fw_dir / "intel/sof/sof-adl.ri.zst").write_bytes(b"sof-fw")

            mods_dir = root / "modules/6.12.21-test"
            mod_p = mods_dir / "kernel/drivers/nvme/host/nvme.ko.zst"
            mod_p.parent.mkdir(parents=True)
            mod_p.write_bytes(b"nvme-mod")

            out1 = root / "out1"
            m1 = dd_builder.build_driver_domain(
                out_dir=out1,
                source="host",
                profile="ux3402z",
                kernel_path=kernel,
                modules_dir=mods_dir,
                firmware_dir=fw_dir,
                embed_agent=True,
            )

            self.assertEqual(m1["schema"], "rusticos-driver-domain-v2")
            self.assertEqual(m1["init_kind"], "rustic-dd-agent-elf")
            self.assertGreater(m1["agent_bytes"], 10000)
            self.assertIsNotNone(m1["agent_sha256"])
            self.assertEqual(m1["spdx"]["spdx_version"], "SPDX-2.3")
            self.assertEqual(m1["spdx"]["agent_license"], "Apache-2.0")
            self.assertEqual(m1["spdx"]["guest_kernel_license"], "GPL-2.0-only")
            self.assertFalse(m1["spdx"]["tracked_in_git"])
            self.assertTrue(m1["fits_128mib_live_rootfs"])

            entries = _parse_cpio_entries((out1 / "initramfs.cpio.gz").read_bytes())
            self.assertIn("init", entries)
            init_mode, init_data = entries["init"]
            self.assertEqual(init_mode, 0o100755)
            elf_info = dd_builder.validate_static_x86_64_elf(init_data)
            self.assertEqual(elf_info["pt_interp_count"], 0)
            self.assertEqual(dd_builder.sha256_bytes(init_data), m1["agent_sha256"])

            self.assertIn("etc/rustic-dd.conf", entries)
            conf_text = entries["etc/rustic-dd.conf"][1].decode("utf-8")
            self.assertIn("profile=ux3402z\n", conf_text)
            self.assertIn("init_kind=rustic-dd-agent-elf\n", conf_text)

            rpkg = json.loads((out1 / "driver-domain.rpkg").read_text(encoding="utf-8"))
            self.assertEqual(rpkg["schema"], "rusticos-driver-domain-v2")
            self.assertEqual(rpkg["agent_sha256"], m1["agent_sha256"])

            # Bit-for-bit determinism across two independent builds.
            out2 = root / "out2"
            m2 = dd_builder.build_driver_domain(
                out_dir=out2,
                source="host",
                profile="ux3402z",
                kernel_path=kernel,
                modules_dir=mods_dir,
                firmware_dir=fw_dir,
                embed_agent=True,
            )
            self.assertEqual(m1["agent_sha256"], m2["agent_sha256"])
            self.assertEqual(m1["initramfs_sha256"], m2["initramfs_sha256"])

            # Fallback `--no-agent` mode via CLI embeds shell `/init`.
            out3 = root / "out3"
            buf_cli = io.StringIO()
            old_out = sys.stdout
            try:
                sys.stdout = buf_cli
                rc = dd_builder.main(
                    [
                        "--source",
                        "host",
                        "--profile",
                        "storage",
                        "--kernel",
                        str(kernel),
                        "--modules-dir",
                        str(mods_dir),
                        "--firmware-dir",
                        str(fw_dir),
                        "--out-dir",
                        str(out3),
                        "--no-agent",
                    ]
                )
            finally:
                sys.stdout = old_out
            self.assertEqual(rc, 0)
            self.assertIn("fallback-shell-script", buf_cli.getvalue())
            entries3 = _parse_cpio_entries((out3 / "initramfs.cpio.gz").read_bytes())
            self.assertIn(b"RUSTIC-DD:READY", entries3["init"][1])

            # Legacy wifi wrapper optional `--with-agent` also embeds valid static ELF.
            out_wifi_agent = root / "out-wifi-agent"
            mw = wifi_builder.build_wifi_driver_domain(
                out_dir=out_wifi_agent,
                kernel_path=kernel,
                modules_dir=mods_dir,
                firmware_dir=fw_dir,
                profile="intel-ax211",
                embed_agent=True,
            )
            self.assertEqual(mw["init_kind"], "rustic-dd-agent-elf")
            w_entries = _parse_cpio_entries((out_wifi_agent / "initramfs.cpio.gz").read_bytes())
            dd_builder.validate_static_x86_64_elf(w_entries["init"][1])

    def test_lts_mini_plan_sha256_resolution_and_cli_plan_only(self):
        with tempfile.TemporaryDirectory(prefix="rustic-dd-lts-plan-") as tmp:
            cache = Path(tmp) / "linux-lts"
            plan = dd_builder.plan_lts_mini_build(
                version="6.12",
                cache_dir=cache,
                kconfig_fragment=dd_builder.DEFAULT_KCONFIG_FRAGMENT,
                jobs=4,
            )
            self.assertEqual(
                plan["tarball_url"],
                "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.tar.xz",
            )
            self.assertEqual(
                plan["expected_sha256"],
                "ab836fd74824fa52859d8e7bc5a608f684b4e80269b9dced1109078fd8e85550",
            )
            cmds = plan["commands"]
            self.assertEqual(len(cmds), 5)
            self.assertIn("defconfig", cmds[0])
            self.assertTrue(cmds[1][0].endswith("scripts/kconfig/merge_config.sh"))
            self.assertIn(str(dd_builder.DEFAULT_KCONFIG_FRAGMENT.resolve()), cmds[1])
            self.assertIn("olddefconfig", cmds[2])
            self.assertIn("-j4", cmds[3])
            self.assertIn("bzImage", cmds[3])
            self.assertIn("modules", cmds[3])
            self.assertIn("modules_install", cmds[4])

            # sha256sums.asc parser
            sample_sums = (
                ("deadbeef" * 8) + "  linux-6.12.1.tar.xz\n"
                + ("01234567" * 8) + "  linux-6.12.21.tar.xz\n"
            )
            self.assertEqual(
                dd_builder.resolve_lts_sha256("6.12.21", sums_text=sample_sums),
                "01234567" * 8,
            )
            with self.assertRaises(ValueError):
                dd_builder.plan_lts_mini_build(version="5.15.0")

            # CLI `--plan-only` prints valid JSON without side effects.
            buf = io.StringIO()
            old_stdout = sys.stdout
            try:
                sys.stdout = buf
                rc = dd_builder.main(
                    ["--source", "lts-mini", "--lts-cache-dir", str(cache), "--plan-only"]
                )
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["version"], "6.12")
            self.assertIn("missing_prereqs", parsed)

    def test_modules_dep_transitive_topological_order_and_ux3402z_extras(self):
        with tempfile.TemporaryDirectory(prefix="rustic-dd-moddep-") as tmp:
            root = Path(tmp)
            mods_dir = root / "lib/modules/7.0.0-mock"
            fw_dir = root / "lib/firmware"
            for rel in (
                "kernel/lib/crypto/libarc4.ko.zst",
                "kernel/net/wireless/cfg80211.ko.zst",
                "kernel/net/mac80211/mac80211.ko.zst",
                "kernel/drivers/net/wireless/intel/iwlwifi/iwlwifi.ko.zst",
                "kernel/drivers/net/wireless/intel/iwlwifi/mvm/iwlmvm.ko.zst",
                "kernel/sound/soundcore.ko.zst",
                "kernel/sound/core/snd.ko.zst",
                "kernel/sound/hda/controllers/snd-hda-intel.ko.zst",
                "kernel/sound/hda/codecs/side-codecs/snd-hda-scodec-cs35l41-i2c.ko.zst",
                "kernel/drivers/mfd/intel-lpss.ko.zst",
                "kernel/drivers/mfd/intel-lpss-pci.ko.zst",
                "kernel/drivers/hid/hid.ko.zst",
                "kernel/drivers/hid/hid-multitouch.ko.zst",
            ):
                p = mods_dir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"mock-ko")
            (mods_dir / "modules.dep").write_text(
                "kernel/drivers/net/wireless/intel/iwlwifi/mvm/iwlmvm.ko.zst: "
                "kernel/drivers/net/wireless/intel/iwlwifi/iwlwifi.ko.zst "
                "kernel/net/mac80211/mac80211.ko.zst "
                "kernel/net/wireless/cfg80211.ko.zst "
                "kernel/lib/crypto/libarc4.ko.zst\n"
                "kernel/net/mac80211/mac80211.ko.zst: "
                "kernel/net/wireless/cfg80211.ko.zst "
                "kernel/lib/crypto/libarc4.ko.zst\n"
                "kernel/sound/hda/controllers/snd-hda-intel.ko.zst: "
                "kernel/sound/core/snd.ko.zst kernel/sound/soundcore.ko.zst\n"
                "kernel/drivers/mfd/intel-lpss-pci.ko.zst: kernel/drivers/mfd/intel-lpss.ko.zst\n"
                "kernel/drivers/hid/hid-multitouch.ko.zst: kernel/drivers/hid/hid.ko.zst\n",
                encoding="utf-8",
            )
            for fw_rel in (
                "regulatory.db",
                "regulatory.db.p7s",
                "iwlwifi-so-a0-gf-a0-89.ucode.zst",
                "cirrus/cs35l41-dsp1-spk-prot-104312af.wmfw.zst",
            ):
                p = fw_dir / fw_rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"mock-fw")

            mods = dd_builder.collect_kernel_modules(mods_dir, profile="ux3402z")
            rels = [r for r, _ in mods]
            # Transitive dependencies not explicitly globbed (libarc4, soundcore, hid) are resolved
            # and placed strictly before their dependents.
            self.assertIn("kernel/lib/crypto/libarc4.ko.zst", rels)
            self.assertIn("kernel/sound/soundcore.ko.zst", rels)
            self.assertIn("kernel/drivers/hid/hid.ko.zst", rels)
            self.assertIn("kernel/sound/hda/controllers/snd-hda-intel.ko.zst", rels)
            self.assertIn("kernel/sound/hda/codecs/side-codecs/snd-hda-scodec-cs35l41-i2c.ko.zst", rels)
            self.assertIn("kernel/drivers/mfd/intel-lpss-pci.ko.zst", rels)
            self.assertIn("kernel/drivers/hid/hid-multitouch.ko.zst", rels)
            self.assertLess(
                rels.index("kernel/lib/crypto/libarc4.ko.zst"),
                rels.index("kernel/net/mac80211/mac80211.ko.zst"),
            )
            self.assertLess(
                rels.index("kernel/drivers/mfd/intel-lpss.ko.zst"),
                rels.index("kernel/drivers/mfd/intel-lpss-pci.ko.zst"),
            )

            fws = [r for r, _ in dd_builder.collect_firmware_files(fw_dir, profile="ux3402z")]
            self.assertIn("regulatory.db", fws)
            self.assertIn("regulatory.db.p7s", fws)
            self.assertIn("cirrus/cs35l41-dsp1-spk-prot-104312af.wmfw.zst", fws)

            initrd = dd_builder.build_initramfs_cpio_gz(
                kernel_version="7.0.0-mock",
                profile="ux3402z",
                firmware_files=dd_builder.collect_firmware_files(fw_dir, profile="ux3402z"),
                module_files=mods,
                init_bytes=b"#!/bin/sh\n",
            )
            entries = _parse_cpio_entries(initrd)
            self.assertIn("etc/rustic-dd-modules.order", entries)
            order_lines = entries["etc/rustic-dd-modules.order"][1].decode("utf-8").splitlines()
            self.assertEqual(order_lines, rels)


if __name__ == "__main__":
    unittest.main()
