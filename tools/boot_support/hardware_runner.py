# SPDX-License-Identifier: Apache-2.0
"""`-smp 2` UEFI QEMU Q35 `mode=hardware` harness exercising AHCI, e1000e, xHCI+HID, virtio-gpu, and ACPI S5."""
import hashlib
import json
from pathlib import Path
import tempfile

SATA_SIZE = 32 * 1024 ** 2
SATA_SECTORS = (0, *range(8, 16))
SATA_SENTINEL = b"RUSTIC_AHCI_OK\x00\x00" + bytes((i * 23 + 11) % 251 + 1 for i in range(496))
USB_DISK_SIZE = 2 * 1024 ** 2
USB_SENTINEL = b"RUSTIC_USB_BOT1\x00" + bytes((i * 37 + 17) % 251 + 1 for i in range(496))


def pattern(sector):
    """Exact 512-byte deterministic pattern matching `kernel/src/process/runtime/tests/hardware.rs`."""
    return bytes((sector * 19 + i * 31) % 251 + 1 for i in range(512))


def hardware_device_args(sata_path, usb_path=None):
    """QEMU Q35 real-hardware device topology: Intel VT-d IOMMU, AHCI SATA, Intel e1000e, Realtek RTL8139, USB xHCI+HID+MSC+USB-Net, virtio-gpu 2D, virtio-sound, Intel HDA."""
    args = [
        # Hardware Intel VT-d IOMMU (ACPI DMAR + 39-bit SLPT hardware DMA isolation)
        "-device",
        "intel-iommu,intremap=off,aw-bits=39",
        # ICH9 AHCI SATA port 0 (built-in Q35 AHCI controller at 00:1f.2)
        "-drive",
        f"if=none,id=satadata,format=raw,cache=writeback,file={sata_path}",
        "-device",
        "ide-hd,drive=satadata,bus=ide.0",
        # Intel 82574L Gigabit PCIe Ethernet NIC on QEMU SLIRP user-mode LAN
        "-netdev",
        "user,id=hw_net0",
        "-device",
        "e1000e,netdev=hw_net0,mac=52:54:00:11:22:33",
        # Realtek RTL8139 Ethernet NIC on independent QEMU SLIRP user-mode LAN
        "-netdev",
        "user,id=hw_rtl0",
        "-device",
        "rtl8139,netdev=hw_rtl0,mac=52:54:00:44:55:66",
        # USB 3.0 xHCI controller (8 USB2 + 8 USB3 direct root ports) with HID Keyboard, HID Mouse, USB-Ethernet (CDC-ECM), and USB Mass Storage (BOT/SCSI)
        "-device",
        "qemu-xhci,id=xhci0,p2=8,p3=8",
        "-device",
        "usb-kbd,bus=xhci0.0",
        "-device",
        "usb-mouse,bus=xhci0.0",
        "-netdev",
        "user,id=hw_usbnet",
        "-device",
        "usb-net,bus=xhci0.0,netdev=hw_usbnet,mac=52:54:00:77:88:99",
        # Modern VirtIO 1.0 2D GPU scanout device
        "-device",
        "virtio-gpu-pci,disable-legacy=on,disable-modern=off",
        # Modern VirtIO 1.0 Sound PCM device + Intel HDA Audio Controller (deterministic headless audiodev)
        "-audiodev",
        "none,id=snd0",
        "-device",
        "virtio-sound-pci,audiodev=snd0,streams=2,disable-legacy=on,disable-modern=off",
        "-device",
        "intel-hda",
        "-device",
        "hda-duplex,audiodev=snd0",
    ]
    if usb_path is not None:
        args += [
            "-drive",
            f"if=none,id=usbstick,format=raw,readonly=on,file={usb_path}",
            "-device",
            "usb-storage,bus=xhci0.0,drive=usbstick",
        ]
    return args


def inspect_sata_disk(disk, written):
    """Independently verify sector 0 sentinel and 8 data sectors (4 KiB) on the raw AHCI SATA image."""
    disk = Path(disk)
    if written:
        expected = SATA_SENTINEL + b"".join(pattern(sector) for sector in range(8, 16))
    else:
        expected = bytes(512 * len(SATA_SECTORS))
    with disk.open("rb") as source:
        selected = b""
        for sector in SATA_SECTORS:
            source.seek(sector * 512)
            selected += source.read(512)
    if disk.stat().st_size != SATA_SIZE or selected != expected:
        raise RuntimeError("AHCI SATA disk content differs from independent host oracle")
    return selected


def run(image, timeout, run_once):
    from .hardware_evidence import verified
    from .scenarios import records

    image = Path(image).resolve()
    directory = image.parent

    with tempfile.TemporaryDirectory(prefix="rustic-hw-") as temporary:
        disk = Path(temporary) / "sata.raw"
        with disk.open("xb") as output:
            output.truncate(SATA_SIZE)
        inspect_sata_disk(disk, False)
        usb_disk = Path(temporary) / "usb.raw"
        with usb_disk.open("xb") as output:
            output.truncate(USB_DISK_SIZE)
            output.seek(0)
            output.write(USB_SENTINEL)
        arguments = hardware_device_args(disk, usb_disk)
        result = run_once(image, timeout, arguments, directory)
        serial = (directory / "serial.log").read_text(errors="replace")
        if result["outcome"] == "success":
            selected = inspect_sata_disk(disk, True)
            sata_ok = True
        else:
            selected = b""
            sata_ok = False

    host_verified = (
        result["outcome"] == "success"
        and sata_ok
        and verified(serial, records)
    )
    evidence = {
        "sata_logical_bytes": SATA_SIZE,
        "sata_selected_sha256": hashlib.sha256(selected).hexdigest(),
        "host_verified": host_verified,
    }
    (directory / "hardware.json").write_text(json.dumps(evidence, indent=2) + "\n")
    result = {**result, "hardware": evidence}
    if not host_verified:
        result["outcome"] = "unexpected"
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result
