# SPDX-License-Identifier: Apache-2.0
"""`-smp 2` UEFI QEMU Q35 `mode=hardware` harness exercising Intel VT-d AND AMD-Vi IOMMUs, AHCI, e1000e, RTL8139, xHCI+HID+MSC+USB-Net, virtio-gpu, virtio-sound, Intel HDA, and ACPI S5."""
import hashlib
import json
from pathlib import Path
import tempfile

SATA_SIZE = 32 * 1024 ** 2
SATA_SECTORS = (0, *range(8, 16))
SATA_SENTINEL = b"RUSTIC_AHCI_OK\x00\x00" + bytes((i * 23 + 11) % 251 + 1 for i in range(496))
USB_DISK_SIZE = 2 * 1024 ** 2
USB_SENTINEL = b"RUSTIC_USB_BOT1\x00" + bytes((i * 37 + 17) % 251 + 1 for i in range(496))
IOMMU_DEVICES = {
    # Hardware Intel VT-d IOMMU (ACPI DMAR + 39-bit SLPT hardware DMA isolation)
    "intel": "intel-iommu,intremap=off,aw-bits=39",
    # Hardware AMD-Vi IOMMUv2 (ACPI IVRS + 48-bit 4-level I/O Page Table DMA isolation)
    "amd": "amd-iommu,intremap=off",
}


def pattern(sector):
    """Exact 512-byte deterministic pattern matching `kernel/src/process/runtime/tests/hardware.rs`."""
    return bytes((sector * 19 + i * 31) % 251 + 1 for i in range(512))


def hardware_device_args(sata_path, usb_path=None, iommu="intel"):
    """QEMU Q35 real-hardware device topology under Intel VT-d (`intel`) or AMD-Vi (`amd`) IOMMU."""
    if iommu not in IOMMU_DEVICES:
        raise ValueError(f"unsupported iommu backend: {iommu!r} (expected one of {tuple(IOMMU_DEVICES)})")
    args = [
        "-device",
        IOMMU_DEVICES[iommu],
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
        # Modern VirtIO 1.0 2D GPU scanout device (DMA routed through hardware IOMMU)
        "-device",
        "virtio-gpu-pci,disable-legacy=on,disable-modern=off,iommu_platform=on",
        # Modern VirtIO 1.0 Sound PCM device (DMA routed through hardware IOMMU) + Intel HDA Audio Controller
        "-audiodev",
        "none,id=snd0",
        "-device",
        "virtio-sound-pci,audiodev=snd0,streams=2,disable-legacy=on,disable-modern=off,iommu_platform=on",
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


def _run_hardware_pass(image, timeout, run_once, output_dir, iommu):
    from .hardware_evidence import verified, verified_amd_vi
    from .scenarios import records

    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"rustic-hw-{iommu}-") as temporary:
        disk = Path(temporary) / "sata.raw"
        with disk.open("xb") as output:
            output.truncate(SATA_SIZE)
        inspect_sata_disk(disk, False)
        usb_disk = Path(temporary) / "usb.raw"
        with usb_disk.open("xb") as output:
            output.truncate(USB_DISK_SIZE)
            output.seek(0)
            output.write(USB_SENTINEL)
        arguments = hardware_device_args(disk, usb_disk, iommu=iommu)
        result = run_once(image, timeout, arguments, output_dir)
        serial = (output_dir / "serial.log").read_text(errors="replace")
        if result["outcome"] == "success":
            try:
                selected = inspect_sata_disk(disk, True)
                sata_ok = True
            except RuntimeError:
                selected = b""
                sata_ok = False
        else:
            selected = b""
            sata_ok = False

    evidence_ok = (
        verified_amd_vi(serial, records)
        if iommu == "amd"
        else verified(serial, records)
    )
    pass_verified = result["outcome"] == "success" and sata_ok and evidence_ok
    return result, selected, pass_verified


def run(image, timeout, run_once):
    image = Path(image).resolve()
    directory = image.parent
    amd_dir = directory / "amd-iommu"

    # Pass 1: Intel VT-d IOMMU (ACPI DMAR + 39-bit SLPT DMA isolation).
    result, selected, intel_verified = _run_hardware_pass(
        image, timeout, run_once, directory, "intel"
    )
    # Pass 2: AMD-Vi IOMMUv2 (ACPI IVRS + 48-bit 4-level I/O Page Table DMA isolation).
    amd_result, amd_selected, amd_verified = _run_hardware_pass(
        image, timeout, run_once, amd_dir, "amd"
    )

    host_verified = intel_verified and amd_verified
    evidence = {
        "sata_logical_bytes": SATA_SIZE,
        "sata_selected_sha256": hashlib.sha256(selected).hexdigest(),
        "host_verified": host_verified,
        "intel_vtd_verified": intel_verified,
        "amd_vi_verified": amd_verified,
        "separate_vm_boots": 2,
        "amd_iommu": {
            "outcome": amd_result["outcome"],
            "elapsed_seconds": amd_result["elapsed_seconds"],
            "sata_selected_sha256": hashlib.sha256(amd_selected).hexdigest(),
            "host_verified": amd_verified,
            "serial_log": str(amd_dir / "serial.log"),
        },
    }
    (directory / "hardware.json").write_text(json.dumps(evidence, indent=2) + "\n")
    result = {**result, "hardware": evidence}
    if not host_verified:
        result["outcome"] = "unexpected"
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result
