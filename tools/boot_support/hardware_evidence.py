# SPDX-License-Identifier: Apache-2.0
"""Evidence contract for bare-metal hardware drivers (`mode=hardware`, Intel VT-d & AMD-Vi)."""


def verified(serial, records):
    if any(marker in serial for marker in ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION")):
        return False
    try:
        hw_records = records(serial, "RUSTIC HARDWARE ")
        if len(hw_records) != 1:
            return False
        values = {key: int(value) for key, value in hw_records[0].items()}
        return (
            values.get("verified") == 1
            and values.get("acpi_pm1a", 0) > 0
            and values.get("acpi_s5") == 1
            and values.get("iommu_units", 0) >= 1
            and values.get("iommu_te") == 1
            and values.get("iommu_flushes", 0) >= 1
            and values.get("ahci_sectors", 0) >= 1024
            and values.get("e1000e_dhcp") == 1
            and values.get("rtl_dhcp") == 1
            and values.get("xhci_kbds", 0) >= 1
            and values.get("xhci_ptrs", 0) >= 1
            and values.get("xhci_usb_sectors", 0) >= 2048
            and values.get("xhci_usb_nets", 0) >= 1
            and values.get("gpu_w", 0) >= 64
            and values.get("gpu_h", 0) >= 64
            and values.get("gpu_flushes", 0) >= 1
            and values.get("snd_streams", 0) >= 1
            and values.get("snd_tones", 0) >= 1
            and values.get("hda_codecs", 0) >= 1
            and values.get("hda_streams", 0) >= 1
            and values.get("hda_tones", 0) >= 1
            and values.get("reclaimed") == 1
            and values["free_before"] == values["free_after"] > 0
        )
    except (KeyError, ValueError):
        return False


def verified_amd_vi(serial, records):
    """Require live ACPI IVRS / AMD-Vi (IOMMUv2) hardware DMA translation plus full hardware suite."""
    if not verified(serial, records):
        return False
    try:
        amd_records = records(serial, "RUSTIC AMD_VI ")
        if len(amd_records) != 1:
            return False
        values = {key: int(value) for key, value in amd_records[0].items()}
        return (
            values.get("ivrs", 0) >= 1
            and values.get("units", 0) >= 1
            and values.get("active_units", 0) >= 1
            and values.get("enabled") == 1
            and values.get("levels") == 4
            and values.get("devtab_pages", 0) >= 4
            and values.get("flushes", 0) >= 1
        )
    except (KeyError, ValueError):
        return False
