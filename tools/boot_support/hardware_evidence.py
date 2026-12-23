# SPDX-License-Identifier: Apache-2.0
"""Evidence contract for M11 bare-metal hardware drivers (`mode=hardware`)."""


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
