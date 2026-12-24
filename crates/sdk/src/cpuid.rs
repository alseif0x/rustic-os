// SPDX-License-Identifier: Apache-2.0
//! Safe `#![no_std]` Ring-3 x86_64 `CPUID` hardware identity & ISA feature probe.

use alloc::string::String;
use alloc::vec::Vec;

/// Decoded processor vendor, brand string, stepping metadata, and ISA feature summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuIdentity {
    pub vendor: String,
    pub brand: String,
    pub family: u8,
    pub model: u8,
    pub stepping: u8,
    pub features: String,
}

impl CpuIdentity {
    /// Returns a concise single-line summary suitable for diagnostics and telemetry UIs.
    pub fn summary_line(&self) -> String {
        let mut out = if self.brand.is_empty() {
            self.vendor.clone()
        } else {
            self.brand.clone()
        };
        if !self.features.is_empty() {
            out.push_str(" [");
            out.push_str(&self.features);
            out.push(']');
        }
        out
    }
}

/// Decodes a 12-byte CPUID vendor triple (`EBX, EDX, ECX`) into a clean ASCII string.
pub fn decode_vendor_words(ebx: u32, edx: u32, ecx: u32) -> String {
    let mut raw = [0u8; 12];
    raw[0..4].copy_from_slice(&ebx.to_le_bytes());
    raw[4..8].copy_from_slice(&edx.to_le_bytes());
    raw[8..12].copy_from_slice(&ecx.to_le_bytes());
    clean_cpuid_ascii(&raw)
}

/// Decodes a 48-byte extended CPUID brand string (`0x8000_0002..=0x8000_0004`).
pub fn decode_brand_words(words: &[u32; 12]) -> String {
    let mut raw = [0u8; 48];
    for (idx, w) in words.iter().enumerate() {
        raw[idx * 4..idx * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    clean_cpuid_ascii(&raw)
}

fn clean_cpuid_ascii(raw: &[u8]) -> String {
    let mut out = String::new();
    let mut prev_space = true;
    for &b in raw {
        if b == 0 {
            break;
        }
        let ch = if (0x20..=0x7e).contains(&b) {
            b as char
        } else {
            ' '
        };
        if ch == ' ' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Probes the live x86_64 processor identity using the unprivileged `CPUID` instruction.
#[cfg(target_arch = "x86_64")]
pub fn detect() -> CpuIdentity {
    use core::arch::x86_64::__cpuid;

    let leaf0 = __cpuid(0);
    let vendor = decode_vendor_words(leaf0.ebx, leaf0.edx, leaf0.ecx);

    let mut family = 0u8;
    let mut model = 0u8;
    let mut stepping = 0u8;
    let mut flags: Vec<&'static str> = Vec::new();

    if leaf0.eax >= 1 {
        let leaf1 = __cpuid(1);
        stepping = (leaf1.eax & 0x0f) as u8;
        let base_model = ((leaf1.eax >> 4) & 0x0f) as u8;
        let base_family = ((leaf1.eax >> 8) & 0x0f) as u8;
        let ext_model = ((leaf1.eax >> 16) & 0x0f) as u8;
        let ext_family = ((leaf1.eax >> 20) & 0xff) as u8;
        family = if base_family == 0x0f {
            base_family.saturating_add(ext_family)
        } else {
            base_family
        };
        model = if base_family == 0x06 || base_family == 0x0f {
            (ext_model << 4) | base_model
        } else {
            base_model
        };

        if (leaf1.edx & (1 << 26)) != 0 {
            flags.push("SSE2");
        }
        if (leaf1.ecx & (1 << 20)) != 0 {
            flags.push("SSE4.2");
        }
        if (leaf1.ecx & (1 << 28)) != 0 {
            flags.push("AVX");
        }
        if (leaf1.ecx & (1 << 25)) != 0 {
            flags.push("AES");
        }
        if (leaf1.ecx & (1 << 30)) != 0 {
            flags.push("RDRAND");
        }
        if (leaf1.ecx & (1 << 21)) != 0 {
            flags.push("x2APIC");
        }
        if (leaf1.ecx & (1 << 31)) != 0 {
            flags.push("VM");
        }
    }

    let ext0 = __cpuid(0x8000_0000);
    if ext0.eax >= 0x8000_0001 && (__cpuid(0x8000_0001).edx & (1 << 20)) != 0 {
        flags.push("NX");
    }

    let brand = if ext0.eax >= 0x8000_0004 {
        let l2 = __cpuid(0x8000_0002);
        let l3 = __cpuid(0x8000_0003);
        let l4 = __cpuid(0x8000_0004);
        decode_brand_words(&[
            l2.eax, l2.ebx, l2.ecx, l2.edx, l3.eax, l3.ebx, l3.ecx, l3.edx, l4.eax, l4.ebx, l4.ecx,
            l4.edx,
        ])
    } else {
        vendor.clone()
    };

    let features = flags.join(" ");
    CpuIdentity {
        vendor,
        brand,
        family,
        model,
        stepping,
        features,
    }
}

/// Fallback processor identity probe for non-x86_64 host targets.
#[cfg(not(target_arch = "x86_64"))]
pub fn detect() -> CpuIdentity {
    CpuIdentity {
        vendor: String::from("generic"),
        brand: String::from("Generic CPU"),
        family: 0,
        model: 0,
        stepping: 0,
        features: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuid_decoders_and_live_probe_succeed() {
        let vendor = decode_vendor_words(0x756e_6547, 0x4965_6e69, 0x6c65_746e);
        assert_eq!(vendor, "GenuineIntel");

        let mut brand_bytes = [0u8; 48];
        let sample = b"  QEMU  Virtual CPU   version 2.5+";
        brand_bytes[..sample.len()].copy_from_slice(sample);
        let mut words = [0u32; 12];
        for i in 0..12 {
            words[i] = u32::from_le_bytes([
                brand_bytes[i * 4],
                brand_bytes[i * 4 + 1],
                brand_bytes[i * 4 + 2],
                brand_bytes[i * 4 + 3],
            ]);
        }
        assert_eq!(decode_brand_words(&words), "QEMU Virtual CPU version 2.5+");

        let id = detect();
        assert!(!id.vendor.is_empty());
        assert!(!id.brand.is_empty());
        assert!(id.summary_line().contains(&id.brand));
    }
}
