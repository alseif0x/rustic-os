// SPDX-License-Identifier: Apache-2.0
//! Deterministic host-side native `2560x1600` (2x HiDPI) visual verification harness
//! for RusticOS Desktop v6.
//!
//! Renders all 21 canonical views across curated theme packs (`obsidian`, `alabaster`,
//! `tokyo-night`), exercising the exact Ring-3 `CompositorService::new_hidpi`, CSD unified
//! headers, binary `scene_bin` and legacy `cmds` decoders, and automated QA checks.

mod fixtures_apps;
mod fixtures_core;
mod harness;
mod scene_conv;

use std::fs;
use std::path::PathBuf;

use harness::{QaStats, ThemeSpec};

/// Number of canonical PNG views rendered per theme pack.
const CANONICAL_VIEWS_PER_THEME: usize = 21;

fn main() {
    let mut out_dir = PathBuf::from("target/v6-preview");
    let mut themes = vec![
        String::from("obsidian"),
        String::from("alabaster"),
        String::from("tokyo-night"),
    ];
    let mut phys_w = 2560u32;
    let mut phys_h = 1600u32;
    let mut ds = 2u8;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" if i + 1 < args.len() => {
                out_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--themes" if i + 1 < args.len() => {
                themes = args[i + 1]
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                i += 2;
            }
            "--size" if i + 1 < args.len() => {
                if let Some((w, h)) = args[i + 1].split_once('x') {
                    phys_w = w.parse().unwrap_or(2560);
                    phys_h = h.parse().unwrap_or(1600);
                }
                i += 2;
            }
            "--scale" if i + 1 < args.len() => {
                let s: u32 = args[i + 1].parse().unwrap_or(200);
                ds = if s >= 150 { 2 } else { 1 };
                i += 2;
            }
            _ => i += 1,
        }
    }

    fs::create_dir_all(&out_dir).expect("create out_dir");
    let mut qa = QaStats::default();
    let mut rendered_themes = 0usize;

    for tname in &themes {
        let Some(spec) = ThemeSpec::from_name(tname) else {
            eprintln!("skipping unknown theme: {tname}");
            continue;
        };
        let tdir = out_dir.join(tname);
        fs::create_dir_all(&tdir).expect("create theme dir");
        println!(
            "Rendering theme `{}` (accent={}, wallpaper={}) at {}x{} (scale={}x):",
            spec.name, spec.accent_wire, spec.wp_wire, phys_w, phys_h, ds
        );

        let before = qa.pngs_written;
        fixtures_core::render_core_views(&tdir, phys_w, phys_h, ds, spec, &mut qa);
        fixtures_apps::render_app_views(&tdir, phys_w, phys_h, ds, spec, &mut qa);
        let theme_pngs = qa.pngs_written - before;
        assert_eq!(
            theme_pngs, CANONICAL_VIEWS_PER_THEME,
            "theme `{}` expected {} views, rendered {}",
            spec.name, CANONICAL_VIEWS_PER_THEME, theme_pngs
        );
        rendered_themes += 1;
    }

    assert_eq!(
        qa.pngs_written,
        rendered_themes * CANONICAL_VIEWS_PER_THEME,
        "total PNG count mismatch"
    );
    assert!(
        qa.scene_bin_apps_decoded >= rendered_themes * 6,
        "expected >=6 binary scene_bin decodes per theme, got {}",
        qa.scene_bin_apps_decoded
    );
    println!(
        "QA OK: {} PNGs ({} themes x {} views), {} binary scene_bin decodes, {} total windows.",
        qa.pngs_written,
        rendered_themes,
        CANONICAL_VIEWS_PER_THEME,
        qa.scene_bin_apps_decoded,
        qa.total_windows_rendered
    );
}
