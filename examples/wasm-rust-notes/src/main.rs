// SPDX-License-Identifier: Apache-2.0
//! Real third-party-style standard Rust (`std`) application compiled verbatim with
//! `cargo build --target wasm32-wasip1 --release` and executed unmodified on
//! RusticOS `/bin/wasm-run.elf`.

use std::collections::HashMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::hint::black_box;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn main() {
    let args: Vec<String> = env::args().collect();
    let env_map: HashMap<String, String> = env::vars().collect();

    let base = env_map
        .get("PWD")
        .cloned()
        .unwrap_or_else(|| String::from("/work"));
    let user = env_map
        .get("USER")
        .map(String::as_str)
        .unwrap_or("anonymous");
    let mode = env_map.get("MODE").map(String::as_str).unwrap_or("default");

    let t0 = Instant::now();
    let epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Exercise WebAssembly 1.0 floating-point unary ops (sqrt, floor, ceil, trunc, nearest)
    // and i64 truncating conversions using `black_box` to prevent constant folding.
    let val = black_box(19.36_f64);
    let root = val.sqrt(); // 4.4
    let sum = (root.floor() as i64) * 100
        + (root.ceil() as i64) * 10
        + (black_box(2.5_f64).round_ties_even() as i64); // 400 + 50 + 2 = 452
    let f32_check = black_box(9.0_f32).sqrt().trunc() as i32; // 3

    // Exercise full WASI Preview 1 filesystem lifecycle via standard `std::fs`.
    let tmp_dir = format!("{base}/m54_tmp");
    let draft_path = format!("{tmp_dir}/draft.txt");
    let final_path = format!("{tmp_dir}/final.txt");
    let report_path = format!("{base}/rust-wasi-report.txt");

    // Clean up any leftover temp directory if present.
    let _ = fs::remove_file(&draft_path);
    let _ = fs::remove_file(&final_path);
    let _ = fs::remove_dir(&tmp_dir);

    fs::create_dir(&tmp_dir).expect("create_dir m54_tmp");
    fs::write(&draft_path, b"alpha\n").expect("write draft.txt");

    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&draft_path)
            .expect("open append draft.txt");
        f.write_all(b"beta\n").expect("append draft.txt");
    }

    fs::rename(&draft_path, &final_path).expect("rename draft -> final");

    let meta = fs::metadata(&final_path).expect("metadata final.txt");
    assert_eq!(meta.len(), 11, "unexpected final.txt size");

    let mut content = String::new();
    {
        let mut f = OpenOptions::new()
            .read(true)
            .open(&final_path)
            .expect("open read final.txt");
        let pos = f.seek(SeekFrom::Start(6)).expect("seek final.txt");
        assert_eq!(pos, 6);
        f.read_to_string(&mut content).expect("read final.txt");
    }
    assert_eq!(content, "beta\n");

    let mut dir_entries: Vec<String> = Vec::new();
    for entry in fs::read_dir(&tmp_dir).expect("read_dir m54_tmp") {
        let entry = entry.expect("dir entry");
        dir_entries.push(entry.file_name().to_string_lossy().into_owned());
    }
    dir_entries.sort();
    assert_eq!(dir_entries, vec![String::from("final.txt")]);

    // Verify capability confinement rejects out-of-scope and traversal reads.
    let escape_blocked = u8::from(
        fs::read_to_string(Path::new("../etc/passwd")).is_err()
            && fs::read_to_string(Path::new("/etc/passwd")).is_err(),
    );
    assert_eq!(escape_blocked, 1, "sandbox escape must be denied");

    fs::remove_file(&final_path).expect("remove_file final.txt");
    fs::remove_dir(&tmp_dir).expect("remove_dir m54_tmp");

    let elapsed_ns = t0.elapsed().as_nanos();
    let tag = args.get(1).map(String::as_str).unwrap_or("none");
    let summary = format!(
        "RUST_WASIP1_OK argc={} tag={} user={} mode={} math={} f32={} entries={} escape_blocked={} epoch={} elapsed_ns={}\n",
        args.len(),
        tag,
        user,
        mode,
        sum,
        f32_check,
        dir_entries.join(","),
        escape_blocked,
        epoch_secs,
        elapsed_ns,
    );

    fs::write(&report_path, summary.as_bytes()).expect("write rust-wasi-report.txt");
    print!("{summary}");
}
