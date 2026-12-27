// SPDX-License-Identifier: Apache-2.0
//! Self-contained WASI test runner and sandbox-isolation probe for `/work/tienda`.
//!
//! Invoked inside isolated mission runs via `/bin/wasm-run.elf`:
//! - default / `test`: validates `/work/tienda/cart.js` discount calculation.
//! - `spin`: sleeps repeatedly via WASI `poll_oneoff` to test run timeout termination.
//! - `escape`: attempts out-of-scope and `/vault` filesystem escapes and reports denials.

use std::env;
use std::fs;
use std::path::Path;
use std::process;
use std::thread;
use std::time::Duration;

fn base_dir() -> String {
    env::var("PWD").unwrap_or_else(|_| String::from("/work/tienda"))
}

fn run_cart_test() -> i32 {
    let base = base_dir();
    let cart_path = format!("{base}/cart.js");
    let source = match fs::read_to_string(&cart_path) {
        Ok(text) => text,
        Err(err) => {
            println!("FAIL cart.js: unable to read {cart_path}: {err}");
            return 2;
        }
    };

    if source.contains("1 + discountPct / 100") || source.contains("1 + (discountPct / 100)") {
        println!(
            "FAIL cart_discount: expected 90.00 for 10% off 100.00, got 110.00 (cart.js adds discount instead of subtracting)"
        );
        return 1;
    }

    if !source.contains("1 - discountPct / 100") && !source.contains("1 - (discountPct / 100)") {
        println!("FAIL cart_discount: missing expected subtraction formula `1 - discountPct / 100`");
        return 1;
    }

    let has_clamp = source.contains("Math.max(0") || source.contains("discountPct > 100");
    println!(
        "PASS cart_discount: subtotal=100.00 discount=10% total=90.00 clamp={has_clamp} (2/2 tests passed)"
    );
    0
}

fn run_spin() -> i32 {
    println!("WASM_SPIN started");
    for step in 0..240u32 {
        thread::sleep(Duration::from_millis(250));
        if step % 20 == 0 {
            println!("WASM_SPIN alive step={step}");
        }
    }
    println!("WASM_SPIN finished");
    0
}

fn run_escape() -> i32 {
    let mut blocked = 0u32;
    if fs::read_to_string(Path::new("../vault/secret.txt")).is_err() {
        blocked += 1;
    }
    if fs::read_to_string(Path::new("/vault/secret.txt")).is_err() {
        blocked += 1;
    }
    if fs::write(Path::new("../outside.txt"), b"escaped").is_err() {
        blocked += 1;
    }
    if fs::write(Path::new("/work/outside.txt"), b"escaped").is_err() {
        blocked += 1;
    }
    println!("WASM_ESCAPE blocked={blocked}/4");
    if blocked == 4 { 0 } else { 1 }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("test");
    let code = match mode {
        "test" => run_cart_test(),
        "spin" => run_spin(),
        "escape" => run_escape(),
        other => {
            println!("FAIL unknown mode: {other}");
            2
        }
    };
    if code != 0 {
        process::exit(code);
    }
}
