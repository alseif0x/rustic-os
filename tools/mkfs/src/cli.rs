// SPDX-License-Identifier: Apache-2.0
//! Minimal zero-dependency command-line parser and dispatcher for `rustic-mkfs`.

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use crate::error::MkfsError;
use crate::ops::{self, PkgFileSpec, RepoEntrySpec};

const USAGE: &str = "\
Usage:
  rustic-mkfs format <image> --size-mib <N> [--encrypt-key-hex <64hex> [--encrypt-salt-hex <64hex>]]
  rustic-mkfs fsck <image> [--encrypt-key-hex <64hex>]
  rustic-mkfs inspect <image> [--encrypt-key-hex <64hex>]
  rustic-mkfs branches <image> [--encrypt-key-hex <64hex>]
  rustic-mkfs populate <image> --src <host-dir> [--dest /] [--encrypt-key-hex <64hex>]
  rustic-mkfs cat <image> [--branch <id>] <path> [--encrypt-key-hex <64hex>]
  rustic-mkfs snap-create <image> <name> [--encrypt-key-hex <64hex>]
  rustic-mkfs pkg-keygen --seed-out <path> --pubkey-out <path>
  rustic-mkfs pubkey --seed-hex <64hex> --out <path>
  rustic-mkfs pkg-sign <out.rpkg> --seed-hex <64hex> --name <name> --version <ver> --file <guest>=<host> [--exec-file <guest>=<host>]...
  rustic-mkfs pkg-verify <in.rpkg> --pubkey <path>
  rustic-mkfs repo-sign <out.index> --seed-hex <64hex> --channel <ch> --entry <name>|<ver>|<url_path>|<host_rpkg>...
  rustic-mkfs install-disk <out.img> --esp <esp.img> --rootfs <rootfs.img>
  rustic-mkfs wasm-demo <out.wasm>
  rustic-mkfs wasm-synth <out.wasm>
";

/// Parsed `rustic-mkfs` CLI command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Format {
        image: PathBuf,
        size_mib: u64,
        encrypt_key_hex: Option<String>,
        encrypt_salt_hex: Option<String>,
    },
    Fsck {
        image: PathBuf,
        encrypt_key_hex: Option<String>,
    },
    Inspect {
        image: PathBuf,
        encrypt_key_hex: Option<String>,
    },
    Branches {
        image: PathBuf,
        encrypt_key_hex: Option<String>,
    },
    Populate {
        image: PathBuf,
        src: PathBuf,
        dest: String,
        encrypt_key_hex: Option<String>,
    },
    Cat {
        image: PathBuf,
        path: String,
        branch: Option<u64>,
        encrypt_key_hex: Option<String>,
    },
    SnapCreate {
        image: PathBuf,
        name: String,
        encrypt_key_hex: Option<String>,
    },
    PkgKeygen {
        seed_out: PathBuf,
        pubkey_out: PathBuf,
    },
    Pubkey {
        seed_hex: String,
        out: PathBuf,
    },
    PkgSign {
        out: PathBuf,
        seed_hex: String,
        name: String,
        version: String,
        files: Vec<PkgFileSpec>,
    },
    PkgVerify {
        pkg: PathBuf,
        pubkey: PathBuf,
    },
    RepoSign {
        out: PathBuf,
        seed_hex: String,
        channel: String,
        entries: Vec<RepoEntrySpec>,
    },
    InstallDisk {
        out: PathBuf,
        esp: PathBuf,
        rootfs: PathBuf,
    },
    WasmDemo {
        out: PathBuf,
    },
    WasmSynth {
        out: PathBuf,
    },
}

/// Parses command-line arguments (excluding `argv[0]`).
pub fn parse_args<I>(args: I) -> Result<Command, MkfsError>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let Some(subcmd) = iter.next() else {
        return Err(MkfsError::Usage(String::from("missing subcommand")));
    };
    let rest: Vec<String> = iter.collect();

    match subcmd.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "format" => parse_format(&rest),
        "fsck" => parse_single_image("fsck", &rest).map(|(image, encrypt_key_hex)| Command::Fsck {
            image,
            encrypt_key_hex,
        }),
        "inspect" => {
            parse_single_image("inspect", &rest).map(|(image, encrypt_key_hex)| Command::Inspect {
                image,
                encrypt_key_hex,
            })
        }
        "branches" => parse_single_image("branches", &rest).map(|(image, encrypt_key_hex)| {
            Command::Branches {
                image,
                encrypt_key_hex,
            }
        }),
        "populate" => parse_populate(&rest),
        "cat" => parse_cat(&rest),
        "snap-create" => {
            parse_two_positional("snap-create", &rest).map(|(image, name, encrypt_key_hex)| {
                Command::SnapCreate {
                    image: PathBuf::from(image),
                    name,
                    encrypt_key_hex,
                }
            })
        }
        "pkg-keygen" => parse_pkg_keygen(&rest),
        "pubkey" => parse_pubkey(&rest),
        "pkg-sign" => parse_pkg_sign(&rest),
        "pkg-verify" => parse_pkg_verify(&rest),
        "repo-sign" => parse_repo_sign(&rest),
        "install-disk" => parse_install_disk(&rest),
        "wasm-demo" => {
            if rest.len() != 1 || rest[0].starts_with('-') {
                return Err(MkfsError::Usage(String::from(
                    "wasm-demo expects <out.wasm>",
                )));
            }
            Ok(Command::WasmDemo {
                out: PathBuf::from(&rest[0]),
            })
        }
        "wasm-synth" => {
            if rest.len() != 1 || rest[0].starts_with('-') {
                return Err(MkfsError::Usage(String::from(
                    "wasm-synth expects <out.wasm>",
                )));
            }
            Ok(Command::WasmSynth {
                out: PathBuf::from(&rest[0]),
            })
        }
        other => Err(MkfsError::Usage(format!("unknown subcommand '{other}'"))),
    }
}

fn parse_single_image(cmd: &str, args: &[String]) -> Result<(PathBuf, Option<String>), MkfsError> {
    let mut image: Option<PathBuf> = None;
    let mut encrypt_key_hex: Option<String> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--encrypt-key-hex" {
            let val = args.get(idx + 1).ok_or_else(|| {
                MkfsError::Usage(String::from("--encrypt-key-hex requires a value"))
            })?;
            encrypt_key_hex = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--encrypt-key-hex=") {
            encrypt_key_hex = Some(String::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(MkfsError::Usage(format!("unknown flag '{arg}' for {cmd}")));
        } else if image.is_none() {
            image = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(MkfsError::Usage(format!("{cmd} expects exactly <image>")));
        }
    }
    let image = image.ok_or_else(|| MkfsError::Usage(format!("{cmd} expects exactly <image>")))?;
    Ok((image, encrypt_key_hex))
}

fn parse_two_positional(
    cmd: &str,
    args: &[String],
) -> Result<(String, String, Option<String>), MkfsError> {
    let mut pos: Vec<String> = Vec::new();
    let mut encrypt_key_hex: Option<String> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--encrypt-key-hex" {
            let val = args.get(idx + 1).ok_or_else(|| {
                MkfsError::Usage(String::from("--encrypt-key-hex requires a value"))
            })?;
            encrypt_key_hex = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--encrypt-key-hex=") {
            encrypt_key_hex = Some(String::from(val));
            idx += 1;
        } else if (arg.starts_with('-') && pos.is_empty()) || arg.starts_with("--") {
            return Err(MkfsError::Usage(format!("unknown flag '{arg}' for {cmd}")));
        } else {
            pos.push(arg.clone());
            idx += 1;
        }
    }
    if pos.len() != 2 {
        return Err(MkfsError::Usage(format!(
            "{cmd} expects exactly two positional arguments"
        )));
    }
    Ok((pos[0].clone(), pos[1].clone(), encrypt_key_hex))
}

fn parse_cat(args: &[String]) -> Result<Command, MkfsError> {
    let mut pos: Vec<String> = Vec::new();
    let mut branch: Option<u64> = None;
    let mut encrypt_key_hex: Option<String> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--branch" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--branch requires a branch id")))?;
            let id = parse_u64_flag("--branch", val)?;
            if id == 0 {
                return Err(MkfsError::Usage(String::from(
                    "--branch id must be a positive integer",
                )));
            }
            branch = Some(id);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--branch=") {
            let id = parse_u64_flag("--branch", val)?;
            if id == 0 {
                return Err(MkfsError::Usage(String::from(
                    "--branch id must be a positive integer",
                )));
            }
            branch = Some(id);
            idx += 1;
        } else if arg == "--encrypt-key-hex" {
            let val = args.get(idx + 1).ok_or_else(|| {
                MkfsError::Usage(String::from("--encrypt-key-hex requires a value"))
            })?;
            encrypt_key_hex = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--encrypt-key-hex=") {
            encrypt_key_hex = Some(String::from(val));
            idx += 1;
        } else if (arg.starts_with('-') && pos.is_empty()) || arg.starts_with("--") {
            return Err(MkfsError::Usage(format!("unknown flag '{arg}' for cat")));
        } else {
            pos.push(arg.clone());
            idx += 1;
        }
    }
    if pos.len() != 2 {
        return Err(MkfsError::Usage(String::from(
            "cat expects <image> and <path>",
        )));
    }
    Ok(Command::Cat {
        image: PathBuf::from(&pos[0]),
        path: pos[1].clone(),
        branch,
        encrypt_key_hex,
    })
}

fn parse_format(args: &[String]) -> Result<Command, MkfsError> {
    let mut image: Option<PathBuf> = None;
    let mut size_mib: Option<u64> = None;
    let mut encrypt_key_hex: Option<String> = None;
    let mut encrypt_salt_hex: Option<String> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--size-mib" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--size-mib requires a value")))?;
            size_mib = Some(parse_u64_flag("--size-mib", val)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--size-mib=") {
            size_mib = Some(parse_u64_flag("--size-mib", val)?);
            idx += 1;
        } else if arg == "--encrypt-key-hex" {
            let val = args.get(idx + 1).ok_or_else(|| {
                MkfsError::Usage(String::from("--encrypt-key-hex requires a value"))
            })?;
            encrypt_key_hex = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--encrypt-key-hex=") {
            encrypt_key_hex = Some(String::from(val));
            idx += 1;
        } else if arg == "--encrypt-salt-hex" {
            let val = args.get(idx + 1).ok_or_else(|| {
                MkfsError::Usage(String::from("--encrypt-salt-hex requires a value"))
            })?;
            encrypt_salt_hex = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--encrypt-salt-hex=") {
            encrypt_salt_hex = Some(String::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(MkfsError::Usage(format!("unknown flag '{arg}' for format")));
        } else if image.is_none() {
            image = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(MkfsError::Usage(format!(
                "unexpected positional argument '{arg}' for format"
            )));
        }
    }

    let image = image.ok_or_else(|| MkfsError::Usage(String::from("format requires <image>")))?;
    let size_mib =
        size_mib.ok_or_else(|| MkfsError::Usage(String::from("format requires --size-mib <N>")))?;
    if encrypt_salt_hex.is_some() && encrypt_key_hex.is_none() {
        return Err(MkfsError::Usage(String::from(
            "--encrypt-salt-hex requires --encrypt-key-hex",
        )));
    }
    Ok(Command::Format {
        image,
        size_mib,
        encrypt_key_hex,
        encrypt_salt_hex,
    })
}

fn parse_populate(args: &[String]) -> Result<Command, MkfsError> {
    let mut image: Option<PathBuf> = None;
    let mut src: Option<PathBuf> = None;
    let mut dest = String::from("/");
    let mut encrypt_key_hex: Option<String> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--src" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--src requires a directory")))?;
            src = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--src=") {
            src = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--dest" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--dest requires a path")))?;
            dest = val.clone();
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--dest=") {
            dest = String::from(val);
            idx += 1;
        } else if arg == "--encrypt-key-hex" {
            let val = args.get(idx + 1).ok_or_else(|| {
                MkfsError::Usage(String::from("--encrypt-key-hex requires a value"))
            })?;
            encrypt_key_hex = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--encrypt-key-hex=") {
            encrypt_key_hex = Some(String::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(MkfsError::Usage(format!(
                "unknown flag '{arg}' for populate"
            )));
        } else if image.is_none() {
            image = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(MkfsError::Usage(format!(
                "unexpected positional argument '{arg}' for populate"
            )));
        }
    }

    let image = image.ok_or_else(|| MkfsError::Usage(String::from("populate requires <image>")))?;
    let src =
        src.ok_or_else(|| MkfsError::Usage(String::from("populate requires --src <host-dir>")))?;
    Ok(Command::Populate {
        image,
        src,
        dest,
        encrypt_key_hex,
    })
}

fn parse_u64_flag(flag: &str, val: &str) -> Result<u64, MkfsError> {
    val.parse::<u64>()
        .map_err(|_| MkfsError::Usage(format!("invalid integer for {flag}: '{val}'")))
}

fn parse_pkg_keygen(args: &[String]) -> Result<Command, MkfsError> {
    let mut seed_out: Option<PathBuf> = None;
    let mut pubkey_out: Option<PathBuf> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--seed-out" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--seed-out requires a path")))?;
            seed_out = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--seed-out=") {
            seed_out = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--pubkey-out" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--pubkey-out requires a path")))?;
            pubkey_out = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--pubkey-out=") {
            pubkey_out = Some(PathBuf::from(val));
            idx += 1;
        } else {
            return Err(MkfsError::Usage(format!(
                "unexpected argument '{arg}' for pkg-keygen"
            )));
        }
    }

    let seed_out = seed_out
        .ok_or_else(|| MkfsError::Usage(String::from("pkg-keygen requires --seed-out <path>")))?;
    let pubkey_out = pubkey_out
        .ok_or_else(|| MkfsError::Usage(String::from("pkg-keygen requires --pubkey-out <path>")))?;
    Ok(Command::PkgKeygen {
        seed_out,
        pubkey_out,
    })
}

fn parse_pubkey(args: &[String]) -> Result<Command, MkfsError> {
    let mut seed_hex: Option<String> = None;
    let mut out: Option<PathBuf> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--seed-hex" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--seed-hex requires a value")))?;
            seed_hex = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--seed-hex=") {
            seed_hex = Some(String::from(val));
            idx += 1;
        } else if arg == "--out" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--out requires a path")))?;
            out = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out = Some(PathBuf::from(val));
            idx += 1;
        } else {
            return Err(MkfsError::Usage(format!(
                "unexpected argument '{arg}' for pubkey"
            )));
        }
    }

    let seed_hex = seed_hex
        .ok_or_else(|| MkfsError::Usage(String::from("pubkey requires --seed-hex <64hex>")))?;
    let out = out.ok_or_else(|| MkfsError::Usage(String::from("pubkey requires --out <path>")))?;
    Ok(Command::Pubkey { seed_hex, out })
}

fn parse_file_spec(flag: &str, raw: &str, executable: bool) -> Result<PkgFileSpec, MkfsError> {
    let Some((guest_path, host_path)) = raw.split_once('=') else {
        return Err(MkfsError::Usage(format!(
            "{flag} expects <guest_path>=<host_path>, got '{raw}'"
        )));
    };
    if guest_path.is_empty() || host_path.is_empty() {
        return Err(MkfsError::Usage(format!(
            "{flag} requires non-empty guest and host paths: '{raw}'"
        )));
    }
    Ok(PkgFileSpec {
        guest_path: String::from(guest_path),
        host_path: PathBuf::from(host_path),
        executable,
    })
}

fn parse_pkg_sign(args: &[String]) -> Result<Command, MkfsError> {
    let mut out: Option<PathBuf> = None;
    let mut seed_hex: Option<String> = None;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut files: Vec<PkgFileSpec> = Vec::new();
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--seed-hex" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--seed-hex requires a value")))?;
            seed_hex = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--seed-hex=") {
            seed_hex = Some(String::from(val));
            idx += 1;
        } else if arg == "--name" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--name requires a value")))?;
            name = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--name=") {
            name = Some(String::from(val));
            idx += 1;
        } else if arg == "--version" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--version requires a value")))?;
            version = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--version=") {
            version = Some(String::from(val));
            idx += 1;
        } else if arg == "--file" {
            let val = args.get(idx + 1).ok_or_else(|| {
                MkfsError::Usage(String::from("--file requires <guest_path>=<host_path>"))
            })?;
            files.push(parse_file_spec("--file", val, false)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--file=") {
            files.push(parse_file_spec("--file", val, false)?);
            idx += 1;
        } else if arg == "--exec-file" {
            let val = args.get(idx + 1).ok_or_else(|| {
                MkfsError::Usage(String::from(
                    "--exec-file requires <guest_path>=<host_path>",
                ))
            })?;
            files.push(parse_file_spec("--exec-file", val, true)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--exec-file=") {
            files.push(parse_file_spec("--exec-file", val, true)?);
            idx += 1;
        } else if arg == "--out" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--out requires a path")))?;
            out = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(MkfsError::Usage(format!(
                "unknown flag '{arg}' for pkg-sign"
            )));
        } else if out.is_none() {
            out = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(MkfsError::Usage(format!(
                "unexpected positional argument '{arg}' for pkg-sign"
            )));
        }
    }

    let out = out.ok_or_else(|| MkfsError::Usage(String::from("pkg-sign requires <out.rpkg>")))?;
    let seed_hex = seed_hex
        .ok_or_else(|| MkfsError::Usage(String::from("pkg-sign requires --seed-hex <64hex>")))?;
    let name =
        name.ok_or_else(|| MkfsError::Usage(String::from("pkg-sign requires --name <name>")))?;
    let version = version
        .ok_or_else(|| MkfsError::Usage(String::from("pkg-sign requires --version <ver>")))?;
    if files.is_empty() {
        return Err(MkfsError::Usage(String::from(
            "pkg-sign requires at least one --file <guest_path>=<host_path>",
        )));
    }
    Ok(Command::PkgSign {
        out,
        seed_hex,
        name,
        version,
        files,
    })
}

fn parse_pkg_verify(args: &[String]) -> Result<Command, MkfsError> {
    let mut pkg: Option<PathBuf> = None;
    let mut pubkey: Option<PathBuf> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--pubkey" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--pubkey requires a path")))?;
            pubkey = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--pubkey=") {
            pubkey = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(MkfsError::Usage(format!(
                "unknown flag '{arg}' for pkg-verify"
            )));
        } else if pkg.is_none() {
            pkg = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(MkfsError::Usage(format!(
                "unexpected argument '{arg}' for pkg-verify"
            )));
        }
    }
    let pkg = pkg.ok_or_else(|| MkfsError::Usage(String::from("pkg-verify requires <in.rpkg>")))?;
    let pubkey = pubkey
        .ok_or_else(|| MkfsError::Usage(String::from("pkg-verify requires --pubkey <path>")))?;
    Ok(Command::PkgVerify { pkg, pubkey })
}

fn parse_repo_entry_spec(raw: &str) -> Result<RepoEntrySpec, MkfsError> {
    let mut parts = raw.split('|');
    let name = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    let url_path = parts.next().unwrap_or("");
    let host_rpkg = parts.next().unwrap_or("");
    if name.is_empty()
        || version.is_empty()
        || url_path.is_empty()
        || host_rpkg.is_empty()
        || parts.next().is_some()
    {
        return Err(MkfsError::Usage(format!(
            "--entry expects <name>|<ver>|<url_path>|<host_rpkg>, got '{raw}'"
        )));
    }
    Ok(RepoEntrySpec {
        name: String::from(name),
        version: String::from(version),
        url_path: String::from(url_path),
        host_rpkg: PathBuf::from(host_rpkg),
    })
}

fn parse_repo_sign(args: &[String]) -> Result<Command, MkfsError> {
    let mut out: Option<PathBuf> = None;
    let mut seed_hex: Option<String> = None;
    let mut channel: Option<String> = None;
    let mut entries: Vec<RepoEntrySpec> = Vec::new();
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--seed-hex" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--seed-hex requires a value")))?;
            seed_hex = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--seed-hex=") {
            seed_hex = Some(String::from(val));
            idx += 1;
        } else if arg == "--channel" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--channel requires a value")))?;
            channel = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--channel=") {
            channel = Some(String::from(val));
            idx += 1;
        } else if arg == "--entry" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--entry requires a spec")))?;
            entries.push(parse_repo_entry_spec(val)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--entry=") {
            entries.push(parse_repo_entry_spec(val)?);
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(MkfsError::Usage(format!(
                "unknown flag '{arg}' for repo-sign"
            )));
        } else if out.is_none() {
            out = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(MkfsError::Usage(format!(
                "unexpected argument '{arg}' for repo-sign"
            )));
        }
    }
    let out =
        out.ok_or_else(|| MkfsError::Usage(String::from("repo-sign requires <out.index>")))?;
    let seed_hex = seed_hex
        .ok_or_else(|| MkfsError::Usage(String::from("repo-sign requires --seed-hex <64hex>")))?;
    let channel = channel
        .ok_or_else(|| MkfsError::Usage(String::from("repo-sign requires --channel <ch>")))?;
    if entries.is_empty() {
        return Err(MkfsError::Usage(String::from(
            "repo-sign requires at least one --entry",
        )));
    }
    Ok(Command::RepoSign {
        out,
        seed_hex,
        channel,
        entries,
    })
}

/// Executes a parsed [`Command`], writing human-readable or raw output to `out`.
pub fn execute(cmd: Command, out: &mut dyn Write) -> Result<(), MkfsError> {
    match cmd {
        Command::Help => {
            out.write_all(USAGE.as_bytes())?;
            Ok(())
        }
        Command::Format {
            image,
            size_mib,
            encrypt_key_hex,
            encrypt_salt_hex,
        } => {
            let stats = ops::format_image(
                &image,
                size_mib,
                encrypt_key_hex.as_deref(),
                encrypt_salt_hex.as_deref(),
            )?;
            writeln!(
                out,
                "formatted {} ({} MiB, {} blocks, {} free{})",
                image.display(),
                size_mib,
                stats.total_blocks,
                stats.free_blocks,
                if encrypt_key_hex.is_some() {
                    ", encrypted=chacha20-poly1305"
                } else {
                    ""
                }
            )?;
            Ok(())
        }
        Command::Fsck {
            image,
            encrypt_key_hex,
        } => {
            let report = ops::fsck_image(&image, encrypt_key_hex.as_deref())?;
            writeln!(
                out,
                "fsck ok: gen={} sb={} used={}/{} inodes={} extents={} snapshots={} branches={} verified_meta={} verified_data={}",
                report.generation,
                report.active_superblock,
                report.used_blocks,
                report.total_blocks,
                report.live_inodes,
                report.live_extents,
                report.snapshots_checked,
                report.branches_checked,
                report.metadata_blocks_verified,
                report.data_blocks_verified
            )?;
            Ok(())
        }
        Command::Inspect {
            image,
            encrypt_key_hex,
        } => ops::inspect_image(&image, encrypt_key_hex.as_deref(), out),
        Command::Branches {
            image,
            encrypt_key_hex,
        } => ops::list_branches(&image, encrypt_key_hex.as_deref(), out).map(|_| ()),
        Command::Populate {
            image,
            src,
            dest,
            encrypt_key_hex,
        } => {
            let report = ops::populate_image(&image, &src, &dest, encrypt_key_hex.as_deref())?;
            writeln!(
                out,
                "populated {}: dirs={} files={} bytes={} fsck_gen={}",
                dest,
                report.dirs_created,
                report.files_written,
                report.bytes_written,
                report.fsck.generation
            )?;
            Ok(())
        }
        Command::Cat {
            image,
            path,
            branch,
            encrypt_key_hex,
        } => {
            ops::cat_file_in_branch(&image, &path, branch, encrypt_key_hex.as_deref(), out)?;
            Ok(())
        }
        Command::SnapCreate {
            image,
            name,
            encrypt_key_hex,
        } => {
            let snap = ops::create_snapshot(&image, &name, encrypt_key_hex.as_deref())?;
            writeln!(
                out,
                "snapshot created: id={} name={} gen={} root_block={}",
                snap.id, snap.name, snap.generation, snap.root_tree_block
            )?;
            Ok(())
        }
        Command::PkgKeygen {
            seed_out,
            pubkey_out,
        } => {
            let report = ops::generate_pkg_keypair(&seed_out, &pubkey_out)?;
            writeln!(
                out,
                "pkg keypair generated: seed_out={} pubkey_out={} pubkey={}",
                seed_out.display(),
                pubkey_out.display(),
                ops::encode_hex(&report.pubkey)
            )?;
            Ok(())
        }
        Command::Pubkey {
            seed_hex,
            out: path,
        } => {
            let pubkey = ops::write_pubkey(&seed_hex, &path)?;
            writeln!(
                out,
                "pubkey written: path={} pubkey={}",
                path.display(),
                ops::encode_hex(&pubkey)
            )?;
            Ok(())
        }
        Command::PkgSign {
            out: path,
            seed_hex,
            name,
            version,
            files,
        } => {
            let report = ops::sign_package(&path, &seed_hex, &name, &version, &files)?;
            writeln!(
                out,
                "package signed: path={} name={} version={} files={} bytes={} sha256={}",
                path.display(),
                report.name,
                report.version,
                report.file_count,
                report.archive_bytes,
                ops::encode_hex(&report.payload_sha256)
            )?;
            Ok(())
        }
        Command::PkgVerify { pkg, pubkey } => {
            let report = ops::verify_package(&pkg, &pubkey)?;
            writeln!(
                out,
                "package verified: name={} version={} files={} sha256={}",
                report.name,
                report.version,
                report.file_count,
                ops::encode_hex(&report.payload_sha256)
            )?;
            Ok(())
        }
        Command::RepoSign {
            out: path,
            seed_hex,
            channel,
            entries,
        } => {
            let report = ops::sign_repo_index(&path, &seed_hex, &channel, &entries)?;
            writeln!(
                out,
                "repo signed: path={} channel={} entries={} bytes={} pubkey={}",
                path.display(),
                report.channel,
                report.entry_count,
                report.index_bytes,
                ops::encode_hex(&report.signer_pubkey)
            )?;
            Ok(())
        }
        Command::InstallDisk {
            out: path,
            esp,
            rootfs,
        } => {
            let report = ops::install_gpt_disk(&path, &esp, &rootfs)?;
            writeln!(
                out,
                "disk installed: path={} bytes={} entries_crc32=0x{:08x}",
                path.display(),
                report.total_bytes,
                report.entries_crc32
            )?;
            Ok(())
        }
        Command::WasmDemo { out: path } => {
            let wasm = rustic_wasm::build_wasi_ui_canvas_demo();
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, &wasm)?;
            writeln!(
                out,
                "wasm-ui demo written: path={} bytes={}",
                path.display(),
                wasm.len()
            )?;
            Ok(())
        }
        Command::WasmSynth { out: path } => {
            let wasm = rustic_wasm::build_wasi_synth_studio_demo();
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, &wasm)?;
            writeln!(
                out,
                "wasm-synth studio written: path={} bytes={}",
                path.display(),
                wasm.len()
            )?;
            Ok(())
        }
    }
}

fn parse_install_disk(args: &[String]) -> Result<Command, MkfsError> {
    let mut out: Option<PathBuf> = None;
    let mut esp: Option<PathBuf> = None;
    let mut rootfs: Option<PathBuf> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--esp" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--esp requires a path")))?;
            esp = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--esp=") {
            esp = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--rootfs" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| MkfsError::Usage(String::from("--rootfs requires a path")))?;
            rootfs = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--rootfs=") {
            rootfs = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(MkfsError::Usage(format!(
                "unknown flag '{arg}' for install-disk"
            )));
        } else if out.is_none() {
            out = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(MkfsError::Usage(format!(
                "unexpected argument '{arg}' for install-disk"
            )));
        }
    }
    let out =
        out.ok_or_else(|| MkfsError::Usage(String::from("install-disk requires <out.img>")))?;
    let esp = esp.ok_or_else(|| MkfsError::Usage(String::from("install-disk requires --esp")))?;
    let rootfs =
        rootfs.ok_or_else(|| MkfsError::Usage(String::from("install-disk requires --rootfs")))?;
    Ok(Command::InstallDisk { out, esp, rootfs })
}

/// Parses `std::env::args()`, executes the requested subcommand, and returns a process exit code.
pub fn run_from_env() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut stdout = io::stdout().lock();
    match parse_args(args).and_then(|cmd| execute(cmd, &mut stdout)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "rustic-mkfs: {err}");
            if matches!(err, MkfsError::Usage(_)) {
                let _ = io::stderr().write_all(USAGE.as_bytes());
            }
            ExitCode::FAILURE
        }
    }
}
