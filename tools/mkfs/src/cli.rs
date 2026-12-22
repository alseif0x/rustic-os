// SPDX-License-Identifier: Apache-2.0
//! Minimal zero-dependency command-line parser and dispatcher for `rustic-mkfs`.

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use crate::error::MkfsError;
use crate::ops;

const USAGE: &str = "\
Usage:
  rustic-mkfs format <image> --size-mib <N>
  rustic-mkfs fsck <image>
  rustic-mkfs inspect <image>
  rustic-mkfs populate <image> --src <host-dir> [--dest /]
  rustic-mkfs cat <image> <path>
  rustic-mkfs snap-create <image> <name>
";

/// Parsed `rustic-mkfs` CLI command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Format {
        image: PathBuf,
        size_mib: u64,
    },
    Fsck {
        image: PathBuf,
    },
    Inspect {
        image: PathBuf,
    },
    Populate {
        image: PathBuf,
        src: PathBuf,
        dest: String,
    },
    Cat {
        image: PathBuf,
        path: String,
    },
    SnapCreate {
        image: PathBuf,
        name: String,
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
        "fsck" => parse_single_image("fsck", &rest).map(|image| Command::Fsck { image }),
        "inspect" => parse_single_image("inspect", &rest).map(|image| Command::Inspect { image }),
        "populate" => parse_populate(&rest),
        "cat" => parse_two_positional("cat", &rest).map(|(image, path)| Command::Cat {
            image: PathBuf::from(image),
            path,
        }),
        "snap-create" => {
            parse_two_positional("snap-create", &rest).map(|(image, name)| Command::SnapCreate {
                image: PathBuf::from(image),
                name,
            })
        }
        other => Err(MkfsError::Usage(format!("unknown subcommand '{other}'"))),
    }
}

fn parse_single_image(cmd: &str, args: &[String]) -> Result<PathBuf, MkfsError> {
    if args.len() != 1 || args[0].starts_with('-') {
        return Err(MkfsError::Usage(format!("{cmd} expects exactly <image>")));
    }
    Ok(PathBuf::from(&args[0]))
}

fn parse_two_positional(cmd: &str, args: &[String]) -> Result<(String, String), MkfsError> {
    if args.len() != 2 || args[0].starts_with('-') {
        return Err(MkfsError::Usage(format!(
            "{cmd} expects exactly two positional arguments"
        )));
    }
    Ok((args[0].clone(), args[1].clone()))
}

fn parse_format(args: &[String]) -> Result<Command, MkfsError> {
    let mut image: Option<PathBuf> = None;
    let mut size_mib: Option<u64> = None;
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
    Ok(Command::Format { image, size_mib })
}

fn parse_populate(args: &[String]) -> Result<Command, MkfsError> {
    let mut image: Option<PathBuf> = None;
    let mut src: Option<PathBuf> = None;
    let mut dest = String::from("/");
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
    Ok(Command::Populate { image, src, dest })
}

fn parse_u64_flag(flag: &str, val: &str) -> Result<u64, MkfsError> {
    val.parse::<u64>()
        .map_err(|_| MkfsError::Usage(format!("invalid integer for {flag}: '{val}'")))
}

/// Executes a parsed [`Command`], writing human-readable or raw output to `out`.
pub fn execute(cmd: Command, out: &mut dyn Write) -> Result<(), MkfsError> {
    match cmd {
        Command::Help => {
            out.write_all(USAGE.as_bytes())?;
            Ok(())
        }
        Command::Format { image, size_mib } => {
            let stats = ops::format_image(&image, size_mib)?;
            writeln!(
                out,
                "formatted {} ({} MiB, {} blocks, {} free)",
                image.display(),
                size_mib,
                stats.total_blocks,
                stats.free_blocks
            )?;
            Ok(())
        }
        Command::Fsck { image } => {
            let report = ops::fsck_image(&image)?;
            writeln!(
                out,
                "fsck ok: gen={} sb={} used={}/{} inodes={} extents={} snapshots={} verified_meta={} verified_data={}",
                report.generation,
                report.active_superblock,
                report.used_blocks,
                report.total_blocks,
                report.live_inodes,
                report.live_extents,
                report.snapshots_checked,
                report.metadata_blocks_verified,
                report.data_blocks_verified
            )?;
            Ok(())
        }
        Command::Inspect { image } => ops::inspect_image(&image, out),
        Command::Populate { image, src, dest } => {
            let report = ops::populate_image(&image, &src, &dest)?;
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
        Command::Cat { image, path } => {
            ops::cat_file(&image, &path, out)?;
            Ok(())
        }
        Command::SnapCreate { image, name } => {
            let snap = ops::create_snapshot(&image, &name)?;
            writeln!(
                out,
                "snapshot created: id={} name={} gen={} root_block={}",
                snap.id, snap.name, snap.generation, snap.root_tree_block
            )?;
            Ok(())
        }
    }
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
