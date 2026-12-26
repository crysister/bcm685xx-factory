// SPDX-License-Identifier: GPL-2.0-or-later
//! CLI entrypoint for `bcm685xx-factory`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bcm685xx_factory::layout::{
    build_factory_image, extract_factory_blobs, inspect_factory_image,
};
use bcm685xx_factory::ubi::parse_ubi_image;
use bcm685xx_factory::ubifs::{load_volume_path, parse_ubifs};
use bcm685xx_factory::uenv::parse_loader_env;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn usage() -> String {
    format!(
        "bcm685xx-factory v{VERSION} — Broadcom BCM685xx 64 KiB Factory Backup & Extraction Tool\n\
\n\
USAGE:\n\
  bcm685xx-factory build [--loader <file>] [--bob <ubifs|dir>] [--data <ubifs|dir>]\n\
                         [--ubi-image <mtd-image.bin>] [--mac <XX:XX:XX:XX:XX:XX>] -o <factory.bin>\n\
  bcm685xx-factory dump  [--loader <file>] [--bob <ubifs|dir>] [--data <ubifs|dir>]\n\
                         [--ubi-image <mtd-image.bin>] [--mac <XX:XX:XX:XX:XX:XX>]\n\
  bcm685xx-factory inspect <factory.bin>\n\
  bcm685xx-factory extract <factory.bin> -o <out_dir>\n\
  bcm685xx-factory unpack-ubifs <volume.bin> -o <out_dir>\n\
  bcm685xx-factory backup -o <factory.bin> [--raw-dir <dir>] [--extract-dir <dir>] [--mac <MAC>]\n\
\n\
SUBCOMMANDS:\n\
  build         Build a 64 KiB fixed-layout factory image from offline backups\n\
  dump          Dry-run parse & print all extracted hardware identity and blob sizes\n\
  inspect       Verify Magic + Header/Payload CRC32 and print metadata of a factory image\n\
  extract       Verify and unpack bob/ & data/ calibration/license blobs from a factory image\n\
  unpack-ubifs  Extract all files from a raw UBIFS volume dump (NONE / LZO1X / ZLIB)\n\
  backup        On-router live backup (auto-detects stock loader+bob+data OR OpenWrt factory UBI)\n"
    )
}

fn opt_value(args: &[String], flag: &str) -> Result<Option<String>, String> {
    if let Some(pos) = args.iter().position(|a| a == flag) {
        let val = args
            .get(pos + 1)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        Ok(Some(val.clone()))
    } else {
        Ok(None)
    }
}

fn req_value(args: &[String], flag: &str) -> Result<String, String> {
    opt_value(args, flag)?.ok_or_else(|| format!("missing required option {flag} <path>"))
}

struct OfflineInputs {
    env: BTreeMap<String, String>,
    bob_files: BTreeMap<String, Vec<u8>>,
    data_files: BTreeMap<String, Vec<u8>>,
    mac_override: Option<String>,
}

fn load_offline_inputs(args: &[String]) -> Result<OfflineInputs, String> {
    let loader_path = opt_value(args, "--loader")?;
    let bob_path = opt_value(args, "--bob")?;
    let data_path = opt_value(args, "--data")?;
    let ubi_path = opt_value(args, "--ubi-image")?;
    let mac_override = opt_value(args, "--mac")?;

    if loader_path.is_none() && bob_path.is_none() && data_path.is_none() && ubi_path.is_none() {
        return Err(
            "Provide at least one of --loader, --bob, --data, or --ubi-image".to_string(),
        );
    }

    let env = match loader_path {
        Some(p) => {
            let raw = fs::read(&p).map_err(|e| format!("Failed reading {p}: {e}"))?;
            parse_loader_env(&raw).map_err(|e| format!("{p}: {e}"))?
        }
        None => BTreeMap::new(),
    };

    let mut bob_files = BTreeMap::new();
    let mut data_files = BTreeMap::new();

    if let Some(up) = ubi_path {
        let raw = fs::read(&up).map_err(|e| format!("Failed reading {up}: {e}"))?;
        let ubi = parse_ubi_image(&raw).map_err(|e| format!("{up}: {e}"))?;
        if let Some(b) = ubi.volume_bytes("bob") {
            bob_files = parse_ubifs(b).map_err(|e| format!("{up} (bob): {e}"))?;
        }
        if let Some(d) = ubi.volume_bytes("data") {
            data_files = parse_ubifs(d).map_err(|e| format!("{up} (data): {e}"))?;
        }
    }

    if let Some(bp) = bob_path {
        bob_files = load_volume_path(Path::new(&bp)).map_err(|e| format!("{bp}: {e}"))?;
    }
    if let Some(dp) = data_path {
        data_files = load_volume_path(Path::new(&dp)).map_err(|e| format!("{dp}: {e}"))?;
    }

    Ok(OfflineInputs {
        env,
        bob_files,
        data_files,
        mac_override,
    })
}

fn cmd_build(args: &[String]) -> Result<String, String> {
    let out_path = PathBuf::from(req_value(args, "-o").or_else(|_| req_value(args, "--output"))?);
    let inputs = load_offline_inputs(args)?;
    let img = build_factory_image(
        &inputs.env,
        &inputs.bob_files,
        &inputs.data_files,
        inputs.mac_override.as_deref(),
        None,
    )?;
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
        }
    }
    fs::write(&out_path, &img)
        .map_err(|e| format!("Failed writing {}: {e}", out_path.display()))?;
    let summary = inspect_factory_image(&img)?;
    if !summary.valid {
        return Err("Generated factory image failed self-verification".to_string());
    }
    Ok(format!(
        "Wrote {} bytes to {}\n\n{}",
        img.len(),
        out_path.display(),
        summary.format_report()
    ))
}

fn cmd_dump(args: &[String]) -> Result<String, String> {
    let inputs = load_offline_inputs(args)?;
    let img = build_factory_image(
        &inputs.env,
        &inputs.bob_files,
        &inputs.data_files,
        inputs.mac_override.as_deref(),
        Some(0),
    )?;
    let summary = inspect_factory_image(&img)?;
    Ok(summary.format_report())
}

fn cmd_inspect(args: &[String]) -> Result<String, String> {
    let path = args
        .first()
        .ok_or_else(|| "usage: bcm685xx-factory inspect <factory.bin>".to_string())?;
    let img = fs::read(path).map_err(|e| format!("Failed reading {path}: {e}"))?;
    let summary = inspect_factory_image(&img)?;
    let report = summary.format_report();
    if !summary.valid {
        return Err(format!("{report}\nFactory image verification FAILED"));
    }
    Ok(report)
}

fn cmd_extract(args: &[String]) -> Result<String, String> {
    let path = args
        .first()
        .ok_or_else(|| "usage: bcm685xx-factory extract <factory.bin> -o <out_dir>".to_string())?;
    let out_dir = PathBuf::from(req_value(args, "-o").or_else(|_| req_value(args, "--output"))?);
    let img = fs::read(path).map_err(|e| format!("Failed reading {path}: {e}"))?;
    let summary = extract_factory_blobs(&img, &out_dir)?;
    Ok(format!(
        "{}\nExtracted bob/ and data/ factory artifacts into {}\n",
        summary.format_report(),
        out_dir.display()
    ))
}

fn cmd_unpack_ubifs(args: &[String]) -> Result<String, String> {
    let path = args.first().ok_or_else(|| {
        "usage: bcm685xx-factory unpack-ubifs <volume.bin> -o <out_dir>".to_string()
    })?;
    let out_dir = PathBuf::from(req_value(args, "-o").or_else(|_| req_value(args, "--output"))?);
    let raw = fs::read(path).map_err(|e| format!("Failed reading {path}: {e}"))?;
    let files = parse_ubifs(&raw)?;
    for (rel, data) in &files {
        let dest = out_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
        }
        fs::write(&dest, data)
            .map_err(|e| format!("Failed writing {}: {e}", dest.display()))?;
    }
    Ok(format!(
        "Unpacked {} files from {} into {}\n",
        files.len(),
        path,
        out_dir.display()
    ))
}

#[cfg(target_os = "linux")]
fn cmd_backup(args: &[String]) -> Result<String, String> {
    let out_path = PathBuf::from(req_value(args, "-o").or_else(|_| req_value(args, "--output"))?);
    let raw_dir = opt_value(args, "--raw-dir")?.map(PathBuf::from);
    let extract_dir = opt_value(args, "--extract-dir")?.map(PathBuf::from);
    let mac_override = opt_value(args, "--mac")?;

    let res = bcm685xx_factory::live::backup_from_live_system(
        raw_dir.as_deref(),
        mac_override.as_deref(),
    )?;

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
        }
    }
    fs::write(&out_path, &res.image)
        .map_err(|e| format!("Failed writing {}: {e}", out_path.display()))?;

    let summary = if let Some(edir) = extract_dir {
        extract_factory_blobs(&res.image, &edir)?
    } else {
        inspect_factory_image(&res.image)?
    };

    let mut report = format!(
        "Backup mode          : {}\n",
        res.mode
    );
    for src in &res.sources {
        report.push_str(&format!("Source               : {src}\n"));
    }
    report.push_str(&format!(
        "Output               : {} ({} bytes)\n\n",
        out_path.display(),
        res.image.len()
    ));
    report.push_str(&summary.format_report());
    Ok(report)
}

#[cfg(not(target_os = "linux"))]
fn cmd_backup(_args: &[String]) -> Result<String, String> {
    Err("`backup` requires running on a Linux BCM685xx router; use `build` offline on non-Linux hosts".to_string())
}

fn run(args: &[String]) -> Result<String, String> {
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => Ok(usage()),
        Some("-V") | Some("--version") => Ok(format!("bcm685xx-factory {VERSION}\n")),
        Some("build") => cmd_build(&args[1..]),
        Some("dump") => cmd_dump(&args[1..]),
        Some("inspect") => cmd_inspect(&args[1..]),
        Some("extract") => cmd_extract(&args[1..]),
        Some("unpack-ubifs") => cmd_unpack_ubifs(&args[1..]),
        Some("backup") => cmd_backup(&args[1..]),
        Some(other) => Err(format!("unknown subcommand {other:?}\n\n{}", usage())),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
