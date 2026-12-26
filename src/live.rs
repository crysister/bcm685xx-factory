// SPDX-License-Identifier: GPL-2.0-or-later
//! On-router live MTD / UBI volume discovery for `bcm685xx-factory backup`.
//!
//! Supports both:
//! 1. **Stock Broadcom BCA firmware**: reads `/dev/mtd*` (`loader`) + `/dev/ubi0_*`
//!    (`bob` and `data`), optionally saving raw partition dumps to `--raw-dir`,
//!    and packs a validated 64 KiB `factory.bin`.
//! 2. **Migrated OpenWrt / ImmortalWrt firmware**: when stock `bob`/`data` volumes
//!    are no longer present but a static UBI `factory` volume exists on `ubi0`,
//!    reads `/dev/ubi0_*` (`factory`) directly and verifies its CRC32 headers.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::layout::{build_factory_image, inspect_factory_image, FACTORY_IMAGE_SIZE};
use crate::ubifs::parse_ubifs;
use crate::uenv::parse_loader_env;

#[derive(Debug)]
pub struct LiveBackupResult {
    pub mode: &'static str,
    pub sources: Vec<String>,
    pub image: Vec<u8>,
}

fn read_sys_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn find_mtd_by_name(target: &str) -> Option<(PathBuf, String)> {
    let entries = fs::read_dir("/sys/class/mtd").ok()?;
    let mut matches: Vec<(u32, PathBuf, String)> = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name().to_string_lossy().to_string();
        let Some(num_str) = fname.strip_prefix("mtd") else {
            continue;
        };
        if !num_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(idx) = num_str.parse::<u32>() else {
            continue;
        };
        let dir = entry.path();
        let name = read_sys_trimmed(&dir.join("name")).unwrap_or_default();
        if name != target {
            continue;
        }
        // Prefer physical NAND/NOR MTD over gluebi pseudo-MTD if both exist.
        let mtd_type = read_sys_trimmed(&dir.join("type")).unwrap_or_default();
        if mtd_type == "ubi" {
            continue;
        }
        matches.push((idx, PathBuf::from(format!("/dev/mtd{idx}ro")), fname));
    }
    matches.sort_by_key(|m| m.0);
    matches.into_iter().next().map(|(idx, ro_path, fname)| {
        let dev = if ro_path.exists() {
            ro_path
        } else {
            PathBuf::from(format!("/dev/mtd{idx}"))
        };
        (dev, fname)
    })
}

fn find_ubi_volume_by_name(target: &str) -> Option<(PathBuf, usize)> {
    let entries = fs::read_dir("/sys/class/ubi").ok()?;
    let mut matches: Vec<(String, PathBuf, usize)> = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name().to_string_lossy().to_string();
        if !fname.starts_with("ubi") || !fname.contains('_') {
            continue;
        }
        let dir = entry.path();
        let name = read_sys_trimmed(&dir.join("name")).unwrap_or_default();
        if name != target {
            continue;
        }
        let data_bytes = read_sys_trimmed(&dir.join("data_bytes"))
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        matches.push((fname.clone(), PathBuf::from(format!("/dev/{fname}")), data_bytes));
    }
    matches.sort_by(|a, b| a.0.cmp(&b.0));
    matches.into_iter().next().map(|(_, dev, sz)| (dev, sz))
}

fn read_device(path: &Path, limit: Option<usize>) -> Result<Vec<u8>, String> {
    let mut f = fs::File::open(path)
        .map_err(|e| format!("Failed opening {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    match limit {
        Some(n) if n > 0 => {
            f.take(n as u64)
                .read_to_end(&mut buf)
                .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        }
        _ => {
            f.read_to_end(&mut buf)
                .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        }
    }
    Ok(buf)
}

/// Automatically discover and extract/back up the 64 KiB BCM685xx Factory image
/// on a live Linux router.
pub fn backup_from_live_system(
    raw_dir: Option<&Path>,
    mac_override: Option<&str>,
) -> Result<LiveBackupResult, String> {
    if let Some(dir) = raw_dir {
        fs::create_dir_all(dir)
            .map_err(|e| format!("Failed creating raw backup dir {}: {e}", dir.display()))?;
    }

    let loader_dev = find_mtd_by_name("loader");
    let bob_vol = find_ubi_volume_by_name("bob");
    let data_vol = find_ubi_volume_by_name("data");
    let factory_vol = find_ubi_volume_by_name("factory");

    // Case 1: Stock firmware (or dual-boot layout with `bob` / `data` UBI volumes present).
    if bob_vol.is_some() || data_vol.is_some() {
        let mut sources = Vec::new();
        let mut env = BTreeMap::new();
        if let Some((dev, label)) = loader_dev {
            let raw = read_device(&dev, None)?;
            if let Some(dir) = raw_dir {
                fs::write(dir.join("loader.bin"), &raw)
                    .map_err(|e| format!("Failed writing loader.bin: {e}"))?;
            }
            env = parse_loader_env(&raw)?;
            sources.push(format!("loader={} ({}, {} B)", dev.display(), label, raw.len()));
        }

        let mut bob_files = BTreeMap::new();
        if let Some((dev, sz)) = bob_vol {
            let raw = read_device(&dev, if sz > 0 { Some(sz) } else { None })?;
            if let Some(dir) = raw_dir {
                fs::write(dir.join("bob.bin"), &raw)
                    .map_err(|e| format!("Failed writing bob.bin: {e}"))?;
            }
            bob_files = parse_ubifs(&raw)?;
            sources.push(format!("bob={} ({} B, {} files)", dev.display(), raw.len(), bob_files.len()));
        }

        let mut data_files = BTreeMap::new();
        if let Some((dev, sz)) = data_vol {
            let raw = read_device(&dev, if sz > 0 { Some(sz) } else { None })?;
            if let Some(dir) = raw_dir {
                fs::write(dir.join("data.bin"), &raw)
                    .map_err(|e| format!("Failed writing data.bin: {e}"))?;
            }
            data_files = parse_ubifs(&raw)?;
            sources.push(format!("data={} ({} B, {} files)", dev.display(), raw.len(), data_files.len()));
        }

        let image = build_factory_image(&env, &bob_files, &data_files, mac_override, None)?;
        return Ok(LiveBackupResult {
            mode: "stock-extract (loader + bob + data)",
            sources,
            image,
        });
    }

    // Case 2: Already migrated to OpenWrt / ImmortalWrt — read static UBI `factory` volume directly.
    if let Some((dev, sz)) = factory_vol {
        let read_len = if sz == FACTORY_IMAGE_SIZE {
            Some(sz)
        } else {
            Some(FACTORY_IMAGE_SIZE)
        };
        let raw = read_device(&dev, read_len)?;
        let summary = inspect_factory_image(&raw)?;
        if !summary.valid {
            return Err(format!(
                "Live UBI `factory` volume at {} failed CRC32 validation (hdr=0x{:08x}/0x{:08x}, payload=0x{:08x}/0x{:08x})",
                dev.display(),
                summary.header_crc,
                summary.calc_header_crc,
                summary.payload_crc,
                summary.calc_payload_crc
            ));
        }
        if let Some(dir) = raw_dir {
            if let Some((ldev, _)) = loader_dev {
                if let Ok(lraw) = read_device(&ldev, None) {
                    let _ = fs::write(dir.join("loader.bin"), &lraw);
                }
            }
            fs::write(dir.join("factory-ubi.bin"), &raw)
                .map_err(|e| format!("Failed writing factory-ubi.bin: {e}"))?;
        }
        return Ok(LiveBackupResult {
            mode: "openwrt-readback (ubi factory volume)",
            sources: vec![format!("factory={} ({} B)", dev.display(), raw.len())],
            image: raw,
        });
    }

    Err(
        "No BCM685xx stock UBI volumes (`bob`, `data`) or OpenWrt `factory` UBI volume found in /sys/class/ubi"
            .to_string(),
    )
}
