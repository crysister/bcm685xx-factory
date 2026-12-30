// SPDX-License-Identifier: GPL-2.0-or-later
//! On-router live MTD / UBI volume discovery for `bcm685xx-factory backup`.
//!
//! Automatically detects the running platform:
//! 1. **Sony NSD-G3000T (`BCM68580_B0`)**: detected when physical MTDs `cferom`
//!    and `protect` (and `flash_map`/`pcbasn`) exist. Reads `mtd0` (`cferom`) NVRAM,
//!    `mtd13` (`pcbasn`), and `mtd14` (`protect` / `sc_ft_data` via attached UBI or
//!    pure-Rust UBI+UBIFS parser), packing a privacy-filtered 64 KiB `factory.bin`.
//! 2. **Tianyi TEWA-1108V (`BCM68560_B1`) stock firmware**: reads `/dev/mtd*` (`loader`)
//!    + `/dev/ubi0_*` (`bob` and `data`), packing a validated 64 KiB `factory.bin`.
//! 3. **Migrated OpenWrt / ImmortalWrt firmware**: reads live static UBI `factory`
//!    volume directly and verifies its CRC32 headers.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::g3000t::{
    build_g3000t_factory_image, parse_protect_bytes, scan_cferom_nvram,
};
use crate::jffs2::import_oem_factory_jffs2;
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

fn backup_g3000t_live(
    raw_dir: Option<&Path>,
    mac_override: Option<&str>,
) -> Result<LiveBackupResult, String> {
    let cferom_dev = find_mtd_by_name("cferom");
    let pcbasn_dev = find_mtd_by_name("pcbasn");
    let protect_dev = find_mtd_by_name("protect");
    let sc_ft_vol = find_ubi_volume_by_name("sc_ft_data");

    if cferom_dev.is_none() && protect_dev.is_none() && sc_ft_vol.is_none() {
        return Err("Sony NSD-G3000T MTD partitions (cferom / protect) not found".to_string());
    }

    let mut sources = Vec::new();
    let mut nvram = None;
    if let Some((dev, label)) = cferom_dev {
        let raw = read_device(&dev, None)?;
        if let Some(dir) = raw_dir {
            fs::write(dir.join("cferom.bin"), &raw)
                .map_err(|e| format!("Failed writing cferom.bin: {e}"))?;
        }
        let scan = scan_cferom_nvram(&raw)?;
        sources.push(format!(
            "cferom={} ({}, {} B, mirrors={})",
            dev.display(),
            label,
            raw.len(),
            scan.mirror_offsets.len()
        ));
        nvram = Some(scan.best);
    }

    let mut pcbasn_raw = None;
    if let Some((dev, label)) = pcbasn_dev {
        let raw = read_device(&dev, None)?;
        if let Some(dir) = raw_dir {
            fs::write(dir.join("pcbasn.bin"), &raw)
                .map_err(|e| format!("Failed writing pcbasn.bin: {e}"))?;
        }
        sources.push(format!("pcbasn={} ({}, {} B)", dev.display(), label, raw.len()));
        pcbasn_raw = Some(raw);
    }

    let mut protect_files = BTreeMap::new();
    if let Some((dev, sz)) = sc_ft_vol {
        let raw = read_device(&dev, if sz > 0 { Some(sz) } else { None })?;
        if let Some(dir) = raw_dir {
            fs::write(dir.join("sc_ft_data.ubifs"), &raw)
                .map_err(|e| format!("Failed writing sc_ft_data.ubifs: {e}"))?;
        }
        protect_files = parse_ubifs(&raw)?;
        sources.push(format!(
            "sc_ft_data={} ({} B, {} files)",
            dev.display(),
            raw.len(),
            protect_files.len()
        ));
    } else if let Some((dev, label)) = protect_dev {
        let raw = read_device(&dev, None)?;
        if let Some(dir) = raw_dir {
            fs::write(dir.join("protect.bin"), &raw)
                .map_err(|e| format!("Failed writing protect.bin: {e}"))?;
        }
        protect_files = parse_protect_bytes(&raw)?;
        sources.push(format!(
            "protect={} ({}, {} B, {} files via UBI+UBIFS)",
            dev.display(),
            label,
            raw.len(),
            protect_files.len()
        ));
    }

    let image = build_g3000t_factory_image(
        nvram.as_ref(),
        &protect_files,
        pcbasn_raw.as_deref(),
        mac_override,
        None,
    )?;

    Ok(LiveBackupResult {
        mode: "sony-g3000t-extract (cferom + pcbasn + protect/sc_ft_data)",
        sources,
        image,
    })
}

/// Automatically discover and extract/back up the 64 KiB BCM685xx Factory image
/// on a live Linux router (auto-detecting TEWA-1108V vs Sony NSD-G3000T).
pub fn backup_from_live_system(
    raw_dir: Option<&Path>,
    mac_override: Option<&str>,
) -> Result<LiveBackupResult, String> {
    backup_from_live_system_for_board(None, raw_dir, mac_override)
}

/// Same as `backup_from_live_system`, allowing an optional explicit board override
/// (`"tewa-1108v"` or `"sony-g3000t"`).
pub fn backup_from_live_system_for_board(
    board_override: Option<&str>,
    raw_dir: Option<&Path>,
    mac_override: Option<&str>,
) -> Result<LiveBackupResult, String> {
    if let Some(dir) = raw_dir {
        fs::create_dir_all(dir)
            .map_err(|e| format!("Failed creating raw backup dir {}: {e}", dir.display()))?;
    }

    let forced_g3000t = board_override.map_or(false, |b| {
        matches!(
            b.trim().to_ascii_lowercase().as_str(),
            "sony-g3000t" | "g3000t" | "nsd-g3000t" | "bcm6858"
        )
    });
    let forced_hg5382 = board_override.map_or(false, |b| {
        matches!(
            b.trim().to_ascii_lowercase().as_str(),
            "fiberhome-hg5382a3" | "hg5382a3" | "hg5382" | "968560ref"
        )
    });
    let forced_tewa = board_override.map_or(false, |b| {
        matches!(
            b.trim().to_ascii_lowercase().as_str(),
            "tewa-1108v" | "tewa" | "bcm6856"
        )
    });

    // Auto-detect Sony NSD-G3000T via physical MTD names (`cferom` + `protect`).
    if forced_g3000t
        || (!forced_tewa
            && !forced_hg5382
            && find_mtd_by_name("cferom").is_some()
            && find_mtd_by_name("protect").is_some())
    {
        return backup_g3000t_live(raw_dir, mac_override);
    }

    let loader_dev = find_mtd_by_name("loader");
    let oem_factory_mtd = find_mtd_by_name("factory");
    let bob_vol = find_ubi_volume_by_name("bob");
    let data_vol = find_ubi_volume_by_name("data");
    let factory_vol = find_ubi_volume_by_name("factory");

    // Case 0: FiberHome HG5382A3 stock firmware (physical JFFS2 `factory` MTD + `loader`).
    if forced_hg5382 || (!forced_tewa && oem_factory_mtd.is_some()) {
        let (fdev, flabel) = oem_factory_mtd.ok_or_else(|| {
            "FiberHome HG5382A3 physical `factory` MTD partition not found".to_string()
        })?;
        let mut sources = Vec::new();
        let mut env = BTreeMap::new();
        let mut bob_files = BTreeMap::new();
        let mut data_files = BTreeMap::new();

        if let Some((ldev, llabel)) = loader_dev {
            let lraw = read_device(&ldev, None)?;
            if let Some(dir) = raw_dir {
                fs::write(dir.join("loader.bin"), &lraw)
                    .map_err(|e| format!("Failed writing loader.bin: {e}"))?;
            }
            env = parse_loader_env(&lraw)?;
            sources.push(format!("loader={} ({}, {} B)", ldev.display(), llabel, lraw.len()));
        }

        let fraw = read_device(&fdev, None)?;
        if let Some(dir) = raw_dir {
            fs::write(dir.join("oem-factory.bin"), &fraw)
                .map_err(|e| format!("Failed writing oem-factory.bin: {e}"))?;
        }
        let nfiles = import_oem_factory_jffs2(&fraw, &mut env, &mut bob_files, &mut data_files)?;
        sources.push(format!(
            "oem-factory={} ({}, {} B, {} JFFS2 files)",
            fdev.display(),
            flabel,
            fraw.len(),
            nfiles
        ));

        if let Some((dev, sz)) = data_vol {
            let raw = read_device(&dev, if sz > 0 { Some(sz) } else { None })?;
            if let Some(dir) = raw_dir {
                fs::write(dir.join("data.bin"), &raw)
                    .map_err(|e| format!("Failed writing data.bin: {e}"))?;
            }
            if let Ok(df) = parse_ubifs(&raw) {
                for (k, v) in df {
                    data_files.entry(k).or_insert(v);
                }
                sources.push(format!("data={} ({} B)", dev.display(), raw.len()));
            }
        }

        let image = build_factory_image(&env, &bob_files, &data_files, mac_override, None)?;
        return Ok(LiveBackupResult {
            mode: "fiberhome-hg5382a3-extract (loader + JFFS2 factory MTD)",
            sources,
            image,
        });
    }

    // Case 1: TEWA-1108V stock firmware (or dual-boot layout with `bob` / `data` UBI volumes present).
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
        "No BCM685xx TEWA-1108V (`bob`/`data`), Sony NSD-G3000T (`cferom`/`protect`), or OpenWrt `factory` UBI volume found"
            .to_string(),
    )
}
