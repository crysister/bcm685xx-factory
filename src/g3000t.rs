// SPDX-License-Identifier: GPL-2.0-or-later
//! Sony NSD-G3000T (MARINER / Broadcom BCM68580_B0 / `968580XREF`) factory
//! extraction, Broadcom `NVRAM_DATA` parsing, and pure-Rust PHY firmware
//! (`bcm84891l_b0.bin` + `bcm6858_merlin.bin`) extraction from user-local stock images.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::clm::{generate_g3000t_clm_blob, MULTI_COUNTRY_COUNT};
use crate::crc::{crc32_ieee, crc32_raw, sha256_hex};
use crate::layout::build_factory_image;
use crate::lzma;
use crate::ubi::parse_ubi_image;
use crate::ubifs::{load_volume_path, parse_ubifs};

pub const NVRAM_PRIMARY_OFFSET: usize = 0x01_0580;
pub const NVRAM_SIZE: usize = 0x400; // 1024 B
pub const NVRAM_CRC_OFFSET: usize = 0x3fc;
pub const NVRAM_MIRROR_MAGIC: &[u8; 8] = b"nVrAmDaT";
pub const CANONICAL_NVRAM_MIRRORS: &[usize] =
    &[0x31808, 0x51808, 0x72008, 0x92008, 0xb2808, 0xd2808];

pub const FLASH_MAP_OFFSET: usize = 0x0020_0000;
pub const FLASH_MAP_MAGIC: &[u8; 9] = b"SCFLMAPOK";
pub const FLASH_MAP_TABLE_REL: usize = 0x800;

// Canonical Sony NSD-G3000T 256 MiB NAND partition layout (offsets & sizes)
pub const PART_CFEROM: (usize, usize) = (0x0000_0000, 0x0020_0000); // mtd0
pub const PART_KFS_1: (usize, usize) = (0x010a_0000, 0x0360_0000); // mtd8
pub const PART_KFS_2: (usize, usize) = (0x05ea_0000, 0x0360_0000); // mtd10
pub const PART_PCBASN: (usize, usize) = (0x0ad4_0000, 0x000a_0000); // mtd13
pub const PART_PROTECT: (usize, usize) = (0x0ade_0000, 0x0050_0000); // mtd14

pub const BCM84891L_B0_EXPECTED_SIZE: usize = 294_720; // 0x47f40
pub const BCM6858_MERLIN_EXPECTED_SIZE: usize = 25_504; // 0x63a0
pub const BCM43684_FW_MIN_SIZE: usize = 1_500_000;
pub const BCM43684_FW_MAX_SIZE: usize = 4_000_000;

/// 32-byte ARM little-endian vector table at offset 0 of BCM84891L Blackfin firmware.
const BLACKFIN_ARM_VECTORS: [u8; 32] = [
    0x17, 0x00, 0x00, 0xea, 0x18, 0xf0, 0x9f, 0xe5,
    0x18, 0xf0, 0x9f, 0xe5, 0x18, 0xf0, 0x9f, 0xe5,
    0x18, 0xf0, 0x9f, 0xe5, 0x00, 0xf0, 0x20, 0xe3,
    0x18, 0xf0, 0x9f, 0xe5, 0x18, 0xf0, 0x9f, 0xe5,
];
/// Broadcom Blackfin internal magic at offset +0x44 (`0xc0de512e` LE).
const BLACKFIN_INTERNAL_MAGIC: u32 = 0xc0de_512e;

/// 16-byte header signature of BCM68580 Merlin 10G Dual SerDes microcode.
const MERLIN_UCODE_SIG: [u8; 16] = [
    0x75, 0x81, 0x31, 0x02, 0x57, 0xae, 0xe5, 0x31,
    0x70, 0x28, 0x12, 0x4d, 0xbe, 0x12, 0x5d, 0x44,
];
/// Merlin microcode trailer marker present in the last 8 bytes of the 25,504 B image.
const MERLIN_TRAILER_SIG: [u8; 5] = [0x00, 0x00, 0x01, 0x80, 0x00];

const MAX_VMLINUX_UNCOMP: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BcmNvram {
    pub version: u32,
    pub bootline: String,
    pub board_id: String,
    pub num_mac_addrs: u32,
    pub base_mac: [u8; 6],
    pub stored_crc: u32,
    pub calc_crc: u32,
}

impl BcmNvram {
    pub fn crc_valid(&self) -> bool {
        self.stored_crc == self.calc_crc
    }

    pub fn mac_string(&self) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.base_mac[0],
            self.base_mac[1],
            self.base_mac[2],
            self.base_mac[3],
            self.base_mac[4],
            self.base_mac[5]
        )
    }
}

#[derive(Debug, Clone)]
pub struct CferomNvramScan {
    pub primary: Option<BcmNvram>,
    pub mirror_offsets: Vec<usize>,
    pub best: BcmNvram,
}

#[derive(Debug, Clone)]
pub struct ExtractedPhyBlob {
    pub filename: &'static str,
    pub version: String,
    pub data: Vec<u8>,
    pub crc32: u32,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct ExtractedPhyFirmware {
    pub source_kind: &'static str,
    pub bcm84891l: ExtractedPhyBlob,
    pub merlin: ExtractedPhyBlob,
}

#[derive(Debug, Clone)]
pub struct ExtractedWifiFirmware {
    pub nvram_source_kind: &'static str,
    pub nvram_text: String,
    pub nvram_sha256: String,
    pub keys_2g: usize,
    pub keys_5g: usize,
    pub fw_version: Option<String>,
    pub fw_size: Option<usize>,
    pub fw_sha256: Option<String>,
    pub clm_size: Option<usize>,
    pub clm_sha256: Option<String>,
    pub clm_countries: Option<usize>,
}

impl ExtractedWifiFirmware {
    pub fn format_report(&self, out_dir: &Path) -> String {
        let mut s = format!(
            "NVRAM source         : {}\n\
             Output directory     : {}\n\
             Wi-Fi NVRAM          : brcmfmac43684-pcie.txt ({} bytes, 5G keys={}, 2.4G keys={})\n\
               SHA-256            : {}\n",
            self.nvram_source_kind,
            out_dir.display(),
            self.nvram_text.len(),
            self.keys_5g,
            self.keys_2g,
            self.nvram_sha256,
        );
        if let (Some(sz), Some(sha)) = (self.fw_size, &self.fw_sha256) {
            s.push_str(&format!(
                "BCM43684B0 FW        : brcmfmac43684-pcie.bin ({sz} bytes, version={})\n\
                   SHA-256            : {sha}\n",
                self.fw_version.as_deref().unwrap_or("unknown"),
            ));
        }
        if let (Some(sz), Some(sha), Some(nc)) = (self.clm_size, &self.clm_sha256, self.clm_countries) {
            s.push_str(&format!(
                "Multi-Country CLM    : brcmfmac43684-pcie.clm_blob ({sz} bytes, {nc} regulatory domains)\n\
                   SHA-256            : {sha}\n",
            ));
        }
        s.push_str(&format!(
            "Install on router    : cp {}/brcmfmac43684-pcie.* /lib/firmware/brcm/\n",
            out_dir.display()
        ));
        s
    }
}

impl ExtractedPhyFirmware {
    pub fn format_report(&self, out_dir: &Path) -> String {
        format!(
            "Source format        : {}\n\
             Output directory     : {}\n\
             BCM84891L B0 PHY FW  : {} ({} bytes, version={}, crc32=0x{:08x})\n\
               SHA-256            : {}\n\
             BCM6858 Merlin FW    : {} ({} bytes, version={}, crc32=0x{:08x})\n\
               SHA-256            : {}\n\
             Install on router    : cp {}/bcm84891l_b0.bin {}/bcm6858_merlin.bin /lib/firmware/brcm/\n",
            self.source_kind,
            out_dir.display(),
            self.bcm84891l.filename,
            self.bcm84891l.data.len(),
            self.bcm84891l.version,
            self.bcm84891l.crc32,
            self.bcm84891l.sha256,
            self.merlin.filename,
            self.merlin.data.len(),
            self.merlin.version,
            self.merlin.crc32,
            self.merlin.sha256,
            out_dir.display(),
            out_dir.display(),
        )
    }
}

fn c_string_lossy(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

/// Parse and Broadcom-CRC32-verify a 1024-byte `NVRAM_DATA` structure.
pub fn parse_bcm_nvram_block(data: &[u8]) -> Result<BcmNvram, String> {
    if data.len() < NVRAM_SIZE {
        return Err(format!(
            "NVRAM_DATA too short ({} B; expected {NVRAM_SIZE} B)",
            data.len()
        ));
    }
    let mut raw = [0u8; NVRAM_SIZE];
    raw.copy_from_slice(&data[..NVRAM_SIZE]);

    let stored_crc = u32::from_le_bytes(raw[NVRAM_CRC_OFFSET..NVRAM_SIZE].try_into().unwrap());
    let mut zeroed = raw;
    zeroed[NVRAM_CRC_OFFSET..NVRAM_SIZE].fill(0);
    let calc_crc = crc32_raw(&zeroed, 0xFFFF_FFFF);

    let version = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let bootline = c_string_lossy(&raw[4..0x104]);
    let board_id = c_string_lossy(&raw[0x104..0x114]);
    let num_mac_addrs = u32::from_le_bytes(raw[0x11c..0x120].try_into().unwrap());
    let mut base_mac = [0u8; 6];
    base_mac.copy_from_slice(&raw[0x120..0x126]);

    Ok(BcmNvram {
        version,
        bootline,
        board_id,
        num_mac_addrs,
        base_mac,
        stored_crc,
        calc_crc,
    })
}

/// Scan `mtd0` (`cferom`, or raw 1024-byte `NVRAM_DATA` dump) for primary `NVRAM_DATA`
/// at `0x010580` and all CRC-valid `"nVrAmDaT"` mirrors (`0x31808..0xd2808`).
pub fn scan_cferom_nvram(raw: &[u8]) -> Result<CferomNvramScan, String> {
    // Allow direct 1024-byte raw NVRAM_DATA buffer too (e.g. from /sys/firmware/devicetree/base/brcm_nvram).
    if raw.len() == NVRAM_SIZE {
        let nv = parse_bcm_nvram_block(raw)?;
        if nv.crc_valid() {
            return Ok(CferomNvramScan {
                primary: Some(nv.clone()),
                mirror_offsets: Vec::new(),
                best: nv,
            });
        }
        return Err(format!(
            "Raw 1024-byte NVRAM_DATA CRC mismatch (stored=0x{:08x}, calc=0x{:08x})",
            nv.stored_crc, nv.calc_crc
        ));
    }

    let primary = raw
        .get(NVRAM_PRIMARY_OFFSET..NVRAM_PRIMARY_OFFSET + NVRAM_SIZE)
        .and_then(|s| parse_bcm_nvram_block(s).ok())
        .filter(|nv| nv.crc_valid());

    let mut mirror_offsets = Vec::new();
    let mut first_mirror: Option<BcmNvram> = None;
    let mut pos = 0usize;
    while pos + NVRAM_MIRROR_MAGIC.len() + NVRAM_SIZE <= raw.len() {
        let rel = match raw[pos..]
            .windows(NVRAM_MIRROR_MAGIC.len())
            .position(|w| w == NVRAM_MIRROR_MAGIC)
        {
            Some(r) => r,
            None => break,
        };
        let tag_off = pos + rel;
        let data_off = tag_off + NVRAM_MIRROR_MAGIC.len();
        if data_off + NVRAM_SIZE <= raw.len() {
            if let Ok(nv) = parse_bcm_nvram_block(&raw[data_off..data_off + NVRAM_SIZE]) {
                if nv.crc_valid() {
                    mirror_offsets.push(data_off);
                    if first_mirror.is_none() {
                        first_mirror = Some(nv);
                    }
                }
            }
        }
        pos = tag_off + NVRAM_MIRROR_MAGIC.len();
    }

    let best = primary
        .clone()
        .or(first_mirror)
        .ok_or_else(|| "No CRC-valid Broadcom NVRAM_DATA found at 0x010580 or nVrAmDaT mirrors".to_string())?;

    Ok(CferomNvramScan {
        primary,
        mirror_offsets,
        best,
    })
}

/// Parse the 19-entry `SCFLMAPOK` partition table at `0x00200000 + 0x800` in a 256 MiB NAND dump.
pub fn parse_flash_map_table(nand: &[u8]) -> Option<BTreeMap<u32, (usize, usize)>> {
    let fm = nand.get(FLASH_MAP_OFFSET..FLASH_MAP_OFFSET + 0x1000)?;
    if !fm.starts_with(FLASH_MAP_MAGIC) {
        return None;
    }
    let mut map = BTreeMap::new();
    for i in 0..32 {
        let base = FLASH_MAP_TABLE_REL + i * 12;
        if base + 12 > fm.len() {
            break;
        }
        let id = u32::from_le_bytes(fm[base..base + 4].try_into().unwrap());
        let off = u32::from_le_bytes(fm[base + 4..base + 8].try_into().unwrap()) as usize;
        let sz = u32::from_le_bytes(fm[base + 8..base + 12].try_into().unwrap()) as usize;
        if id == 0xFFFF_FFFF || sz == 0 {
            break;
        }
        if off.checked_add(sz).map_or(false, |end| end <= nand.len()) {
            map.insert(id, (off, sz));
        }
    }
    if map.is_empty() {
        None
    } else {
        Some(map)
    }
}

/// Slice a partition from a full 256 MiB Sony G3000T NAND dump (`SCFLMAPOK` or canonical fallback).
pub fn slice_nand_partition(nand: &[u8], part_id: u32, fallback: (usize, usize)) -> Result<&[u8], String> {
    let (off, sz) = parse_flash_map_table(nand)
        .and_then(|m| m.get(&part_id).copied())
        .unwrap_or(fallback);
    nand.get(off..off + sz).ok_or_else(|| {
        format!(
            "NAND dump ({} bytes) too small for mtd{part_id} (0x{off:x}..0x{:x})",
            nand.len(),
            off + sz
        )
    })
}

/// Load Sony G3000T `protect` (`sc_ft_data`) files from:
/// 1. an unpacked directory,
/// 2. a raw UBI partition dump (`mtd14` `protect.bin`), or
/// 3. a raw UBIFS volume dump (`sc_ft_data.ubifs`).
pub fn load_protect_files(path: &Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if !path.exists() {
        return Err(format!("Protect input path not found: {}", path.display()));
    }
    if path.is_dir() {
        return load_volume_path(path);
    }
    let raw = fs::read(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    parse_protect_bytes(&raw)
}

/// Parse `protect` (`sc_ft_data`) files from either a raw UBI `mtd14` slice or raw UBIFS slice.
pub fn parse_protect_bytes(raw: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    // Check if raw is a UBI container (mtd14 protect) rather than direct UBIFS.
    if raw.starts_with(b"UBI#")
        || (raw.len() >= 0x40000 && raw.get(0x20000..0x20004) == Some(b"UBI#"))
    {
        let ubi = parse_ubi_image(raw)?;
        let vol = ubi
            .volume_bytes("sc_ft_data")
            .or_else(|| ubi.volume_bytes_by_id(0))
            .ok_or_else(|| "UBI image does not contain `sc_ft_data` (vol_id=0)".to_string())?;
        return parse_ubifs(vol);
    }
    parse_ubifs(raw)
}

/// Parse a 12-byte ASCII PCBA serial number from `mtd13` (`pcbasn`) or `protect/pcba_sn`.
pub fn parse_pcbasn(raw: &[u8]) -> Option<String> {
    let take = raw.len().min(32);
    let end = raw[..take]
        .iter()
        .position(|&b| b == 0 || b == 0xFF || b == b'\n' || b == b'\r')
        .unwrap_or(take);
    let s: String = raw[..end]
        .iter()
        .copied()
        .filter(|b| b.is_ascii_graphic())
        .map(|b| b as char)
        .collect();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Parse Broadcom PSP `scratchpad` (`gOGoBrCm` header + `{char key[16], le32 len, data}` TLVs)
/// for a specific key such as `"RdpaWanType"` (`"XGS"`).
pub fn parse_scratchpad_tlv(scratchpad: &[u8], wanted_key: &str) -> Option<Vec<u8>> {
    if scratchpad.len() < 32 || !scratchpad.starts_with(b"gOGoBrCm") {
        return None;
    }
    let mut pos = 32usize;
    while pos + 20 <= scratchpad.len() {
        let key_raw = &scratchpad[pos..pos + 16];
        if key_raw[0] == 0 || key_raw[0] == 0xFF {
            break;
        }
        let key = c_string_lossy(key_raw);
        let len = u32::from_le_bytes(scratchpad[pos + 16..pos + 20].try_into().unwrap()) as usize;
        let val_start = pos + 20;
        let val_end = val_start.checked_add(len)?;
        if val_end > scratchpad.len() {
            break;
        }
        if key == wanted_key {
            return Some(scratchpad[val_start..val_end].to_vec());
        }
        // Broadcom PSP records are packed back-to-back or 4-byte aligned; advance by exact length.
        pos = val_end;
    }
    None
}

fn ascii_trimmed_from_bytes(data: &[u8]) -> String {
    let end = data
        .iter()
        .position(|&b| b == 0 || b == 0xFF)
        .unwrap_or(data.len());
    data[..end]
        .iter()
        .copied()
        .filter(|b| b.is_ascii())
        .map(|b| b as char)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Build a 64 KiB fixed-layout `factory.bin` for **Sony NSD-G3000T (`BCM68580_B0`)**.
///
/// Privacy-by-design allowlist — packs ONLY:
/// - `BASE_MAC` / `EPON_MAC` (`mac_override` > `protect/mac_addr` > `cferom` NVRAM)
/// - `MAC_COUNT` (`cferom` NVRAM `ulNumMacAddrs`, default 11)
/// - `GPON_SN` (`protect/gpon_sn`)
/// - `DEVICE_SN` (`protect/pcba_sn` or `mtd13` `pcbasn`)
/// - `BOARD_ID` (`cferom` NVRAM `szBoardId`, default `"968580XREF"`)
/// - `DEVICE_MODEL` (`"NSD-G3000T"`)
/// - `PON_TYPE` (`scratchpad` `RdpaWanType`, default `"XGS"`)
/// - `SCRATCHPAD` (8 KiB `protect/scratchpad`)
/// - `PLL_PPM_ADJ` (`0x1180`, 32 B `protect/pll_ppm_adj`)
///
/// Strictly EXCLUDES: `customer_sn`, `uuid`, `newkey`, `newkey.cert`, `wps_pin_*`,
/// `wlan_psk_*`, `zwave/*`, `.kernel_nvram.setting`, `nvram_cfg.txt`.
pub fn build_g3000t_factory_image(
    cferom_nvram: Option<&BcmNvram>,
    protect_files: &BTreeMap<String, Vec<u8>>,
    pcbasn_raw: Option<&[u8]>,
    mac_override: Option<&str>,
    timestamp_override: Option<u64>,
) -> Result<Vec<u8>, String> {
    let mut env = BTreeMap::new();

    // Base MAC: override > protect/mac_addr > cferom NVRAM
    let mac_str = mac_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            protect_files
                .get("mac_addr")
                .map(|b| ascii_trimmed_from_bytes(b))
                .filter(|s| !s.is_empty())
        })
        .or_else(|| cferom_nvram.map(BcmNvram::mac_string));

    if let Some(m) = mac_str {
        env.insert("ethaddr".to_string(), m);
    }

    let mac_count = cferom_nvram
        .map(|nv| nv.num_mac_addrs)
        .filter(|&c| c > 0 && c <= 256)
        .unwrap_or(11);
    env.insert("nummacaddrs".to_string(), mac_count.to_string());

    if let Some(gpon) = protect_files.get("gpon_sn") {
        let s = ascii_trimmed_from_bytes(gpon);
        if !s.is_empty() {
            env.insert("gponsn".to_string(), s);
        }
    }

    let pcba_sn = protect_files
        .get("pcba_sn")
        .and_then(|b| parse_pcbasn(b))
        .or_else(|| pcbasn_raw.and_then(parse_pcbasn));
    if let Some(sn) = pcba_sn {
        env.insert("tyNASN".to_string(), sn);
    }

    let board_id = cferom_nvram
        .map(|nv| nv.board_id.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "968580XREF".to_string());
    env.insert("boardid".to_string(), board_id);
    env.insert("tyDeviceType".to_string(), "NSD-G3000T".to_string());

    // Only allow `scratchpad` into `data_files` — never pass secrets!
    let mut data_files = BTreeMap::new();
    let mut pon_type = "XGS".to_string();
    if let Some(sp) = protect_files.get("scratchpad") {
        if let Some(wt) = parse_scratchpad_tlv(sp, "RdpaWanType") {
            let s = ascii_trimmed_from_bytes(&wt);
            if !s.is_empty() {
                pon_type = s;
            }
        }
        data_files.insert("scratchpad".to_string(), sp.clone());
    }
    env.insert("tyPONType".to_string(), pon_type);

    if let Some(ppm) = protect_files.get("pll_ppm_adj") {
        let s = ascii_trimmed_from_bytes(ppm);
        if !s.is_empty() {
            env.insert("pll_ppm_adj".to_string(), s);
        }
    }

    let bob_files = BTreeMap::new();
    build_factory_image(&env, &bob_files, &data_files, mac_override, timestamp_override)
}

/// Parse Broadcom `filestruct` container and return the payload for `wanted_name`.
fn extract_from_filestruct(raw: &[u8], wanted_name: &str) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    while pos + 4 <= raw.len() {
        let total_len = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        if total_len == 0 {
            break;
        }
        if total_len < 16 || pos + 4 + total_len > raw.len() {
            return Err(format!("Corrupt filestruct record length at 0x{pos:x}"));
        }
        let data_ptr = u32::from_be_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let data_len = u32::from_be_bytes(raw[pos + 8..pos + 12].try_into().unwrap()) as usize;
        let stored_hdr_crc = u32::from_be_bytes(raw[pos + 12..pos + 16].try_into().unwrap());
        let calc_hdr_crc = crc32_raw(&raw[pos..pos + 12], 0xFFFF_FFFF);
        if stored_hdr_crc != calc_hdr_crc {
            return Err(format!("filestruct hdr_crc mismatch at 0x{pos:x}"));
        }
        let name_start = pos + 16;
        let payload_start = pos + 8 + data_ptr;
        let payload_end = payload_start + data_len;
        if payload_end + 4 != pos + 4 + total_len {
            return Err(format!("filestruct framing error at 0x{pos:x}"));
        }
        let stored_data_crc = u32::from_be_bytes(raw[payload_end..payload_end + 4].try_into().unwrap());
        let calc_data_crc = crc32_raw(&raw[name_start..payload_end], 0xFFFF_FFFF);
        if stored_data_crc != calc_data_crc {
            return Err(format!("filestruct data_crc mismatch at 0x{pos:x}"));
        }
        let name_slice = &raw[name_start..payload_start];
        let name = c_string_lossy(name_slice);
        if name == wanted_name {
            return Ok(raw[payload_start..payload_end].to_vec());
        }
        pos += 4 + total_len;
    }
    Err(format!(
        "Entry \"{wanted_name}\" not found in filestruct container"
    ))
}

fn looks_like_filestruct(raw: &[u8]) -> bool {
    if raw.len() < 24 {
        return false;
    }
    let total_len = u32::from_be_bytes(raw[0..4].try_into().unwrap()) as usize;
    let data_ptr = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
    let stored_hdr_crc = u32::from_be_bytes(raw[12..16].try_into().unwrap());
    total_len >= 16
        && total_len + 4 <= raw.len()
        && data_ptr >= 9
        && data_ptr <= total_len
        && crc32_raw(&raw[0..12], 0xFFFF_FFFF) == stored_hdr_crc
}

fn decompress_vmlinux_lz(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() < 33 || &raw[12..16] != b"BRCM" {
        return Err("Invalid vmlinux.lz (missing 20-byte BRCM header)".to_string());
    }
    let comp_len = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let comp_type = u32::from_le_bytes(raw[16..20].try_into().unwrap());
    if comp_type != 0 {
        return Err(format!(
            "Unsupported vmlinux.lz compression type {comp_type} (expected 0 = LZMA)"
        ));
    }
    let stream = raw
        .get(20..20 + comp_len)
        .ok_or_else(|| "vmlinux.lz compressed payload truncated".to_string())?;
    lzma::decode_lzma_alone(stream, MAX_VMLINUX_UNCOMP)
}

fn resolve_vmlinux_image(input: &[u8]) -> Result<(&'static str, Vec<u8>), String> {
    // 1. Full 256 MiB NAND dump (SCFLMAPOK at 0x200000 or >= 149 MiB).
    if parse_flash_map_table(input).is_some()
        || (input.len() >= PART_KFS_2.0 + PART_KFS_2.1
            && input.get(PART_KFS_2.0..PART_KFS_2.0 + 4) == Some(b"UBI#"))
    {
        for (part_id, fallback, label) in [
            (10u32, PART_KFS_2, "256 MiB NAND dump (kfs_2 -> UBI -> filestruct_full.bin -> vmlinux.lz)"),
            (8u32, PART_KFS_1, "256 MiB NAND dump (kfs_1 -> UBI -> filestruct_full.bin -> vmlinux.lz)"),
        ] {
            if let Ok(part_slice) = slice_nand_partition(input, part_id, fallback) {
                if let Ok(ubi) = parse_ubi_image(part_slice) {
                    if let Some(fs_full) = ubi
                        .volume_bytes("filestruct_full.bin")
                        .or_else(|| ubi.volume_bytes_by_id(10))
                    {
                        if let Ok(vmlz) = extract_from_filestruct(fs_full, "vmlinux.lz") {
                            let img = decompress_vmlinux_lz(&vmlz)?;
                            return Ok((label, img));
                        }
                    }
                }
            }
        }
        return Err("NAND dump recognized, but failed extracting vmlinux.lz from kfs_2 / kfs_1".to_string());
    }

    // 2. Raw UBI partition dump (e.g., mtd10 kfs_2.ubi).
    if input.starts_with(b"UBI#")
        || (input.len() >= 0x40000 && input.get(0x20000..0x20004) == Some(b"UBI#"))
    {
        let ubi = parse_ubi_image(input)?;
        let fs_full = ubi
            .volume_bytes("filestruct_full.bin")
            .or_else(|| ubi.volume_bytes_by_id(10))
            .ok_or_else(|| "UBI image does not contain filestruct_full.bin (vol_id=10)".to_string())?;
        let vmlz = extract_from_filestruct(fs_full, "vmlinux.lz")?;
        let img = decompress_vmlinux_lz(&vmlz)?;
        return Ok(("UBI partition (filestruct_full.bin -> vmlinux.lz)", img));
    }

    // 3. Raw filestruct_full.bin.
    if looks_like_filestruct(input) {
        let vmlz = extract_from_filestruct(input, "vmlinux.lz")?;
        let img = decompress_vmlinux_lz(&vmlz)?;
        return Ok(("filestruct_full.bin (vmlinux.lz)", img));
    }

    // 4. Raw vmlinux.lz (20-byte BRCM header + LZMA-alone).
    if input.len() >= 33 && &input[12..16] == b"BRCM" {
        let img = decompress_vmlinux_lz(input)?;
        return Ok(("vmlinux.lz (BRCM + LZMA-alone)", img));
    }

    // 5. Raw ELF or uncompressed vmlinux Image.
    let kind = if input.starts_with(b"\x7fELF") {
        "vmlinux ELF"
    } else {
        "raw vmlinux Image"
    };
    Ok((kind, input.to_vec()))
}

fn match_blackfin_b0_version_tag(tail: &[u8]) -> Option<String> {
    let window = &tail[..tail.len().min(64)];
    for start in 0..window.len().min(16) {
        let sub = &window[start..];
        let end = sub.iter().position(|&b| b == 0).unwrap_or(sub.len());
        if end >= 11 {
            if let Ok(s) = std::str::from_utf8(&sub[..end]) {
                let lower = s.to_ascii_lowercase();
                if lower.starts_with("blackfin b0") || lower.starts_with("blackfin-b0") {
                    return Some(s.trim().to_string());
                }
            }
        }
    }
    None
}

fn scan_bcm84891l_b0(haystack: &[u8]) -> Result<ExtractedPhyBlob, String> {
    let mut pos = 0usize;
    while pos + BCM84891L_B0_EXPECTED_SIZE <= haystack.len() {
        let rel = match haystack[pos..]
            .windows(BLACKFIN_ARM_VECTORS.len())
            .position(|w| w == BLACKFIN_ARM_VECTORS)
        {
            Some(r) => r,
            None => break,
        };
        let off = pos + rel;

        // Verify Broadcom Blackfin internal magic 0xc0de512e at +0x44.
        if off + 0x48 <= haystack.len() {
            let magic = u32::from_le_bytes(haystack[off + 0x44..off + 0x48].try_into().unwrap());
            if magic == BLACKFIN_INTERNAL_MAGIC {
                // Determine candidate size: check Broadcom firmware_info descriptor at off - 0x18,
                // then also check canonical 294,720 B.
                let mut sizes = Vec::new();
                if off >= 0x18 {
                    let desc_sz =
                        u64::from_le_bytes(haystack[off - 0x18..off - 0x10].try_into().unwrap());
                    if (200_000..=350_000).contains(&desc_sz) {
                        sizes.push(desc_sz as usize);
                    }
                }
                if !sizes.contains(&BCM84891L_B0_EXPECTED_SIZE) {
                    sizes.push(BCM84891L_B0_EXPECTED_SIZE);
                }

                for sz in sizes {
                    if off + sz <= haystack.len() {
                        if let Some(version) = match_blackfin_b0_version_tag(&haystack[off + sz..]) {
                            let blob = haystack[off..off + sz].to_vec();
                            let crc32 = crc32_ieee(&blob);
                            let sha256 = sha256_hex(&blob);
                            return Ok(ExtractedPhyBlob {
                                filename: "bcm84891l_b0.bin",
                                version,
                                data: blob,
                                crc32,
                                sha256,
                            });
                        }
                    }
                }
            }
        }
        pos = off + 4;
    }

    Err("Could not locate BCM84891L Blackfin B0 firmware (ARM vectors + 0xc0de512e + \"Blackfin B0\" tag)".to_string())
}

fn scan_bcm6858_merlin(haystack: &[u8]) -> Result<ExtractedPhyBlob, String> {
    let mut pos = 0usize;
    while pos + BCM6858_MERLIN_EXPECTED_SIZE <= haystack.len() {
        let rel = match haystack[pos..]
            .windows(MERLIN_UCODE_SIG.len())
            .position(|w| w == MERLIN_UCODE_SIG)
        {
            Some(r) => r,
            None => break,
        };
        let off = pos + rel;
        let end = off + BCM6858_MERLIN_EXPECTED_SIZE;
        let blob = &haystack[off..end];
        let trailer_ok = blob[blob.len() - 8..]
            .windows(MERLIN_TRAILER_SIG.len())
            .any(|w| w == MERLIN_TRAILER_SIG);
        if trailer_ok {
            let data = blob.to_vec();
            let crc32 = crc32_ieee(&data);
            let sha256 = sha256_hex(&data);
            return Ok(ExtractedPhyBlob {
                filename: "bcm6858_merlin.bin",
                version: "BCM68580 Merlin Dual SerDes ucode (25504 B)".to_string(),
                data,
                crc32,
                sha256,
            });
        }
        pos = off + 4;
    }

    Err("Could not locate BCM68580 Merlin 10G SerDes microcode (25,504 B signature)".to_string())
}

/// Extract `bcm84891l_b0.bin` and `bcm6858_merlin.bin` directly from a user's stock
/// `vmlinux` ELF/Image, `vmlinux.lz`, `filestruct_full.bin`, `kfs_2` UBI, or 256 MiB NAND dump.
pub fn extract_phy_firmware_from_bytes(input: &[u8]) -> Result<ExtractedPhyFirmware, String> {
    let (source_kind, vmlinux) = resolve_vmlinux_image(input)?;
    let bcm84891l = scan_bcm84891l_b0(&vmlinux)?;
    let merlin = scan_bcm6858_merlin(&vmlinux)?;
    Ok(ExtractedPhyFirmware {
        source_kind,
        bcm84891l,
        merlin,
    })
}

/// Extract `bcm84891l_b0.bin` and `bcm6858_merlin.bin` and write them to `out_dir`.
pub fn extract_phy_firmware_to_dir(
    input: &[u8],
    out_dir: &Path,
) -> Result<ExtractedPhyFirmware, String> {
    let fw = extract_phy_firmware_from_bytes(input)?;
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("Failed creating {}: {e}", out_dir.display()))?;
    fs::write(out_dir.join(fw.bcm84891l.filename), &fw.bcm84891l.data).map_err(|e| {
        format!(
            "Failed writing {}: {e}",
            out_dir.join(fw.bcm84891l.filename).display()
        )
    })?;
    fs::write(out_dir.join(fw.merlin.filename), &fw.merlin.data).map_err(|e| {
        format!(
            "Failed writing {}: {e}",
            out_dir.join(fw.merlin.filename).display()
        )
    })?;
    Ok(fw)
}

fn resolve_wifi_nvram_bytes(path: &Path) -> Result<(&'static str, Vec<u8>), String> {
    if !path.exists() {
        return Err(format!("Wi-Fi NVRAM input not found: {}", path.display()));
    }
    if path.is_dir() {
        let files = load_volume_path(path)?;
        if let Some(b) = files.get(".kernel_nvram.setting") {
            return Ok(("protect directory (.kernel_nvram.setting)", b.clone()));
        }
        if let Some(b) = files.get("nvram_cfg.txt") {
            return Ok(("protect directory (nvram_cfg.txt)", b.clone()));
        }
        return Err(format!(
            "Directory {} contains neither .kernel_nvram.setting nor nvram_cfg.txt",
            path.display()
        ));
    }

    let raw = fs::read(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;

    // Full 256 MiB NAND dump -> mtd14 protect -> sc_ft_data
    if parse_flash_map_table(&raw).is_some()
        || (raw.len() >= PART_PROTECT.0 + PART_PROTECT.1
            && raw.get(PART_PROTECT.0..PART_PROTECT.0 + 4) == Some(b"UBI#"))
    {
        let prot = slice_nand_partition(&raw, 14, PART_PROTECT)?;
        let files = parse_protect_bytes(prot)?;
        if let Some(b) = files.get(".kernel_nvram.setting") {
            return Ok(("256 MiB NAND dump (mtd14 protect/.kernel_nvram.setting)", b.clone()));
        }
        if let Some(b) = files.get("nvram_cfg.txt") {
            return Ok(("256 MiB NAND dump (mtd14 protect/nvram_cfg.txt)", b.clone()));
        }
        return Err("NAND dump mtd14 protect lacks .kernel_nvram.setting / nvram_cfg.txt".to_string());
    }

    // Raw UBI (mtd14 protect) or UBIFS (sc_ft_data.ubifs)
    if raw.starts_with(b"UBI#")
        || raw.starts_with(b"\x31\x18\x10\x06")
        || (raw.len() >= 0x40000 && raw.get(0x20000..0x20004) == Some(b"UBI#"))
    {
        let files = parse_protect_bytes(&raw)?;
        if let Some(b) = files.get(".kernel_nvram.setting") {
            return Ok(("protect UBI/UBIFS (.kernel_nvram.setting)", b.clone()));
        }
        if let Some(b) = files.get("nvram_cfg.txt") {
            return Ok(("protect UBI/UBIFS (nvram_cfg.txt)", b.clone()));
        }
        return Err("protect UBI/UBIFS lacks .kernel_nvram.setting / nvram_cfg.txt".to_string());
    }

    Ok(("raw Broadcom NVRAM file", raw))
}

/// Convert Sony NSD-G3000T stock Wi-Fi NVRAM (`.kernel_nvram.setting`, `nvram_cfg.txt`,
/// or `968580XREF.nvm`) into Linux `brcmfmac` multi-device NVRAM text format.
///
/// Privacy-by-design: emits ONLY radio calibration keys prefixed `1:` (2.4 GHz `0x442a`)
/// and `2:` (5 GHz `0x442b`), remapping `devpath` for `brcmfmac`'s `domain_nr = pci_domain_nr + 1`
/// convention (`pcie0` domain 0 -> `pcie/1/1/`, `pcie2` domain 1 -> `pcie/2/1/`).
pub fn convert_g3000t_wifi_nvram(
    raw: &[u8],
    ccode_override: Option<&str>,
    mac_5g_override: Option<&str>,
    mac_2g_override: Option<&str>,
) -> Result<(String, usize, usize), String> {
    let text = String::from_utf8_lossy(raw).replace('\0', "\n");
    let mut sec1: BTreeMap<String, String> = BTreeMap::new();
    let mut sec2: BTreeMap<String, String> = BTreeMap::new();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let (target, subkey) = if let Some(sk) = k.strip_prefix("1:") {
            (&mut sec1, sk)
        } else if let Some(sk) = k.strip_prefix("2:") {
            (&mut sec2, sk)
        } else {
            continue;
        };

        // Drop stale stock devpath entries (e.g. 1:devpath1=sb/1/) and any non-RF secrets
        if subkey.starts_with("devpath")
            || subkey.to_ascii_lowercase().contains("psk")
            || subkey.to_ascii_lowercase().contains("pin")
            || subkey.to_ascii_lowercase().contains("pass")
            || subkey.to_ascii_lowercase().contains("key")
        {
            continue;
        }

        let val = if subkey == "ccode" {
            v.split('/').next().unwrap_or(v).trim().to_string()
        } else {
            v.trim().to_string()
        };
        target.insert(subkey.to_string(), val);
    }

    if sec1.is_empty() || sec2.is_empty() {
        return Err(format!(
            "Missing BCM43684 radio sections in NVRAM (1: has {} keys, 2: has {} keys)",
            sec1.len(),
            sec2.len()
        ));
    }

    if let Some(cc) = ccode_override.map(str::trim).filter(|s| !s.is_empty()) {
        sec1.insert("ccode".to_string(), cc.to_string());
        sec2.insert("ccode".to_string(), cc.to_string());
        sec1.insert("regrev".to_string(), "0".to_string());
        sec2.insert("regrev".to_string(), "0".to_string());
    }
    if let Some(m) = mac_2g_override.map(str::trim).filter(|s| !s.is_empty()) {
        sec1.insert("macaddr".to_string(), m.to_string());
    }
    if let Some(m) = mac_5g_override.map(str::trim).filter(|s| !s.is_empty()) {
        sec2.insert("macaddr".to_string(), m.to_string());
    }

    let mut out = String::with_capacity(24 * 1024);
    out.push_str("# Sony NSD-G3000T (BCM68580_B0) per-unit BCM43684B0 multi-device NVRAM\n");
    out.push_str("# pcie0 (domain 0, 0000:01:00.0, 5 GHz 0x442b) -> devpath2=pcie/1/1/\n");
    out.push_str("# pcie2 (domain 1, 0001:01:00.0, 2.4GHz 0x442a) -> devpath1=pcie/2/1/\n");
    out.push_str("devpath2=pcie/1/1/\n");
    out.push_str("devpath1=pcie/2/1/\n");
    for (k, v) in &sec1 {
        out.push_str(&format!("1:{k}={v}\n"));
    }
    for (k, v) in &sec2 {
        out.push_str(&format!("2:{k}={v}\n"));
    }

    Ok((out, sec1.len(), sec2.len()))
}

fn validate_bcm43684_rtecdc(fw: &[u8]) -> Result<String, String> {
    if !(BCM43684_FW_MIN_SIZE..=BCM43684_FW_MAX_SIZE).contains(&fw.len()) {
        return Err(format!(
            "Unexpected BCM43684 rtecdc.bin size {} bytes (expected {}..{} B)",
            fw.len(),
            BCM43684_FW_MIN_SIZE,
            BCM43684_FW_MAX_SIZE
        ));
    }
    let has_clm = fw.windows(8).any(|w| w == b"CLM DATA");
    let has_43684 = fw.windows(5).any(|w| w == b"43684");
    if !has_clm || !has_43684 {
        return Err("Input rtecdc.bin is missing BCM43684 / CLM DATA signatures".to_string());
    }
    // Try to locate version string like "17.10.188.55 (r806225)"
    if let Some(pos) = fw.windows(6).position(|w| w == b"17.10.") {
        let slice = &fw[pos..fw.len().min(pos + 40)];
        let end = slice
            .iter()
            .position(|&b| b == 0 || b == b'\n' || b == b'\r')
            .unwrap_or(slice.len());
        if let Ok(s) = std::str::from_utf8(&slice[..end]) {
            return Ok(s.trim().to_string());
        }
    }
    Ok("BCM43684B0 rtecdc.bin".to_string())
}

/// Extract & convert Sony NSD-G3000T Wi-Fi 6 NVRAM (and optionally validate/copy `rtecdc.bin`)
/// into `out_dir` as `brcmfmac43684-pcie.txt` and `brcmfmac43684-pcie.bin`.
pub fn extract_wifi_firmware_to_dir(
    nvram_path: &Path,
    rtecdc_path: Option<&Path>,
    ccode_override: Option<&str>,
    mac_5g_override: Option<&str>,
    mac_2g_override: Option<&str>,
    out_dir: &Path,
) -> Result<ExtractedWifiFirmware, String> {
    let (nvram_source_kind, raw_nv) = resolve_wifi_nvram_bytes(nvram_path)?;
    let (nvram_text, keys_2g, keys_5g) =
        convert_g3000t_wifi_nvram(&raw_nv, ccode_override, mac_5g_override, mac_2g_override)?;
    let nvram_sha256 = sha256_hex(nvram_text.as_bytes());

    fs::create_dir_all(out_dir)
        .map_err(|e| format!("Failed creating {}: {e}", out_dir.display()))?;
    let txt_dst = out_dir.join("brcmfmac43684-pcie.txt");
    fs::write(&txt_dst, nvram_text.as_bytes())
        .map_err(|e| format!("Failed writing {}: {e}", txt_dst.display()))?;

    let (fw_version, fw_size, fw_sha256, clm_size, clm_sha256, clm_countries) =
        if let Some(rp) = rtecdc_path {
            let fw = fs::read(rp).map_err(|e| format!("Failed reading {}: {e}", rp.display()))?;
            let ver = validate_bcm43684_rtecdc(&fw)?;
            let sha = sha256_hex(&fw);
            let bin_dst = out_dir.join("brcmfmac43684-pcie.bin");
            fs::write(&bin_dst, &fw)
                .map_err(|e| format!("Failed writing {}: {e}", bin_dst.display()))?;

            let clm_blob = generate_g3000t_clm_blob(&fw)?;
            let clm_sha = sha256_hex(&clm_blob);
            let clm_dst = out_dir.join("brcmfmac43684-pcie.clm_blob");
            fs::write(&clm_dst, &clm_blob)
                .map_err(|e| format!("Failed writing {}: {e}", clm_dst.display()))?;

            (
                Some(ver),
                Some(fw.len()),
                Some(sha),
                Some(clm_blob.len()),
                Some(clm_sha),
                Some(MULTI_COUNTRY_COUNT),
            )
        } else {
            (None, None, None, None, None, None)
        };

    Ok(ExtractedWifiFirmware {
        nvram_source_kind,
        nvram_text,
        nvram_sha256,
        keys_2g,
        keys_5g,
        fw_version,
        fw_size,
        fw_sha256,
        clm_size,
        clm_sha256,
        clm_countries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::{inspect_factory_image, FACTORY_IMAGE_SIZE, FLAG_PLL_PPM_ADJ, FLAG_SCRATCHPAD};

    fn make_synthetic_nvram(board_id: &str, mac: [u8; 6], num_macs: u32) -> Vec<u8> {
        let mut nv = vec![0u8; NVRAM_SIZE];
        nv[0..4].copy_from_slice(&6u32.to_le_bytes());
        nv[0x104..0x104 + board_id.len()].copy_from_slice(board_id.as_bytes());
        nv[0x11c..0x120].copy_from_slice(&num_macs.to_le_bytes());
        nv[0x120..0x126].copy_from_slice(&mac);
        let crc = crc32_raw(&nv, 0xFFFF_FFFF);
        nv[NVRAM_CRC_OFFSET..NVRAM_SIZE].copy_from_slice(&crc.to_le_bytes());
        nv
    }

    fn make_synthetic_scratchpad(wan_type: &str) -> Vec<u8> {
        let mut sp = vec![0u8; 8192];
        sp[0..8].copy_from_slice(b"gOGoBrCm");
        sp[8..12].copy_from_slice(&1u32.to_le_bytes());
        let off = 32;
        sp[off..off + 11].copy_from_slice(b"RdpaWanType");
        sp[off + 16..off + 20].copy_from_slice(&(wan_type.len() as u32).to_le_bytes());
        sp[off + 20..off + 20 + wan_type.len()].copy_from_slice(wan_type.as_bytes());
        sp
    }

    #[test]
    fn parses_nvram_and_mirrors_from_cferom() {
        let nv = make_synthetic_nvram("968580XREF", [0x02, 0x10, 0x20, 0x30, 0x40, 0x50], 11);
        let mut mtd0 = vec![0xffu8; 0x10_0000];
        mtd0[NVRAM_PRIMARY_OFFSET..NVRAM_PRIMARY_OFFSET + NVRAM_SIZE].copy_from_slice(&nv);
        // Place a fake `.rodata` literal that must be ignored + 2 valid mirrors.
        mtd0[0x232ca..0x232d2].copy_from_slice(NVRAM_MIRROR_MAGIC);
        for &m_off in &[0x31808usize, 0x51808usize] {
            mtd0[m_off - 8..m_off].copy_from_slice(NVRAM_MIRROR_MAGIC);
            mtd0[m_off..m_off + NVRAM_SIZE].copy_from_slice(&nv);
        }

        let scan = scan_cferom_nvram(&mtd0).unwrap();
        assert_eq!(scan.best.board_id, "968580XREF");
        assert_eq!(scan.best.mac_string(), "02:10:20:30:40:50");
        assert_eq!(scan.best.num_mac_addrs, 11);
        assert_eq!(scan.mirror_offsets, vec![0x31808, 0x51808]);
    }

    #[test]
    fn builds_privacy_safe_g3000t_factory_image_excluding_all_secrets() {
        let nv = parse_bcm_nvram_block(&make_synthetic_nvram(
            "968580XREF",
            [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            11,
        ))
        .unwrap();

        let mut protect = BTreeMap::new();
        protect.insert("mac_addr".to_string(), b"02AABBCCDDEE\n".to_vec());
        protect.insert("gpon_sn".to_string(), b"SYNTHGPON0000001".to_vec());
        protect.insert("pcba_sn".to_string(), b"S.SYN0AA0001".to_vec());
        protect.insert("scratchpad".to_string(), make_synthetic_scratchpad("XGS"));
        protect.insert("pll_ppm_adj".to_string(), b"12 -4\n\0\0".to_vec());

        // Inject synthetic secret canaries that MUST NEVER appear in factory.bin!
        let canaries: &[(&str, &[u8])] = &[
            ("customer_sn", b"NFSO_CANARY_CUSTOMER_SN"),
            ("uuid", b"CANARY-UUID-SECRET-9999"),
            ("newkey", b"-----BEGIN PRIVATE KEY-----\nCANARY_TLS_KEY"),
            ("wps_pin_2G", b"CANARY_WPS2G"),
            ("wps_pin_5G", b"CANARY_WPS5G"),
            ("wlan_psk_2G.encrypt", b"CANARY_PSK_2G_XX"),
            ("wlan_psk_5G.encrypt", b"CANARY_PSK_5G_XX"),
            ("zwave/dsk", b"CANARY_ZWAVE_DSK_1234567890"),
            (".kernel_nvram.setting", b"CANARY_KERNEL_NVRAM=1\n"),
        ];
        for &(k, v) in canaries {
            protect.insert(k.to_string(), v.to_vec());
        }

        let img = build_g3000t_factory_image(Some(&nv), &protect, None, None, Some(1_700_000_000))
            .unwrap();
        assert_eq!(img.len(), FACTORY_IMAGE_SIZE);

        let summary = inspect_factory_image(&img).unwrap();
        assert!(summary.valid);
        assert_eq!(summary.mac_string(), "02:aa:bb:cc:dd:ee");
        assert_eq!(summary.mac_count, 11);
        assert_eq!(summary.gpon_sn, "SYNTHGPON0000001");
        assert_eq!(summary.device_sn, "S.SYN0AA0001");
        assert_eq!(summary.board_id, "968580XREF");
        assert_eq!(summary.device_model, "NSD-G3000T");
        assert_eq!(summary.pon_type, "XGS");
        assert_eq!(summary.scratchpad_len, 8192);
        assert_eq!(summary.pll_ppm_adj, "12 -4");
        assert_ne!(summary.flags & FLAG_SCRATCHPAD, 0);
        assert_ne!(summary.flags & FLAG_PLL_PPM_ADJ, 0);

        for &(_, canary) in canaries {
            assert!(
                !img.windows(canary.len()).any(|w| w == canary),
                "Privacy violation: secret canary leaked into factory.bin!"
            );
        }
    }

    #[test]
    fn scans_synthetic_blackfin_b0_and_merlin_blobs() {
        let mut fake_vmlinux = vec![0u8; 700_000];

        // Put a decoy Longfin blob first to prove scanner skips it and finds Blackfin B0!
        let decoy_off = 0x1000;
        fake_vmlinux[decoy_off..decoy_off + 32].copy_from_slice(&BLACKFIN_ARM_VECTORS);
        fake_vmlinux[decoy_off + 0x44..decoy_off + 0x48]
            .copy_from_slice(&BLACKFIN_INTERNAL_MAGIC.to_le_bytes());
        fake_vmlinux[decoy_off + BCM84891L_B0_EXPECTED_SIZE..decoy_off + BCM84891L_B0_EXPECTED_SIZE + 20]
            .copy_from_slice(b"Longfin B0 v02-02-08");

        // Put real synthetic Blackfin B0 blob at 0x50000.
        let bf_off = 0x50000;
        fake_vmlinux[bf_off - 0x18..bf_off - 0x10]
            .copy_from_slice(&(BCM84891L_B0_EXPECTED_SIZE as u64).to_le_bytes());
        fake_vmlinux[bf_off..bf_off + 32].copy_from_slice(&BLACKFIN_ARM_VECTORS);
        fake_vmlinux[bf_off + 0x44..bf_off + 0x48]
            .copy_from_slice(&BLACKFIN_INTERNAL_MAGIC.to_le_bytes());
        fake_vmlinux[bf_off + 0x100..bf_off + 0x200].fill(0x5a);
        let ver_tag = b"Blackfin B0 v02-02-15\0";
        fake_vmlinux[bf_off + BCM84891L_B0_EXPECTED_SIZE..bf_off + BCM84891L_B0_EXPECTED_SIZE + ver_tag.len()]
            .copy_from_slice(ver_tag);

        // Put synthetic Merlin blob at 0x9c000.
        let m_off = 0x9c000;
        fake_vmlinux[m_off..m_off + 16].copy_from_slice(&MERLIN_UCODE_SIG);
        fake_vmlinux[m_off + 0x100..m_off + 0x200].fill(0xa5);
        fake_vmlinux[m_off + BCM6858_MERLIN_EXPECTED_SIZE - 5..m_off + BCM6858_MERLIN_EXPECTED_SIZE]
            .copy_from_slice(&MERLIN_TRAILER_SIG);

        let fw = extract_phy_firmware_from_bytes(&fake_vmlinux).unwrap();
        assert_eq!(fw.bcm84891l.data.len(), BCM84891L_B0_EXPECTED_SIZE);
        assert_eq!(fw.bcm84891l.version, "Blackfin B0 v02-02-15");
        assert_eq!(fw.bcm84891l.data[0x100], 0x5a);
        assert_eq!(fw.merlin.data.len(), BCM6858_MERLIN_EXPECTED_SIZE);
        assert_eq!(fw.merlin.data[0x100], 0xa5);
    }

    #[test]
    fn converts_g3000t_wifi_nvram_for_brcmfmac_and_excludes_secrets() {
        let sample = b"hapd_enable=1\0\
            1:devpath1=sb/1/\0\
            2:devpath2=sb/1/\0\
            devpath1=pcie/1/1/\0\
            devpath2=pcie/0/1/\0\
            1:devid=0x442a\0\
            1:ccode=JP/894\0\
            1:pa2ga0=0x202d,0xce90\0\
            1:wlan_psk=CANARY_SECRET\0\
            2:devid=0x442b\0\
            2:ccode=JP/894\0\
            2:pa5ga0=0x21e9,0xc370\0\
            wlan_psk_5G=CANARY_GLOBAL\0";

        let (txt, k2g, k5g) = convert_g3000t_wifi_nvram(sample, None, None, None).unwrap();
        assert_eq!(k2g, 3);
        assert_eq!(k5g, 3);
        assert!(txt.contains("devpath2=pcie/1/1/\n"));
        assert!(txt.contains("devpath1=pcie/2/1/\n"));
        assert!(txt.contains("1:ccode=JP\n"));
        assert!(txt.contains("2:ccode=JP\n"));
        assert!(!txt.contains("sb/1/"));
        assert!(!txt.contains("hapd_enable"));
        assert!(!txt.contains("CANARY"));
    }
}
