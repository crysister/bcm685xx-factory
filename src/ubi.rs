// SPDX-License-Identifier: GPL-2.0-or-later
//! Pure-Rust UBI container parser (extracts raw LEB byte streams by volume name
//! from a full `mtd` UBI partition dump such as Broadcom `image`).

use std::collections::BTreeMap;

use crate::crc::crc32_raw;

const UBI_CRC_SEED: u32 = 0xFFFF_FFFF;
const VTBL_VOL_ID: u32 = 0x7FFF_EFFF;
const VTBL_RECORD_SIZE: usize = 172;
const MAX_VOLUMES: usize = 128;

pub struct UbiVolume {
    pub vol_id: u32,
    pub data: Vec<u8>,
}

pub struct UbiImage {
    pub peb_size: usize,
    pub leb_size: usize,
    pub volumes: BTreeMap<String, UbiVolume>,
}

impl UbiImage {
    pub fn volume_bytes(&self, name: &str) -> Option<&[u8]> {
        self.volumes.get(name).map(|v| v.data.as_slice())
    }

    pub fn volume_bytes_by_id(&self, vol_id: u32) -> Option<&[u8]> {
        self.volumes
            .values()
            .find(|v| v.vol_id == vol_id)
            .map(|v| v.data.as_slice())
    }
}

fn be32(d: &[u8], off: usize) -> Result<u32, String> {
    let raw = d
        .get(off..off + 4)
        .ok_or_else(|| "image truncated in UBI header".to_string())?;
    Ok(u32::from_be_bytes(raw.try_into().unwrap()))
}

fn be64(d: &[u8], off: usize) -> Result<u64, String> {
    let raw = d
        .get(off..off + 8)
        .ok_or_else(|| "image truncated in UBI header".to_string())?;
    Ok(u64::from_be_bytes(raw.try_into().unwrap()))
}

fn check_ubi_crc(d: &[u8], expected: u32) -> Result<(), String> {
    let actual = crc32_raw(d, UBI_CRC_SEED);
    if actual != expected {
        return Err(format!(
            "UBI CRC mismatch: stored 0x{expected:08x}, calculated 0x{actual:08x}"
        ));
    }
    Ok(())
}

fn is_valid_ec_header(chunk: &[u8]) -> bool {
    if chunk.len() < 64 || !chunk.starts_with(b"UBI#") {
        return false;
    }
    let stored = u32::from_be_bytes(chunk[60..64].try_into().unwrap());
    crc32_raw(&chunk[..60], UBI_CRC_SEED) == stored
}

fn detect_peb_size(image: &[u8]) -> Result<usize, String> {
    // Scan 64 KiB-aligned offsets for CRC-valid UBI EC headers ("UBI#") and find
    // the exact power-of-two PEB stride (64 KiB..=1 MiB).
    let step = 1usize << 16; // 64 KiB
    let mut ec_offsets = Vec::new();
    let mut off = 0usize;
    while off + 64 <= image.len() && ec_offsets.len() < 16 {
        if is_valid_ec_header(&image[off..off + 64]) {
            ec_offsets.push(off);
        }
        off += step;
    }
    if ec_offsets.len() >= 2 {
        let min_diff = ec_offsets
            .windows(2)
            .map(|w| w[1] - w[0])
            .min()
            .unwrap();
        if let Some(s) = (16..=20)
            .map(|n| 1usize << n)
            .find(|&s| s == min_diff && image.len() >= s * 2 && image.len() % s == 0)
        {
            return Ok(s);
        }
        // Handle sparse bad blocks where min_diff is a multiple of peb_size:
        // pick the largest power-of-two <= min_diff dividing all offsets and image.len().
        if let Some(s) = (16..=20)
            .rev()
            .map(|n| 1usize << n)
            .find(|&s| {
                s <= min_diff
                    && image.len() >= s * 2
                    && image.len() % s == 0
                    && ec_offsets.iter().all(|&o| o % s == 0)
            })
        {
            return Ok(s);
        }
    }
    (16..=20)
        .map(|n| 1usize << n)
        .find(|&s| {
            image.len() >= s * 2
                && image.len() % s == 0
                && is_valid_ec_header(&image[..64])
                && is_valid_ec_header(&image[s..s + 64])
        })
        .ok_or_else(|| {
            "cannot determine UBI PEB erase-block size (expected 64 KiB..1 MiB)".to_string()
        })
}

pub fn parse_ubi_image(image: &[u8]) -> Result<UbiImage, String> {
    let peb_size = detect_peb_size(image)?;

    let mut blocks: BTreeMap<(u32, u32), (u64, u8, usize, u32, Vec<u8>)> = BTreeMap::new();
    let mut leb_size = 0usize;

    for chunk in image.chunks_exact(peb_size) {
        if chunk.iter().all(|&b| b == 0xFF) {
            continue;
        }
        if !chunk.starts_with(b"UBI#") {
            continue;
        }
        if check_ubi_crc(&chunk[..60], be32(chunk, 60)?).is_err() {
            continue;
        }
        let vid_offset = be32(chunk, 16)? as usize;
        let data_offset = be32(chunk, 20)? as usize;
        if vid_offset >= peb_size || data_offset > peb_size || vid_offset + 64 > peb_size {
            continue;
        }
        let vid = &chunk[vid_offset..vid_offset + 64];
        if vid.iter().all(|&b| b == 0xFF) || !vid.starts_with(b"UBI!") {
            continue;
        }
        if check_ubi_crc(&vid[..60], be32(vid, 60)?).is_err() {
            continue;
        }
        let vol_type = vid[5];
        let vol_id = be32(vid, 8)?;
        let lnum = be32(vid, 12)?;
        let data_size = be32(vid, 20)? as usize;
        let used_ebs = be32(vid, 24)?;
        let payload = chunk[data_offset..].to_vec();
        if leb_size == 0 {
            leb_size = payload.len();
        }
        // Validate data CRC on copy-flag or static volumes (vol_type == 2).
        if vid[6] != 0 || vol_type == 2 {
            let sz = data_size.min(payload.len());
            if check_ubi_crc(&payload[..sz], be32(vid, 32)?).is_err() {
                continue;
            }
        }
        let seq = be64(vid, 40)?;
        match blocks.get(&(vol_id, lnum)) {
            Some((old, _, _, _, _)) if *old > seq => {}
            _ => {
                blocks.insert((vol_id, lnum), (seq, vol_type, data_size, used_ebs, payload));
            }
        }
    }

    if leb_size == 0 {
        return Err("UBI container contains no valid LEB data blocks".to_string());
    }

    let table = blocks
        .get(&(VTBL_VOL_ID, 0))
        .or_else(|| blocks.get(&(VTBL_VOL_ID, 1)))
        .ok_or_else(|| "UBI volume table (0x7fffefff) is missing".to_string())?
        .4
        .clone();

    let mut volumes = BTreeMap::new();
    for (index, rec) in table.chunks_exact(VTBL_RECORD_SIZE).take(MAX_VOLUMES).enumerate() {
        let reserved = i32::from_be_bytes(rec[0..4].try_into().unwrap());
        if reserved <= 0 {
            continue;
        }
        if check_ubi_crc(&rec[..168], be32(rec, 168)?).is_err() {
            continue;
        }
        let name_len = u16::from_be_bytes(rec[14..16].try_into().unwrap()) as usize;
        if name_len == 0 || name_len > 128 {
            continue;
        }
        let Ok(name) = std::str::from_utf8(&rec[16..16 + name_len]) else {
            continue;
        };
        let vol_type = rec[12];
        let mut data = Vec::with_capacity(reserved as usize * leb_size);
        let mut ok = true;
        if vol_type == 2 {
            // Static volume: reconstruct exact `used_ebs` LEBs, trimming each LEB to `data_size`.
            let used_ebs = blocks
                .get(&(index as u32, 0))
                .map(|b| b.3)
                .unwrap_or(0);
            for lnum in 0..used_ebs {
                if let Some((_, _, data_size, _, payload)) = blocks.get(&(index as u32, lnum)) {
                    let take = if *data_size > 0 {
                        (*data_size).min(payload.len())
                    } else {
                        payload.len()
                    };
                    data.extend_from_slice(&payload[..take]);
                } else {
                    ok = false;
                    break;
                }
            }
        } else {
            for lnum in 0..(reserved as u32) {
                if let Some((_, _, _, _, payload)) = blocks.get(&(index as u32, lnum)) {
                    data.extend_from_slice(payload);
                } else if vol_type == 1 {
                    // Dynamic volume unmapped LEB -> pad 0xFF
                    data.resize(data.len() + leb_size, 0xFF);
                } else {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            volumes.insert(
                name.to_string(),
                UbiVolume {
                    vol_id: index as u32,
                    data,
                },
            );
        }
    }

    Ok(UbiImage {
        peb_size,
        leb_size,
        volumes,
    })
}
