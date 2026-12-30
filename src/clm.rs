// SPDX-License-Identifier: GPL-2.0-or-later
//! Zero-blob Broadcom CLM v27.1 + BLOB container generator for Sony NSD-G3000T
//! (dual BCM43684B0 Wi-Fi 6).
//!
//! Produces byte-for-byte identical output to the on-device C utility
//! `g3000t-gen-clm`: reads the user's locally-extracted stock `rtecdc.bin`
//! (`SONY.v0` CLM v27.1), preserves Sony's hardware-calibrated PA TX power
//! tables and `JP/0` + `JP/894` baselines, and appends multi-country tables
//! (unlocking 5 GHz UNII-3 ch 149-165 and 38+ regulatory domains) wrapped in
//! Broadcom's `BLOB` download container with IEEE 802.3 CRC-32 checksums and
//! chip ID `0xaaa4`.

use crate::crc::crc32_ieee;

const CLM_HEADER_SIZE: usize = 0x68;
const CLM_REG_FIELDS: usize = 154;
const CLM_REG_FLAGS_IDX: usize = 13;
const CLM_REG_FLAGS2_IDX: usize = 48;
const CLM_EXPECTED_MAJOR: u16 = 27;
const CLM_EXPECTED_MINOR: u16 = 1;
const CLM_EXPECTED_FLAGS: u32 = 0x84c1_34ff;
const CLM_EXPECTED_FLAGS2: u32 = 0x004a_d984;
const BCM43684_CHIP_ID: u32 = 0x0000_aaa4;

const BLOB_HDR_FIXED: usize = 0x14;
const BLOB_SEC_SIZE: usize = 0x14;
const BLOB_NUM_SECS: u32 = 2;
const BLOB_HDR_LEN: usize = BLOB_HDR_FIXED + (BLOB_NUM_SECS as usize) * BLOB_SEC_SIZE;

const LOC5G_DFS_NONE: u8 = 0x00;
const LOC5G_DFS_EU: u8 = 0x01;
const LOC5G_DFS_US: u8 = 0x02;
const LOC5G_DFS_TW: u8 = 0x03;

#[derive(Copy, Clone)]
struct CountrySpec {
    cc: [u8; 2],
    rev: u16,
    loc2g: u8,
    loc5g: u8,
    ht2g: u8,
    ht5g: u8,
    flags: u8,
}

const COUNTRIES: &[CountrySpec] = &[
    CountrySpec { cc: *b"#a", rev: 0,   loc2g: 0, loc5g: 7, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"00", rev: 0,   loc2g: 0, loc5g: 7, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"AT", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"AU", rev: 0,   loc2g: 0, loc5g: 3, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"BE", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"BR", rev: 0,   loc2g: 0, loc5g: 3, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"CA", rev: 0,   loc2g: 2, loc5g: 3, ht2g: 2, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"CH", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"CN", rev: 0,   loc2g: 0, loc5g: 2, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"CZ", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"DE", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"DK", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"E0", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"ES", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"FI", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"FR", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"GB", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"HK", rev: 0,   loc2g: 0, loc5g: 3, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"ID", rev: 0,   loc2g: 0, loc5g: 2, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"IE", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"IN", rev: 0,   loc2g: 0, loc5g: 3, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"IT", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"JP", rev: 0,   loc2g: 0, loc5g: 0, ht2g: 1, ht5g: 1, flags: 0x09 },
    CountrySpec { cc: *b"JP", rev: 894, loc2g: 1, loc5g: 1, ht2g: 0, ht5g: 0, flags: 0x09 },
    CountrySpec { cc: *b"KR", rev: 0,   loc2g: 0, loc5g: 6, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"MX", rev: 0,   loc2g: 2, loc5g: 3, ht2g: 2, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"MY", rev: 0,   loc2g: 0, loc5g: 3, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"NL", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"NO", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"NZ", rev: 0,   loc2g: 0, loc5g: 3, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"PH", rev: 0,   loc2g: 0, loc5g: 3, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"PL", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"PT", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"RU", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"SE", rev: 0,   loc2g: 3, loc5g: 5, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"SG", rev: 0,   loc2g: 0, loc5g: 3, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"TH", rev: 0,   loc2g: 0, loc5g: 3, ht2g: 0, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"TW", rev: 0,   loc2g: 2, loc5g: 4, ht2g: 2, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"US", rev: 0,   loc2g: 2, loc5g: 3, ht2g: 2, ht5g: 2, flags: 0x00 },
    CountrySpec { cc: *b"VN", rev: 0,   loc2g: 0, loc5g: 3, ht2g: 0, ht5g: 2, flags: 0x00 },
];

pub const MULTI_COUNTRY_COUNT: usize = COUNTRIES.len();

fn rd16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn wr32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn align4(v: &mut Vec<u8>) {
    while (v.len() & 3) != 0 {
        v.push(0);
    }
}

fn measure_ht_locale(fw: &[u8], limit: usize, start: usize) -> Result<usize, String> {
    let mut off = start;
    for _ in 0..32 {
        if off >= limit {
            return Err("HT locale truncated at section header".to_string());
        }
        let flags = fw[off];
        if (flags & 0x80) != 0 {
            if off + 1 >= limit {
                return Err("HT locale truncated at ext header".to_string());
            }
            off += if (fw[off + 1] & 0x80) != 0 { 3 } else { 2 };
        } else {
            off += 1;
        }
        if off >= limit {
            return Err("HT locale truncated at nrec".to_string());
        }
        let rec_sz = (((flags >> 4) & 3) as usize) + 3;
        let nrec = fw[off] as usize;
        off += 1;
        if off + nrec * rec_sz > limit {
            return Err("HT locale truncated in records".to_string());
        }
        off += nrec * rec_sz;
        if (flags & 0x04) == 0 {
            return Ok(off - start);
        }
    }
    Err("HT locale exceeded 32 sections".to_string())
}

fn emit_loc2g_ht_fcc(out: &mut Vec<u8>, src: &[u8]) -> Result<(), String> {
    let mut off = 0;
    while off < src.len() {
        let flags = src[off];
        let hdr_len = if (flags & 0x80) != 0 {
            if (src[off + 1] & 0x80) != 0 { 3 } else { 2 }
        } else {
            1
        };
        out.extend_from_slice(&src[off..off + hdr_len]);
        off += hdr_len;
        let rec_sz = (((flags >> 4) & 3) as usize) + 3;
        let nrec = src[off] as usize;
        off += 1;
        out.push(nrec as u8);
        for _ in 0..nrec {
            let mut rec = src[off..off + rec_sz].to_vec();
            off += rec_sz;
            if rec[1] == 0 {
                rec[1] = 1;
            }
            out.extend_from_slice(&rec);
        }
        if (flags & 0x04) == 0 {
            break;
        }
    }
    if off == src.len() {
        Ok(())
    } else {
        Err("2G HT locale length mismatch".to_string())
    }
}

fn emit_loc5g_ht_ext(out: &mut Vec<u8>, src: &[u8]) -> Result<(), String> {
    let mut off = 0;
    while off < src.len() {
        let flags = src[off];
        let hdr_len = if (flags & 0x80) != 0 {
            if (src[off + 1] & 0x80) != 0 { 3 } else { 2 }
        } else {
            1
        };
        out.extend_from_slice(&src[off..off + hdr_len]);
        off += hdr_len;

        let rec_sz = (((flags >> 4) & 3) as usize) + 3;
        let nrec = src[off] as usize;
        off += 1;
        let bw_key = flags & 0x49;
        let clone_map: Option<(u8, u8)> = match bw_key {
            0x00 => Some((4, 5)), // 20 MHz: r4 (100-144) -> r5 (149-165)
            0x01 => Some((2, 3)), // 40 MHz: r2 (102-142) -> r3 (151-159)
            0x08 => Some((2, 3)), // 80 MHz: r2 (106-138) -> r3 (155-155)
            _ => None,
        };

        let extra = if let Some((match_rng, _)) = clone_map {
            (0..nrec)
                .filter(|&i| src[off + i * rec_sz + 1] == match_rng)
                .count()
        } else {
            0
        };
        if nrec + extra > 255 {
            return Err("5G HT section overflow".to_string());
        }
        out.push((nrec + extra) as u8);
        out.extend_from_slice(&src[off..off + nrec * rec_sz]);
        if let Some((match_rng, new_rng)) = clone_map {
            for i in 0..nrec {
                let r = &src[off + i * rec_sz..off + (i + 1) * rec_sz];
                if r[1] == match_rng {
                    let mut rec = r.to_vec();
                    rec[1] = new_rng;
                    out.extend_from_slice(&rec);
                }
            }
        }
        off += nrec * rec_sz;
        if (flags & 0x04) == 0 {
            break;
        }
    }
    if off == src.len() {
        Ok(())
    } else {
        Err("5G HT locale length mismatch".to_string())
    }
}

fn emit_loc5g_base(
    out: &mut Vec<u8>,
    valid_idx: u8,
    flags: u8,
    pub_pwr: &[u8],
    rng: &[u8],
    tx_pwr: &[u8],
    rs_5g: u8,
) {
    let n = pub_pwr.len();
    out.push(valid_idx);
    out.push(flags);
    out.push(0xff);
    out.push(n as u8);
    for i in 0..n {
        out.push(pub_pwr[i]);
        out.push(rng[i]);
    }
    out.push(0x00);
    out.push(n as u8);
    for i in 0..n {
        out.push(tx_pwr[i]);
        out.push(rng[i]);
        out.push(rs_5g);
    }
}

fn relocate_ptr_at(
    sec0: &mut [u8],
    sec0_base_end: usize,
    clm_min: u32,
    clm_max: u32,
    orig_off: u32,
) -> Result<(), String> {
    if orig_off < clm_min || orig_off + 4 > clm_max {
        return Err(format!("pointer site 0x{orig_off:x} outside [0x{clm_min:x}, 0x{clm_max:x})"));
    }
    let dst_off = CLM_HEADER_SIZE + (orig_off - clm_min) as usize;
    if dst_off + 4 > sec0_base_end {
        return Err(format!("reloc dst_off 0x{dst_off:x} out of bounds"));
    }
    let val = rd32(sec0, dst_off);
    if val < clm_min || val > clm_max {
        return Err(format!("pointer value 0x{val:x} outside [0x{clm_min:x}, 0x{clm_max:x}]"));
    }
    wr32(sec0, dst_off, (CLM_HEADER_SIZE as u32) + (val - clm_min));
    Ok(())
}

/// Generate a multi-country `brcmfmac43684-pcie.clm_blob` directly from a
/// locally-extracted Sony NSD-G3000T `brcmfmac43684-pcie.bin` (`rtecdc.bin`).
pub fn generate_g3000t_clm_blob(fw: &[u8]) -> Result<Vec<u8>, String> {
    let hdr_off = (0..fw.len().saturating_sub(CLM_HEADER_SIZE))
        .find(|&i| {
            &fw[i..i + 10] == b"CLM DATA\0\0"
                && rd16(fw, i + 10) == CLM_EXPECTED_MAJOR
                && rd16(fw, i + 12) == CLM_EXPECTED_MINOR
        })
        .ok_or_else(|| "CLM DATA v27.1 header not found in rtecdc.bin".to_string())?;

    let self_ptr = rd32(fw, hdr_off + 0x2c);
    let reg_ptr = rd32(fw, hdr_off + 0x30);
    if self_ptr as usize != hdr_off || (reg_ptr as usize) + CLM_REG_FIELDS * 4 > fw.len() {
        return Err(format!(
            "Unexpected CLM pointers self_ptr=0x{self_ptr:x} reg_ptr=0x{reg_ptr:x}"
        ));
    }

    let mut reg = [0u32; CLM_REG_FIELDS];
    for (i, slot) in reg.iter_mut().enumerate() {
        *slot = rd32(fw, (reg_ptr as usize) + i * 4);
    }
    if reg[CLM_REG_FLAGS_IDX] != CLM_EXPECTED_FLAGS
        || reg[CLM_REG_FLAGS2_IDX] != CLM_EXPECTED_FLAGS2
    {
        return Err(format!(
            "Unexpected CLM flags 0x{:08x} / 0x{:08x}",
            reg[CLM_REG_FLAGS_IDX], reg[CLM_REG_FLAGS2_IDX]
        ));
    }

    let mut clm_min = (hdr_off as u32).min(reg_ptr);
    let mut clm_max = ((hdr_off + CLM_HEADER_SIZE) as u32)
        .max(reg_ptr + (CLM_REG_FIELDS as u32) * 4);

    for (i, &val) in reg.iter().enumerate() {
        if i == CLM_REG_FLAGS_IDX || i == CLM_REG_FLAGS2_IDX || val == 0 {
            continue;
        }
        if (val as usize) >= fw.len() {
            return Err(format!("Out-of-range reg[{i}]=0x{val:x}"));
        }
        clm_min = clm_min.min(val);
        clm_max = clm_max.max(val + 4);
    }

    const LVL1_FIELDS: &[usize] = &[0, 1, 10, 25, 26, 27, 28, 106, 107, 108, 109];
    for &fi in LVL1_FIELDS {
        let p = reg[fi];
        if p == 0 {
            continue;
        }
        clm_max = clm_max.max(p + 8);
        let cnt = rd32(fw, p as usize);
        let sub = rd32(fw, p as usize + 4);
        if sub == 0 {
            continue;
        }
        let elem_sz = if fi == 10 { 9 } else { 3 };
        clm_min = clm_min.min(sub);
        clm_max = clm_max.max(sub + cnt * elem_sz);
    }

    const LVL2_FIELDS: &[usize] = &[14, 15, 46, 47, 132, 133, 134];
    for &fi in LVL2_FIELDS {
        let p = reg[fi];
        if p == 0 {
            continue;
        }
        clm_max = clm_max.max(p + 8);
        let cnt = rd32(fw, p as usize);
        let sub = rd32(fw, p as usize + 4);
        if sub == 0 {
            continue;
        }
        clm_min = clm_min.min(sub);
        clm_max = clm_max.max(sub + cnt * 8);
        for j in 0..cnt {
            let ssub = rd32(fw, (sub + j * 8 + 4) as usize);
            if ssub != 0 {
                clm_min = clm_min.min(ssub);
                clm_max = clm_max.max(ssub + 16);
            }
        }
    }

    if reg[24] != 0 {
        let start = reg[24] as usize;
        let max_scan = fw.len().min(start + 64);
        let slen = fw[start..max_scan]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(max_scan - start)
            + 1;
        clm_max = clm_max.max(reg[24] + slen as u32);
    }

    clm_max = (clm_max + 3) & !3;
    if (clm_min & 3) != 0 || (clm_max as usize) > fw.len() || clm_max <= clm_min {
        return Err(format!("Invalid CLM bounds [0x{clm_min:x}, 0x{clm_max:x})"));
    }

    let loc2g_len = 17usize;
    let loc5g_len = 16usize;
    let r6 = reg[6] as usize;
    let r7 = reg[7] as usize;
    let r8 = reg[8] as usize;
    let r9 = reg[9] as usize;
    if r6 + 2 * loc2g_len > clm_max as usize || r7 + 2 * loc5g_len > clm_max as usize {
        return Err("Sony base locale out of bounds".to_string());
    }
    let sony_loc2g = &fw[r6..r6 + 2 * loc2g_len];
    let sony_loc5g = &fw[r7..r7 + 2 * loc5g_len];
    if sony_loc2g[3] != 1 || sony_loc2g[7] != 3 || sony_loc5g[3] != 2 || sony_loc5g[9] != 2 {
        return Err("Unexpected Sony base locale format".to_string());
    }
    let ht2g_0_len = measure_ht_locale(fw, clm_max as usize, r8)?;
    let ht2g_1_len = measure_ht_locale(fw, clm_max as usize, r8 + ht2g_0_len)?;
    let ht5g_0_len = measure_ht_locale(fw, clm_max as usize, r9)?;
    let ht5g_1_len = measure_ht_locale(fw, clm_max as usize, r9 + ht5g_0_len)?;

    let new_reg_off = (CLM_HEADER_SIZE as u32) + (reg_ptr - clm_min);
    let mut hdr = [0u8; CLM_HEADER_SIZE];
    hdr.copy_from_slice(&fw[hdr_off..hdr_off + CLM_HEADER_SIZE]);
    hdr[0x0e..0x22].fill(0);
    hdr[0x0e..0x0e + 9].copy_from_slice(b"G3000T.v1");
    wr32(&mut hdr, 0x2c, 0);
    wr32(&mut hdr, 0x30, new_reg_off);
    hdr[0x48..0x68].fill(0);
    hdr[0x48..0x48 + 14].copy_from_slice(b"g3000t-gen-clm");

    let mut sec0 = Vec::with_capacity(8192);
    sec0.extend_from_slice(&hdr);
    sec0.extend_from_slice(&fw[clm_min as usize..clm_max as usize]);
    let sec0_base_end = sec0.len();

    for (i, &val) in reg.iter().enumerate() {
        if i == CLM_REG_FLAGS_IDX || i == CLM_REG_FLAGS2_IDX || val == 0 {
            continue;
        }
        relocate_ptr_at(&mut sec0, sec0_base_end, clm_min, clm_max, reg_ptr + (i as u32) * 4)?;
    }
    relocate_ptr_at(&mut sec0, sec0_base_end, clm_min, clm_max, hdr_off as u32 + 0x2c)?;
    relocate_ptr_at(&mut sec0, sec0_base_end, clm_min, clm_max, hdr_off as u32 + 0x30)?;
    for &fi in LVL1_FIELDS {
        let p = reg[fi];
        if p != 0 && rd32(fw, p as usize + 4) != 0 {
            relocate_ptr_at(&mut sec0, sec0_base_end, clm_min, clm_max, p + 4)?;
        }
    }
    for &fi in LVL2_FIELDS {
        let p = reg[fi];
        if p == 0 {
            continue;
        }
        let cnt = rd32(fw, p as usize);
        let sub = rd32(fw, p as usize + 4);
        if sub != 0 {
            relocate_ptr_at(&mut sec0, sec0_base_end, clm_min, clm_max, p + 4)?;
            for j in 0..cnt {
                if rd32(fw, (sub + j * 8 + 4) as usize) != 0 {
                    relocate_ptr_at(&mut sec0, sec0_base_end, clm_min, clm_max, sub + j * 8 + 4)?;
                }
            }
        }
    }

    wr32(&mut sec0, new_reg_off as usize + 49 * 4, 0x0e);
    wr32(&mut sec0, new_reg_off as usize + 50 * 4, 0x48);

    // (a) f1_valid_5g_20
    align4(&mut sec0);
    let off_f1_arr = sec0.len() as u32;
    sec0.extend_from_slice(&[36, 64, 4, 100, 144, 4, 149, 165, 4]);
    align4(&mut sec0);
    let off_f1_desc = sec0.len() as u32;
    sec0.extend_from_slice(&3u32.to_le_bytes());
    sec0.extend_from_slice(&off_f1_arr.to_le_bytes());
    wr32(&mut sec0, new_reg_off as usize + 1 * 4, off_f1_desc);

    // (b) Channel ranges: f88, f89, f2, f16, f17
    let off_f88 = sec0.len() as u32;
    sec0.extend_from_slice(&[1, 13, 1, 11]);
    let off_f89 = sec0.len() as u32;
    sec0.extend_from_slice(&[3, 11, 3, 9]);
    let off_f2 = sec0.len() as u32;
    sec0.extend_from_slice(&[36, 44, 36, 64, 48, 52, 56, 64, 100, 144, 149, 165, 100, 140]);
    let off_f16 = sec0.len() as u32;
    sec0.extend_from_slice(&[38, 62, 38, 175, 102, 142, 151, 159]);
    let off_f17 = sec0.len() as u32;
    sec0.extend_from_slice(&[42, 58, 42, 171, 106, 138, 155, 155]);

    wr32(&mut sec0, new_reg_off as usize + 88 * 4, off_f88);
    wr32(&mut sec0, new_reg_off as usize + 89 * 4, off_f89);
    wr32(&mut sec0, new_reg_off as usize + 2 * 4, off_f2);
    wr32(&mut sec0, new_reg_off as usize + 16 * 4, off_f16);
    wr32(&mut sec0, new_reg_off as usize + 17 * 4, off_f17);

    // (c) f4_valid_channels_20
    let off_f4 = sec0.len() as u32;
    sec0.extend_from_slice(&[
        1, 0,
        2, 1, 4,
        1, 1,
        3, 1, 4, 5,
        2, 1, 5,
        2, 1, 6,
        3, 1, 6, 5,
    ]);
    wr32(&mut sec0, new_reg_off as usize + 4 * 4, off_f4);

    // (d) f6_loc2g_base
    let off_f6 = sec0.len() as u32;
    sec0.extend_from_slice(sony_loc2g);
    let mut loc2g_fcc = [0u8; 17];
    loc2g_fcc.copy_from_slice(&sony_loc2g[..17]);
    loc2g_fcc[0] = 2;
    loc2g_fcc[5] = 1;
    loc2g_fcc[9] = 1;
    loc2g_fcc[12] = 1;
    loc2g_fcc[15] = 1;
    sec0.extend_from_slice(&loc2g_fcc);

    let mut loc2g_etsi = [0u8; 17];
    loc2g_etsi.copy_from_slice(&sony_loc2g[..17]);
    loc2g_etsi[4] = loc2g_etsi[4].min(0x14);
    loc2g_etsi[8] = loc2g_etsi[8].min(0x50);
    loc2g_etsi[11] = loc2g_etsi[11].min(0x50);
    loc2g_etsi[14] = loc2g_etsi[14].min(0x50);
    sec0.extend_from_slice(&loc2g_etsi);
    wr32(&mut sec0, new_reg_off as usize + 6 * 4, off_f6);

    // (e) f7_loc5g_base
    let off_f7 = sec0.len() as u32;
    sec0.extend_from_slice(sony_loc5g);
    let pub_lo = sony_loc5g[4];
    let pub_hi = sony_loc5g[6];
    let tx_lo = sony_loc5g[10];
    let tx_hi = sony_loc5g[13];
    let rs_5g = sony_loc5g[12];
    let pub_srd = pub_hi.min(14);
    let tx_srd = tx_hi.min(56);

    emit_loc5g_base(&mut sec0, 4, LOC5G_DFS_US, &[pub_lo, pub_hi], &[1, 5], &[tx_lo, tx_hi], rs_5g);
    emit_loc5g_base(&mut sec0, 3, LOC5G_DFS_US, &[pub_lo, pub_hi, pub_hi], &[1, 4, 5], &[tx_lo, tx_hi, tx_hi], rs_5g);
    emit_loc5g_base(&mut sec0, 3, LOC5G_DFS_TW, &[pub_lo, pub_hi, pub_hi], &[1, 4, 5], &[tx_lo, tx_hi, tx_hi], rs_5g);
    emit_loc5g_base(&mut sec0, 6, LOC5G_DFS_EU, &[pub_lo, pub_hi, pub_srd], &[1, 6, 5], &[tx_lo, tx_hi, tx_srd], rs_5g);
    emit_loc5g_base(&mut sec0, 6, LOC5G_DFS_EU, &[pub_lo, pub_hi, pub_hi], &[1, 6, 5], &[tx_lo, tx_hi, tx_hi], rs_5g);
    emit_loc5g_base(&mut sec0, 3, LOC5G_DFS_NONE, &[pub_lo, pub_hi, pub_hi], &[1, 4, 5], &[tx_lo, tx_hi, tx_hi], rs_5g);
    wr32(&mut sec0, new_reg_off as usize + 7 * 4, off_f7);

    // (f) f8_loc2g_ht
    let off_f8 = sec0.len() as u32;
    sec0.extend_from_slice(&fw[r8..r8 + ht2g_0_len + ht2g_1_len]);
    emit_loc2g_ht_fcc(&mut sec0, &fw[r8..r8 + ht2g_0_len])?;
    wr32(&mut sec0, new_reg_off as usize + 8 * 4, off_f8);

    // (g) f9_loc5g_ht
    let off_f9 = sec0.len() as u32;
    sec0.extend_from_slice(&fw[r9..r9 + ht5g_0_len + ht5g_1_len]);
    emit_loc5g_ht_ext(&mut sec0, &fw[r9..r9 + ht5g_0_len])?;
    wr32(&mut sec0, new_reg_off as usize + 9 * 4, off_f9);

    // (h) f10_countries
    align4(&mut sec0);
    let off_f10_arr = sec0.len() as u32;
    for c in COUNTRIES {
        sec0.extend_from_slice(&[
            c.cc[0],
            c.cc[1],
            (c.rev & 0xff) as u8,
            c.loc2g,
            c.loc5g,
            c.ht2g,
            c.ht5g,
            ((c.rev >> 8) & 0xff) as u8,
            c.flags,
        ]);
    }
    align4(&mut sec0);
    let off_f10_desc = sec0.len() as u32;
    sec0.extend_from_slice(&(COUNTRIES.len() as u32).to_le_bytes());
    sec0.extend_from_slice(&off_f10_arr.to_le_bytes());
    wr32(&mut sec0, new_reg_off as usize + 10 * 4, off_f10_desc);

    align4(&mut sec0);

    // Wrap in Broadcom BLOB container
    let sec1 = BCM43684_CHIP_ID.to_le_bytes();
    let sec0_crc = crc32_ieee(&sec0);
    let sec1_crc = crc32_ieee(&sec1);

    let mut bhdr = [0u8; BLOB_HDR_LEN];
    bhdr[0..4].copy_from_slice(b"BLOB");
    wr32(&mut bhdr, 0x04, BLOB_HDR_LEN as u32);
    wr32(&mut bhdr, 0x0c, 0);
    wr32(&mut bhdr, 0x10, BLOB_NUM_SECS);

    wr32(&mut bhdr, 0x14, 0);
    wr32(&mut bhdr, 0x18, BLOB_HDR_LEN as u32);
    wr32(&mut bhdr, 0x1c, sec0.len() as u32);
    wr32(&mut bhdr, 0x20, sec0_crc);
    wr32(&mut bhdr, 0x24, 0);

    wr32(&mut bhdr, 0x28, 1);
    wr32(&mut bhdr, 0x2c, (BLOB_HDR_LEN + sec0.len()) as u32);
    wr32(&mut bhdr, 0x30, sec1.len() as u32);
    wr32(&mut bhdr, 0x34, sec1_crc);
    wr32(&mut bhdr, 0x38, 0);

    let hdr_crc = crc32_ieee(&bhdr[0x0c..BLOB_HDR_LEN]);
    wr32(&mut bhdr, 0x08, hdr_crc);

    let mut out = Vec::with_capacity(BLOB_HDR_LEN + sec0.len() + sec1.len());
    out.extend_from_slice(&bhdr);
    out.extend_from_slice(&sec0);
    out.extend_from_slice(&sec1);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn countries_are_strictly_sorted() {
        for w in COUNTRIES.windows(2) {
            let a = (w[0].cc[0], w[0].cc[1], w[0].rev);
            let b = (w[1].cc[0], w[1].cc[1], w[1].rev);
            assert!(a < b, "Country table not sorted: {:?} >= {:?}", a, b);
        }
    }
}
