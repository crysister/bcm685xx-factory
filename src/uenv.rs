// SPDX-License-Identifier: GPL-2.0-or-later
//! Broadcom BCA stock U-Boot environment (`uEnv`) extractor.
//!
//! Layout: `[0..4] magic = 0x75456e76 ("uEnv" LE)`, `[4..8] size = 16384`,
//! `[8..12] IEEE CRC32` over `[12..8+size)`, followed by NUL-separated `key=val`
//! pairs terminated by an empty entry (`\0\0`).

use std::collections::BTreeMap;

use crate::crc::crc32_ieee;

pub const BCM_ENV_MAGIC: u32 = 0x7545_6E76;
pub const BCM_ENV_OFFSETS: &[usize] = &[0x040000, 0x0AF000, 0x0B5000];
pub const BCM_ENV_SIZE: usize = 16384;

fn le32(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

fn try_parse_at(raw: &[u8], off: usize) -> Option<BTreeMap<String, String>> {
    let magic = le32(raw, off)?;
    if magic != BCM_ENV_MAGIC {
        return None;
    }
    let env_size = le32(raw, off + 4)? as usize;
    if !(16..=0x10_0000).contains(&env_size) {
        return None;
    }
    let stored_crc = le32(raw, off + 8)?;
    let data_start = off + 12;
    let data_end = off.checked_add(8)?.checked_add(env_size)?;
    let payload = raw.get(data_start..data_end)?;
    if crc32_ieee(payload) != stored_crc {
        return None;
    }

    let mut env = BTreeMap::new();
    for entry in payload.split(|&b| b == 0) {
        if entry.is_empty() {
            break;
        }
        let s = String::from_utf8_lossy(entry);
        if let Some((k, v)) = s.split_once('=') {
            env.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    Some(env)
}

/// Parse a CRC-valid Broadcom `uEnv` block from a stock `loader` MTD dump or raw `uEnv` slice.
pub fn parse_loader_env(raw: &[u8]) -> Result<BTreeMap<String, String>, String> {
    // 1. Check offset 0 (raw uEnv dump) and canonical BCMBCA loader offsets first.
    if let Some(env) = try_parse_at(raw, 0) {
        return Ok(env);
    }
    for &off in BCM_ENV_OFFSETS {
        if let Some(env) = try_parse_at(raw, off) {
            return Ok(env);
        }
    }

    // 2. Fallback scan for uEnv magic anywhere in the buffer.
    let needle = BCM_ENV_MAGIC.to_le_bytes();
    let mut pos = 0usize;
    while pos + 12 <= raw.len() {
        if let Some(rel) = raw[pos..].windows(4).position(|w| w == needle) {
            let off = pos + rel;
            if let Some(env) = try_parse_at(raw, off) {
                return Ok(env);
            }
            pos = off + 4;
        } else {
            break;
        }
    }

    Err("Could not find a CRC-valid Broadcom uEnv block".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_uenv() {
        let mut buf = vec![0xFFu8; 0x50000];
        let off = 0x40000;
        let body = b"ethaddr=02:00:00:00:00:01\n\0gponsn=BCM000000001\0\0";
        let mut payload = vec![0u8; BCM_ENV_SIZE - 4];
        payload[..body.len()].copy_from_slice(body);
        let crc = crc32_ieee(&payload);
        buf[off..off + 4].copy_from_slice(&BCM_ENV_MAGIC.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&(BCM_ENV_SIZE as u32).to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&crc.to_le_bytes());
        buf[off + 12..off + 8 + BCM_ENV_SIZE].copy_from_slice(&payload);

        let env = parse_loader_env(&buf).unwrap();
        assert_eq!(env.get("ethaddr").map(String::as_str), Some("02:00:00:00:00:01"));
        assert_eq!(env.get("gponsn").map(String::as_str), Some("BCM000000001"));
    }
}
