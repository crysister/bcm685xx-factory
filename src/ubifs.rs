// SPDX-License-Identifier: GPL-2.0-or-later
//! Pure-Rust UBIFS volume file extractor (supports NONE, LZO1X, and raw deflate/ZLIB).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;

use flate2::read::DeflateDecoder;

pub const UBIFS_NODE_MAGIC: u32 = 0x0610_1831;
const UBIFS_INO_NODE: u8 = 0;
const UBIFS_DATA_NODE: u8 = 1;
const UBIFS_DENT_NODE: u8 = 2;
const UBIFS_SB_NODE: u8 = 6;

const UBIFS_COMPR_NONE: u16 = 0;
const UBIFS_COMPR_LZO: u16 = 1;
const UBIFS_COMPR_ZLIB: u16 = 2;

const UBIFS_ITYPE_REG: u8 = 0;
const UBIFS_ITYPE_DIR: u8 = 1;

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Extract all regular files from a raw UBIFS UBI volume byte slice.
pub fn parse_ubifs(raw: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if raw.len() < 4096 {
        return Err("UBIFS image too small (< 4096 B)".to_string());
    }
    if le32(raw, 0) != UBIFS_NODE_MAGIC || raw[20] != UBIFS_SB_NODE {
        return Err("Not a valid UBIFS image (missing superblock magic at offset 0)".to_string());
    }
    let leb_size = le32(raw, 36) as usize;
    if leb_size < 4096 || (leb_size & 7) != 0 {
        return Err(format!("Invalid UBIFS LEB size: {leb_size}"));
    }

    let mut inodes: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
    let mut dents: BTreeMap<(u32, String), (u64, u64, u8)> = BTreeMap::new();
    let mut data_chunks: BTreeMap<(u32, u32), (u64, usize, u16, &[u8])> = BTreeMap::new();

    let mut pos = 0usize;
    let total = raw.len();
    while pos + 24 <= total {
        let m = le32(raw, pos);
        if m != UBIFS_NODE_MAGIC {
            if m == 0xFFFF_FFFF {
                pos = ((pos / leb_size) + 1) * leb_size;
            } else {
                pos += 8;
            }
            continue;
        }
        let sqnum = le64(raw, pos + 8);
        let node_len = le32(raw, pos + 16) as usize;
        let node_type = raw[pos + 20];
        if node_len < 24 || pos + node_len > total {
            pos += 8;
            continue;
        }

        if node_type == UBIFS_INO_NODE && node_len >= 160 {
            let inum = le32(raw, pos + 24);
            let size = le64(raw, pos + 48);
            match inodes.get(&inum) {
                Some(&(old, _)) if old >= sqnum => {}
                _ => {
                    inodes.insert(inum, (sqnum, size));
                }
            }
        } else if node_type == UBIFS_DENT_NODE && node_len >= 56 {
            let p_inum = le32(raw, pos + 24);
            let target_inum = le64(raw, pos + 40);
            let dtype = raw[pos + 49];
            let nlen = le16(raw, pos + 50) as usize;
            if pos + 56 + nlen <= pos + node_len {
                let name = String::from_utf8_lossy(&raw[pos + 56..pos + 56 + nlen]).to_string();
                let key = (p_inum, name);
                match dents.get(&key) {
                    Some(&(old, _, _)) if old >= sqnum => {}
                    _ => {
                        dents.insert(key, (sqnum, target_inum, dtype));
                    }
                }
            }
        } else if node_type == UBIFS_DATA_NODE && node_len >= 48 {
            let inum = le32(raw, pos + 24);
            let blk = le32(raw, pos + 28) & 0x1FFF_FFFF;
            let orig_size = le32(raw, pos + 40) as usize;
            let compr_type = le16(raw, pos + 44);
            let payload = &raw[pos + 48..pos + node_len];
            let key = (inum, blk);
            match data_chunks.get(&key) {
                Some(&(old, _, _, _)) if old >= sqnum => {}
                _ => {
                    data_chunks.insert(key, (sqnum, orig_size, compr_type, payload));
                }
            }
        }

        pos += (node_len + 7) & !7;
    }

    let mut files = BTreeMap::new();
    walk_dir(1, "", &inodes, &dents, &data_chunks, &mut files)?;
    Ok(files)
}

fn walk_dir(
    dir_inum: u32,
    prefix: &str,
    inodes: &BTreeMap<u32, (u64, u64)>,
    dents: &BTreeMap<(u32, String), (u64, u64, u8)>,
    data_chunks: &BTreeMap<(u32, u32), (u64, usize, u16, &[u8])>,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    for ((p_inum, name), &(_, t_inum, dtype)) in dents {
        if *p_inum != dir_inum || t_inum == 0 {
            continue;
        }
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if dtype == UBIFS_ITYPE_DIR {
            walk_dir(t_inum as u32, &rel, inodes, dents, data_chunks, out)?;
        } else if dtype == UBIFS_ITYPE_REG {
            let sz = inodes.get(&(t_inum as u32)).map(|v| v.1 as usize).unwrap_or(0);
            let mut buf = Vec::with_capacity(sz);
            let nblks = sz.div_ceil(4096) as u32;
            for blk in 0..nblks {
                let Some(&(_, orig_sz, ctype, payload)) = data_chunks.get(&(t_inum as u32, blk)) else {
                    buf.resize(buf.len() + 4096, 0);
                    continue;
                };
                match ctype {
                    UBIFS_COMPR_NONE => {
                        let take = orig_sz.min(payload.len());
                        buf.extend_from_slice(&payload[..take]);
                    }
                    UBIFS_COMPR_LZO => {
                        let hint = if orig_sz > 0 { Some(orig_sz) } else { None };
                        let decomp = lzokay_native::decompress(&mut Cursor::new(payload), hint)
                            .map_err(|e| format!("LZO1X decompress error in {rel} blk {blk}: {e}"))?;
                        if orig_sz > 0 && decomp.len() != orig_sz {
                            return Err(format!(
                                "LZO1X size mismatch in {rel} blk {blk}: got {}, expected {orig_sz}",
                                decomp.len()
                            ));
                        }
                        buf.extend_from_slice(&decomp);
                    }
                    UBIFS_COMPR_ZLIB => {
                        let mut dec = DeflateDecoder::new(payload);
                        let mut decomp = Vec::with_capacity(orig_sz);
                        dec.read_to_end(&mut decomp)
                            .map_err(|e| format!("zlib decompress error in {rel} blk {blk}: {e}"))?;
                        buf.extend_from_slice(&decomp);
                    }
                    other => {
                        return Err(format!("Unsupported UBIFS compression type {other} in {rel}"));
                    }
                }
            }
            buf.truncate(sz);
            out.insert(rel, buf);
        }
    }
    Ok(())
}

/// Load files from either a directory or a raw UBIFS volume file.
pub fn load_volume_path(path: &Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if !path.exists() {
        return Err(format!("Input path not found: {}", path.display()));
    }
    if path.is_dir() {
        let mut out = BTreeMap::new();
        collect_dir(path, path, &mut out)?;
        return Ok(out);
    }
    let raw = fs::read(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    parse_ubifs(&raw)
}

fn collect_dir(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let p = entry.path();
        if p.is_dir() {
            collect_dir(base, &p, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let data = fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
            out.insert(rel, data);
        }
    }
    Ok(())
}
