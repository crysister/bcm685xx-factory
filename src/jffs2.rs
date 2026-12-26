// SPDX-License-Identifier: GPL-2.0-or-later
//! Pure-Rust JFFS2 filesystem extractor (OEM FiberHome `factory` MTD
//! partition: 2 MiB NAND area with a small JFFS2 filesystem living in the
//! last erase block(s), starting with the 0x1985 little-endian magic).

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use flate2::read::ZlibDecoder;

const JFFS2_MAGIC: u16 = 0x1985;
const JFFS2_NODETYPE_DIRENT: u16 = 0xe001;
const JFFS2_NODETYPE_INODE: u16 = 0xe002;

const JFFS2_COMPR_NONE: u8 = 0x00;
const JFFS2_COMPR_ZERO: u8 = 0x01;
const JFFS2_COMPR_ZLIB: u8 = 0x06;

/// One inode data fragment found in the log.
struct InodeChunk {
    version: u32,
    isize: u32,
    offset: u32,
    compr: u8,
    dsize: u32,
    data: Vec<u8>,
}

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

/// Decompress one JFFS2 inode data payload.
fn decompress(compr: u8, data: &[u8], dsize: usize) -> Result<Vec<u8>, String> {
    match compr {
        JFFS2_COMPR_NONE => Ok(data.to_vec()),
        JFFS2_COMPR_ZERO => Ok(vec![0u8; dsize]),
        JFFS2_COMPR_ZLIB => {
            let mut out = Vec::with_capacity(dsize);
            let mut dec = ZlibDecoder::new(data);
            dec.read_to_end(&mut out)
                .map_err(|e| format!("zlib inflate failed: {e}"))?;
            Ok(out)
        }
        other => Err(format!("unsupported JFFS2 compression {other:#x}")),
    }
}

/// Parse a JFFS2 log and return every regular file as `name -> bytes`.
///
/// Handles the OEM FiberHome layout: the `factory` MTD dump has the JFFS2
/// superblock at some later erase-block boundary (the leading region is
/// all 0xFF).  All occurrences of the magic are scanned, so no hard-coded
/// mount offset is needed.
pub fn parse_jffs2(raw: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    // Dirents: inode -> (latest version, name)
    let mut names: BTreeMap<u32, (u32, String)> = BTreeMap::new();
    // Inode data: inode -> list of fragments
    let mut chunks: BTreeMap<u32, Vec<InodeChunk>> = BTreeMap::new();

    let mut i = 0usize;
    let needle = JFFS2_MAGIC.to_le_bytes();
    let mut saw_node = false;

    while i + 12 <= raw.len() {
        if raw[i] != needle[0] || raw[i + 1] != needle[1] {
            i += 2;
            continue;
        }
        let nodetype = le16(raw, i + 2);
        let totlen = le32(raw, i + 4) as usize;
        // Sanity: nodes are 4-byte aligned, at least 12 bytes, at most 8 MiB.
        if totlen < 12 || totlen > 0x80_0000 || i + totlen > raw.len() {
            i += 2;
            continue;
        }
        saw_node = true;

        match nodetype {
            JFFS2_NODETYPE_DIRENT => {
                if totlen >= 40 {
                    let ino = le32(raw, i + 20);
                    let version = le32(raw, i + 16);
                    let nsize = raw[i + 28] as usize;
                    let name_end = (i + 40 + nsize).min(i + totlen);
                    if name_end > i + 40 {
                        let name = String::from_utf8_lossy(&raw[i + 40..name_end]).to_string();
                        if name != "." && !name.is_empty() {
                            match names.get(&ino) {
                                Some((v, _)) if *v >= version => {}
                                _ => {
                                    names.insert(ino, (version, name));
                                }
                            }
                        }
                    }
                }
            }
            JFFS2_NODETYPE_INODE => {
                if totlen >= 68 {
                    let ino = le32(raw, i + 12);
                    let version = le32(raw, i + 16);
                    let isize = le32(raw, i + 28);
                    let offset = le32(raw, i + 44);
                    let csize = le32(raw, i + 48) as usize;
                    let dsize = le32(raw, i + 52);
                    let compr = raw[i + 56];
                    let data_start = i + 68;
                    let data_end = (data_start + csize).min(i + totlen);
                    let data = raw[data_start..data_end].to_vec();
                    chunks.entry(ino).or_default().push(InodeChunk {
                        version,
                        isize,
                        offset,
                        compr,
                        dsize,
                        data,
                    });
                }
            }
            _ => {}
        }

        i += totlen;
        i = (i + 3) & !3;
    }

    if !saw_node {
        return Err("Not a JFFS2 image (no 0x1985 nodes found)".to_string());
    }

    // Merge fragments per inode: keep the highest version for each offset,
    // then assemble in offset order.
    let mut files = BTreeMap::new();
    for (ino, mut list) in chunks {
        let Some((_, name)) = names.get(&ino) else {
            continue;
        };
        list.sort_by_key(|c| (c.offset, c.version));
        // Dedup same offset: keep highest version
        let mut best: Vec<InodeChunk> = Vec::new();
        for c in list {
            if let Some(prev) = best.iter_mut().find(|p| p.offset == c.offset) {
                if c.version >= prev.version {
                    *prev = c;
                }
            } else {
                best.push(c);
            }
        }
        let isize = best.iter().map(|c| c.isize).max().unwrap_or(0) as usize;
        if isize == 0 {
            files.insert(name.clone(), Vec::new());
            continue;
        }
        let mut out = vec![0u8; isize];
        for c in &best {
            let start = c.offset as usize;
            if start >= isize {
                continue;
            }
            match decompress(c.compr, &c.data, c.dsize as usize) {
                Ok(buf) => {
                    let n = buf.len().min(isize - start);
                    out[start..start + n].copy_from_slice(&buf[..n]);
                }
                Err(_) => {
                    // Keep raw bytes on unsupported/truncated payloads rather
                    // than dropping the whole inode.
                    let n = c.data.len().min(isize - start);
                    out[start..start + n].copy_from_slice(&c.data[..n]);
                }
            }
        }
        files.insert(name.clone(), out);
    }

    if files.is_empty() {
        return Err("JFFS2 image contains no complete files".to_string());
    }
    Ok(files)
}

/// Load files from a JFFS2 image file and write them into `out_dir`.
pub fn extract_jffs2_to_dir(path: &Path, out_dir: &Path) -> Result<usize, String> {
    let raw = fs::read(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let files = parse_jffs2(&raw)?;
    for (name, data) in &files {
        let safe: String = name
            .chars()
            .map(|c| if c == '/' || c == '\\' { '_' } else { c })
            .collect();
        let dest = out_dir.join(&safe);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
        }
        fs::write(&dest, data)
            .map_err(|e| format!("Failed writing {}: {e}", dest.display()))?;
    }
    Ok(files.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_jffs2() {
        assert!(parse_jffs2(&vec![0xFFu8; 4096]).is_err());
    }

    #[test]
    fn parses_minimal_dirent_and_inode() {
        // Build a minimal single-file JFFS2 log: dirent "." free then a
        // dirent for ino=1 "hello" and one NONE-compressed inode.
        let mut buf = vec![0xFFu8; 1024];
        // dirent at 0: magic, 0xe001, totlen=48+5 -> 56
        let name = b"hello";
        let dirent_len = 40 + name.len();
        {
            let b = &mut buf[0..dirent_len];
            b[0..2].copy_from_slice(&JFFS2_MAGIC.to_le_bytes());
            b[2..4].copy_from_slice(&JFFS2_NODETYPE_DIRENT.to_le_bytes());
            b[4..8].copy_from_slice(&(dirent_len as u32).to_le_bytes());
            b[16..20].copy_from_slice(&1u32.to_le_bytes()); // version
            b[20..24].copy_from_slice(&1u32.to_le_bytes()); // ino
            b[28] = name.len() as u8;
            b[40..40 + name.len()].copy_from_slice(name);
        }
        // inode data node at 60: totlen = 68 + 5
        let ino_off = (dirent_len + 3) & !3;
        let dlen = 68 + 5;
        {
            let b = &mut buf[ino_off..ino_off + dlen];
            b[0..2].copy_from_slice(&JFFS2_MAGIC.to_le_bytes());
            b[2..4].copy_from_slice(&JFFS2_NODETYPE_INODE.to_le_bytes());
            b[4..8].copy_from_slice(&(dlen as u32).to_le_bytes());
            b[12..16].copy_from_slice(&1u32.to_le_bytes()); // ino
            b[16..20].copy_from_slice(&1u32.to_le_bytes()); // version
            b[28..32].copy_from_slice(&5u32.to_le_bytes()); // isize
            b[44..48].copy_from_slice(&0u32.to_le_bytes()); // offset
            b[48..52].copy_from_slice(&5u32.to_le_bytes()); // csize
            b[52..56].copy_from_slice(&5u32.to_le_bytes()); // dsize
            b[56] = JFFS2_COMPR_NONE;
            b[68..73].copy_from_slice(b"world");
        }
        let files = parse_jffs2(&buf).unwrap();
        assert_eq!(files.get("hello").map(|v| v.as_slice()), Some(&b"world"[..]));
    }
}
