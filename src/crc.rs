// SPDX-License-Identifier: GPL-2.0-or-later
//! IEEE 802.3 CRC-32 and raw (uninverted) UBI CRC-32 helpers.

const fn build_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC_TABLE: [u32; 256] = build_table();

/// Raw CRC-32 register update (used by Linux UBI headers with seed 0xFFFFFFFF and no final XOR).
pub fn crc32_raw(data: &[u8], seed: u32) -> u32 {
    let mut crc = seed;
    for &b in data {
        crc = CRC_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// Standard IEEE 802.3 / zlib CRC-32 (seed 0xFFFFFFFF, final XOR 0xFFFFFFFF).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_raw(data, 0xFFFF_FFFF) ^ 0xFFFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ieee_standard_check_value() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_raw(b"123456789", 0xFFFF_FFFF) ^ 0xFFFF_FFFF, 0xCBF4_3926);
    }
}
