// SPDX-License-Identifier: GPL-2.0-or-later
//! Pure-Rust LZMA-alone (`FORMAT_ALONE`, 13-byte header + raw LZMA1 stream) decoder
//! for extracting PHY firmware directly from Broadcom `vmlinux.lz` containers with
//! zero external crate dependencies.

const NUM_STATES: usize = 12;
const NUM_POS_STATES_MAX: usize = 16;
const NUM_LEN_TO_POS_STATES: usize = 4;
const NUM_POS_SLOT_BITS: usize = 6;
const START_POS_MODEL_INDEX: usize = 4;
const END_POS_MODEL_INDEX: usize = 14;
const NUM_FULL_DISTANCES: usize = 1 << (END_POS_MODEL_INDEX / 2); // 128
const NUM_ALIGN_BITS: usize = 4;
const MATCH_MIN_LEN: usize = 2;

const BIT_MODEL_TOTAL_BITS: u32 = 11;
const BIT_MODEL_TOTAL: u32 = 1 << BIT_MODEL_TOTAL_BITS; // 2048
const PROB_INIT: u16 = (BIT_MODEL_TOTAL / 2) as u16; // 1024
const NUM_MOVE_BITS: u32 = 5;
const TOP_VALUE: u32 = 1 << 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaProps {
    pub lc: u8,
    pub lp: u8,
    pub pb: u8,
    pub dict_size: u32,
    pub uncomp_size: Option<u64>,
}

pub fn parse_lzma_alone_header(data: &[u8]) -> Result<LzmaProps, String> {
    if data.len() < 13 {
        return Err(format!(
            "LZMA-alone stream too short ({} bytes; need >= 13)",
            data.len()
        ));
    }
    let mut prop = data[0];
    if prop >= 9 * 5 * 5 {
        return Err(format!("Invalid LZMA properties byte 0x{prop:02x}"));
    }
    let lc = prop % 9;
    prop /= 9;
    let lp = prop % 5;
    let pb = prop / 5;
    let dict_size = u32::from_le_bytes(data[1..5].try_into().unwrap());
    let raw_size = u64::from_le_bytes(data[5..13].try_into().unwrap());
    let uncomp_size = if raw_size == u64::MAX {
        None
    } else {
        Some(raw_size)
    };
    Ok(LzmaProps {
        lc,
        lp,
        pb,
        dict_size: dict_size.max(4096),
        uncomp_size,
    })
}

fn state_after_literal(state: usize) -> usize {
    if state < 4 {
        0
    } else if state < 10 {
        state - 3
    } else {
        state - 6
    }
}

fn state_after_match(state: usize) -> usize {
    if state < 7 { 7 } else { 10 }
}

fn state_after_rep(state: usize) -> usize {
    if state < 7 { 8 } else { 11 }
}

fn state_after_short_rep(state: usize) -> usize {
    if state < 7 { 9 } else { 11 }
}

fn len_to_pos_state(len: usize) -> usize {
    let l = len - MATCH_MIN_LEN;
    if l < NUM_LEN_TO_POS_STATES {
        l
    } else {
        NUM_LEN_TO_POS_STATES - 1
    }
}

struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < 5 {
            return Err("LZMA stream truncated before range coder init bytes".to_string());
        }
        if data[0] != 0 {
            return Err(format!(
                "Invalid LZMA range coder leading byte 0x{:02x} (expected 0x00)",
                data[0]
            ));
        }
        let code = u32::from_be_bytes(data[1..5].try_into().unwrap());
        Ok(Self {
            data,
            pos: 5,
            range: 0xFFFF_FFFF,
            code,
        })
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range < TOP_VALUE {
            self.range <<= 8;
            let byte = if self.pos < self.data.len() {
                let b = self.data[self.pos];
                self.pos += 1;
                b
            } else {
                0
            };
            self.code = (self.code << 8) | u32::from(byte);
        }
    }

    #[inline]
    fn decode_bit(&mut self, prob: &mut u16) -> u32 {
        let p = u32::from(*prob);
        let bound = (self.range >> BIT_MODEL_TOTAL_BITS) * p;
        if self.code < bound {
            self.range = bound;
            *prob = (p + ((BIT_MODEL_TOTAL - p) >> NUM_MOVE_BITS)) as u16;
            self.normalize();
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob = (p - (p >> NUM_MOVE_BITS)) as u16;
            self.normalize();
            1
        }
    }

    fn decode_bit_tree(&mut self, probs: &mut [u16], num_bits: usize) -> u32 {
        let mut m = 1usize;
        for _ in 0..num_bits {
            let bit = self.decode_bit(&mut probs[m]) as usize;
            m = (m << 1) | bit;
        }
        (m - (1 << num_bits)) as u32
    }

    fn decode_reverse_bit_tree(&mut self, probs: &mut [u16], offset: usize, num_bits: usize) -> u32 {
        let mut m = 1usize;
        let mut symbol = 0u32;
        for i in 0..num_bits {
            let bit = self.decode_bit(&mut probs[offset + m]);
            m = (m << 1) | (bit as usize);
            symbol |= bit << i;
        }
        symbol
    }

    fn decode_direct_bits(&mut self, num_bits: usize) -> u32 {
        let mut res = 0u32;
        for _ in 0..num_bits {
            self.range >>= 1;
            let t = self.code.wrapping_sub(self.range) >> 31;
            self.code = self.code.wrapping_sub(self.range & t.wrapping_sub(1));
            res = (res << 1) | (1 - t);
            self.normalize();
        }
        res
    }
}

struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; NUM_POS_STATES_MAX],
    mid: [[u16; 8]; NUM_POS_STATES_MAX],
    high: [u16; 256],
}

impl LenDecoder {
    fn new() -> Self {
        Self {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [[PROB_INIT; 8]; NUM_POS_STATES_MAX],
            mid: [[PROB_INIT; 8]; NUM_POS_STATES_MAX],
            high: [PROB_INIT; 256],
        }
    }

    fn decode(&mut self, rc: &mut RangeDecoder<'_>, pos_state: usize) -> usize {
        if rc.decode_bit(&mut self.choice) == 0 {
            rc.decode_bit_tree(&mut self.low[pos_state], 3) as usize
        } else if rc.decode_bit(&mut self.choice2) == 0 {
            8 + rc.decode_bit_tree(&mut self.mid[pos_state], 3) as usize
        } else {
            16 + rc.decode_bit_tree(&mut self.high, 8) as usize
        }
    }
}

/// Decompress a standard LZMA-alone stream (`13-byte header + raw LZMA1 stream`).
pub fn decode_lzma_alone(data: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    let props = parse_lzma_alone_header(data)?;
    if let Some(sz) = props.uncomp_size {
        if sz > max_output as u64 {
            return Err(format!(
                "LZMA uncompressed size {sz} exceeds limit {max_output}"
            ));
        }
    }

    let mut rc = RangeDecoder::new(&data[13..])?;
    let mut is_match = [[PROB_INIT; NUM_POS_STATES_MAX]; NUM_STATES];
    let mut is_rep = [PROB_INIT; NUM_STATES];
    let mut is_rep_g0 = [PROB_INIT; NUM_STATES];
    let mut is_rep_g1 = [PROB_INIT; NUM_STATES];
    let mut is_rep_g2 = [PROB_INIT; NUM_STATES];
    let mut is_rep0_long = [[PROB_INIT; NUM_POS_STATES_MAX]; NUM_STATES];
    let mut pos_slot = [[PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES];
    let mut spec_pos = [PROB_INIT; NUM_FULL_DISTANCES - END_POS_MODEL_INDEX + 1];
    let mut align = [PROB_INIT; 1 << NUM_ALIGN_BITS];
    let mut len_dec = LenDecoder::new();
    let mut rep_len_dec = LenDecoder::new();
    let mut lit_probs = vec![PROB_INIT; 0x300usize << (props.lc + props.lp)];

    let pos_mask = (1usize << props.pb) - 1;
    let lp_mask = (1usize << props.lp) - 1;
    let lc = props.lc as usize;

    let mut out = match props.uncomp_size {
        Some(sz) => Vec::with_capacity(sz as usize),
        None => Vec::with_capacity(65536),
    };

    let mut state = 0usize;
    let mut rep0 = 0usize;
    let mut rep1 = 0usize;
    let mut rep2 = 0usize;
    let mut rep3 = 0usize;

    loop {
        if let Some(target) = props.uncomp_size {
            if out.len() as u64 >= target {
                break;
            }
        }
        let pos_state = out.len() & pos_mask;

        if rc.decode_bit(&mut is_match[state][pos_state]) == 0 {
            let prev_byte = out.last().copied().unwrap_or(0) as usize;
            let lit_state = ((out.len() & lp_mask) << lc) + (prev_byte >> (8 - lc));
            let probs = &mut lit_probs[lit_state * 0x300..(lit_state + 1) * 0x300];
            let mut symbol = 1usize;
            if state >= 7 {
                if rep0 >= out.len() {
                    return Err("LZMA literal match-byte reference out of bounds".to_string());
                }
                let mut match_byte = out[out.len() - 1 - rep0] as usize;
                while symbol < 0x100 {
                    let match_bit = (match_byte >> 7) & 1;
                    match_byte <<= 1;
                    let bit = rc.decode_bit(&mut probs[((1 + match_bit) << 8) + symbol]) as usize;
                    symbol = (symbol << 1) | bit;
                    if match_bit != bit {
                        break;
                    }
                }
            }
            while symbol < 0x100 {
                let bit = rc.decode_bit(&mut probs[symbol]) as usize;
                symbol = (symbol << 1) | bit;
            }
            if out.len() >= max_output {
                return Err(format!("LZMA output exceeded {max_output} bytes"));
            }
            out.push((symbol - 0x100) as u8);
            state = state_after_literal(state);
        } else {
            let len: usize;
            if rc.decode_bit(&mut is_rep[state]) == 1 {
                if rc.decode_bit(&mut is_rep_g0[state]) == 0 {
                    if rc.decode_bit(&mut is_rep0_long[state][pos_state]) == 0 {
                        state = state_after_short_rep(state);
                        if rep0 >= out.len() {
                            return Err("LZMA short-rep distance out of bounds".to_string());
                        }
                        if out.len() >= max_output {
                            return Err(format!("LZMA output exceeded {max_output} bytes"));
                        }
                        let b = out[out.len() - 1 - rep0];
                        out.push(b);
                        continue;
                    }
                } else {
                    let dist = if rc.decode_bit(&mut is_rep_g1[state]) == 0 {
                        rep1
                    } else {
                        let d = if rc.decode_bit(&mut is_rep_g2[state]) == 0 {
                            rep2
                        } else {
                            let d = rep3;
                            rep3 = rep2;
                            d
                        };
                        rep2 = rep1;
                        d
                    };
                    rep1 = rep0;
                    rep0 = dist;
                }
                len = rep_len_dec.decode(&mut rc, pos_state) + MATCH_MIN_LEN;
                state = state_after_rep(state);
            } else {
                rep3 = rep2;
                rep2 = rep1;
                rep1 = rep0;
                len = len_dec.decode(&mut rc, pos_state) + MATCH_MIN_LEN;
                state = state_after_match(state);
                let ps = rc.decode_bit_tree(&mut pos_slot[len_to_pos_state(len)], NUM_POS_SLOT_BITS)
                    as usize;
                if ps < START_POS_MODEL_INDEX {
                    rep0 = ps;
                } else {
                    let num_direct_bits = (ps >> 1) - 1;
                    let mut dist = (2 | (ps & 1)) << num_direct_bits;
                    if ps < END_POS_MODEL_INDEX {
                        let base = dist - ps;
                        dist += rc.decode_reverse_bit_tree(&mut spec_pos, base, num_direct_bits)
                            as usize;
                    } else {
                        dist += (rc.decode_direct_bits(num_direct_bits - NUM_ALIGN_BITS) as usize)
                            << NUM_ALIGN_BITS;
                        dist +=
                            rc.decode_reverse_bit_tree(&mut align, 0, NUM_ALIGN_BITS) as usize;
                        if dist == 0xFFFF_FFFF {
                            break;
                        }
                    }
                    rep0 = dist;
                }
            }

            if rep0 >= out.len() {
                return Err(format!(
                    "LZMA match distance {} exceeds decoded output {}",
                    rep0 + 1,
                    out.len()
                ));
            }
            if out.len() + len > max_output {
                return Err(format!("LZMA output exceeded {max_output} bytes"));
            }
            if let Some(target) = props.uncomp_size {
                if (out.len() + len) as u64 > target {
                    return Err("LZMA match overruns declared uncompressed size".to_string());
                }
            }
            for _ in 0..len {
                let b = out[out.len() - 1 - rep0];
                out.push(b);
            }
        }
    }

    if let Some(target) = props.uncomp_size {
        if out.len() as u64 != target {
            return Err(format!(
                "LZMA decoded {} bytes, expected {target}",
                out.len()
            ));
        }
    }

    Ok(out)
}
