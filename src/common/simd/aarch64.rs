/*
   OxiRush
   Copyright 2025-2026 Valentin D'Emmanuele

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

//! The vector operations of AArch64: NEON, AES and the polynomial
//! multiplication.
//!
//! Every function is safe: it takes and returns values, never a pointer. Only a
//! call from code that is not compiled for these instructions needs `unsafe`.

use core::arch::aarch64::*;

// Also read as four 32-bit words, low octet first.
pub(super) type V = uint8x16_t;

macro_rules! operations {
    ($(
        $(#[$attribute:meta])*
        fn $name:ident $(<const $shift:ident: i32>)? ($($argument:ident: $kind:ty),*) -> $result:ty $body:block
    )*) => {$(
        $(#[$attribute])*
        #[inline]
        #[target_feature(enable = "neon,aes")]
        pub(super) fn $name $(<const $shift: i32>)? ($($argument: $kind),*) -> $result $body
    )*};
}

operations! {
    fn zero() -> V {
        vdupq_n_u8(0)
    }

    fn from_octets(octets: [u8; 16]) -> V {
        let [o0, o1, o2, o3, o4, o5, o6, o7, o8, o9, o10, o11, o12, o13, o14, o15] = octets;
        vcombine_u8(
            vcreate_u8(u64::from_le_bytes([o0, o1, o2, o3, o4, o5, o6, o7])),
            vcreate_u8(u64::from_le_bytes([o8, o9, o10, o11, o12, o13, o14, o15])),
        )
    }

    fn from_words(words: [u32; 4]) -> V {
        let [w0, w1, w2, w3] = words.map(u64::from);
        vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(w0 | (w1 << 32)), vcreate_u64(w2 | (w3 << 32))))
    }

    fn to_words(vector: V) -> [u32; 4] {
        let vector = vreinterpretq_u32_u8(vector);
        [
            vgetq_lane_u32::<0>(vector),
            vgetq_lane_u32::<1>(vector),
            vgetq_lane_u32::<2>(vector),
            vgetq_lane_u32::<3>(vector),
        ]
    }

    fn splat8(octet: u8) -> V {
        vdupq_n_u8(octet)
    }

    fn xor(a: V, b: V) -> V {
        veorq_u8(a, b)
    }

    fn and(a: V, b: V) -> V {
        vandq_u8(a, b)
    }

    fn or(a: V, b: V) -> V {
        vorrq_u8(a, b)
    }

    // The callers mask what crosses from one octet into the next.
    fn shl16<const N: i32>(vector: V) -> V {
        vreinterpretq_u8_u16(vshlq_n_u16::<N>(vreinterpretq_u16_u8(vector)))
    }

    fn shr16<const N: i32>(vector: V) -> V {
        vreinterpretq_u8_u16(vshrq_n_u16::<N>(vreinterpretq_u16_u8(vector)))
    }

    fn shl32<const N: i32>(vector: V) -> V {
        vreinterpretq_u8_u32(vshlq_n_u32::<N>(vreinterpretq_u32_u8(vector)))
    }

    fn shr32<const N: i32>(vector: V) -> V {
        vreinterpretq_u8_u32(vshrq_n_u32::<N>(vreinterpretq_u32_u8(vector)))
    }

    // For each octet of `index`, that octet of `table`, or zero for 0x80. The
    // index is an operand, not an address.
    fn shuffle(table: V, index: V) -> V {
        vqtbl1q_u8(table, index)
    }

    // What [`select8`] takes.
    fn chooser8(vector: V) -> V {
        vcltzq_s8(vreinterpretq_s8_u8(vector))
    }

    // Of each octet, `one_choice` where the top bit was set, and `zero_choice`
    // elsewhere. Nothing jumps.
    fn select8(chooser: V, zero_choice: V, one_choice: V) -> V {
        vbslq_u8(chooser, one_choice, zero_choice)
    }

    fn add32(a: V, b: V) -> V {
        vreinterpretq_u8_u32(vaddq_u32(vreinterpretq_u32_u8(a), vreinterpretq_u32_u8(b)))
    }

    fn double8(vector: V) -> V {
        vaddq_u8(vector, vector)
    }

    // All ones in the octets whose top bit is set.
    fn negative8(vector: V) -> V {
        vcltzq_s8(vreinterpretq_s8_u8(vector))
    }

    // SubBytes, ShiftRows and MixColumns.
    fn aes_round(state: V) -> V {
        vaesmcq_u8(vaeseq_u8(state, vdupq_n_u8(0)))
    }

    // SubBytes and ShiftRows.
    fn aes_last_round(state: V) -> V {
        vaeseq_u8(state, vdupq_n_u8(0))
    }

    fn aes_round_key(state: V, key: V) -> V {
        veorq_u8(vaesmcq_u8(vaeseq_u8(state, vdupq_n_u8(0))), key)
    }

    fn aes_last_round_key(state: V, key: V) -> V {
        veorq_u8(vaeseq_u8(state, vdupq_n_u8(0)), key)
    }

    fn from_u64(word: u64) -> V {
        vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(word), vcreate_u64(0)))
    }

    fn from_u64s(low: u64, high: u64) -> V {
        vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(low), vcreate_u64(high)))
    }

    fn to_u64s(vector: V) -> (u64, u64) {
        let vector = vreinterpretq_u64_u8(vector);
        (vgetq_lane_u64::<0>(vector), vgetq_lane_u64::<1>(vector))
    }

    fn clmul_low(a: V, b: V) -> V {
        let (a, b) = (vreinterpretq_u64_u8(a), vreinterpretq_u64_u8(b));
        vreinterpretq_u8_p128(vmull_p64(vgetq_lane_u64::<0>(a), vgetq_lane_u64::<0>(b)))
    }

    fn clmul_high_low(a: V, b: V) -> V {
        let (a, b) = (vreinterpretq_u64_u8(a), vreinterpretq_u64_u8(b));
        vreinterpretq_u8_p128(vmull_p64(vgetq_lane_u64::<1>(a), vgetq_lane_u64::<0>(b)))
    }
}

sboxes!("neon,aes");
generators!("neon,aes");
#[cfg(feature = "batch")]
lanes!("neon,aes", 4);
