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

//! SNOW 3G, ZUC, AES and the carry-less multiplication on the vector
//! instructions of x86-64 and AArch64.
//!
//! This is the only module with `unsafe` code, of two kinds:
//!
//! - a call of a function that is compiled for instructions which the build
//!   does not assume. [`available`] or [`wide_available`] has seen them on the
//!   processor before every call. The functions themselves are safe code;
//! - [`clear`], which sets registers and the stack below the stack pointer to
//!   zero.
#![allow(unsafe_code)]

use zeroize::Zeroize;

#[macro_use]
#[deny(unsafe_code)]
mod generators;
#[cfg(feature = "batch")]
#[deny(unsafe_code)]
pub(crate) mod lanes;
#[deny(unsafe_code)]
mod tables;

#[cfg(target_arch = "aarch64")]
#[deny(unsafe_code)]
#[path = "aarch64.rs"]
mod arch;
#[cfg(target_arch = "x86_64")]
#[deny(unsafe_code)]
#[path = "x86_64.rs"]
mod arch;
#[cfg(all(target_arch = "x86_64", feature = "batch"))]
#[deny(unsafe_code)]
#[path = "x86_64_avx2.rs"]
mod wide;

// `cpufeatures` needs no standard library, and keeps the answer. On a target
// without an operating system, the answer is what the build enables.
#[cfg(target_arch = "x86_64")]
cpufeatures::new!(vector_128, "ssse3", "sse4.1", "aes", "pclmulqdq");
#[cfg(target_arch = "x86_64")]
cpufeatures::new!(vector_256, "avx2");
#[cfg(all(target_arch = "x86_64", not(oxirush_security_unwiped)))]
cpufeatures::new!(avx, "avx");
#[cfg(target_arch = "aarch64")]
cpufeatures::new!(vector_128, "aes");

// What the tests, the fuzz targets and the emulated program allow the crate to
// use.
#[cfg(any(test, oxirush_security_hooks))]
mod allowed {
    #[derive(Clone, Copy, PartialEq)]
    pub(super) enum Allowed {
        All,
        // No vectors wider than 128 bits.
        Narrow,
        Scalar,
    }

    // For each thread, since tests run side by side.
    #[cfg(test)]
    std::thread_local! {
        static ALLOWED: core::cell::Cell<Allowed> = const { core::cell::Cell::new(Allowed::All) };
    }

    #[cfg(test)]
    pub(super) fn get() -> Allowed {
        ALLOWED.get()
    }

    #[cfg(test)]
    pub(super) fn replace(allowed: Allowed) -> Allowed {
        ALLOWED.replace(allowed)
    }

    // One value for the program: a fuzz target and the emulated program have
    // one thread.
    #[cfg(not(test))]
    static ALLOWED: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

    #[cfg(not(test))]
    const VALUES: [Allowed; 3] = [Allowed::All, Allowed::Narrow, Allowed::Scalar];

    #[cfg(not(test))]
    pub(super) fn get() -> Allowed {
        VALUES[usize::from(ALLOWED.load(core::sync::atomic::Ordering::Relaxed)) % 3]
    }

    #[cfg(not(test))]
    pub(super) fn replace(allowed: Allowed) -> Allowed {
        let value = VALUES.iter().position(|value| *value == allowed);
        let before = ALLOWED.swap(
            value.unwrap_or(0) as u8,
            core::sync::atomic::Ordering::Relaxed,
        );
        VALUES[usize::from(before) % 3]
    }
}
#[cfg(any(test, oxirush_security_hooks))]
use allowed::Allowed;

#[cfg(any(test, oxirush_security_hooks))]
fn allowing<R>(allowed: Allowed, work: impl FnOnce() -> R) -> R {
    let before = allowed::replace(allowed);
    let result = work();
    allowed::replace(before);
    result
}

// Runs `work` without the vector code.
#[cfg(any(test, oxirush_security_hooks))]
pub(crate) fn scalar<R>(work: impl FnOnce() -> R) -> R {
    allowing(Allowed::Scalar, work)
}

// Runs `work` without the vectors of 256 bits.
#[cfg(any(test, oxirush_security_hooks))]
pub(crate) fn narrow<R>(work: impl FnOnce() -> R) -> R {
    allowing(Allowed::Narrow, work)
}

#[inline]
pub(crate) fn available() -> bool {
    #[cfg(any(test, oxirush_security_hooks))]
    if allowed::get() == Allowed::Scalar {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    return vector_128::get();
    #[cfg(target_arch = "aarch64")]
    detected()
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn detected() -> bool {
    // The vectors are built from words with their low octet first.
    if cfg!(target_endian = "big") {
        return false;
    }
    if vector_128::get() {
        return true;
    }
    // On another system, the standard library knows how to ask.
    #[cfg(feature = "std")]
    return std::arch::is_aarch64_feature_detected!("neon")
        && std::arch::is_aarch64_feature_detected!("aes");
    #[cfg(not(feature = "std"))]
    false
}

// For eight generators side by side.
#[inline]
pub(crate) fn wide_available() -> bool {
    #[cfg(any(test, oxirush_security_hooks))]
    if allowed::get() != Allowed::All {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    return available() && vector_256::get();
    #[cfg(not(target_arch = "x86_64"))]
    false
}

// Sets to zero `depth` octets of the stack below the stack pointer, and the
// registers that a call may change. `depth` is a multiple of 64.
//
// One block of instructions does both, without a call: a value that the caller
// holds stays in a register that the block does not write.
//
// A build that enables AVX-512 for every processor may also use ZMM16 to ZMM31
// and the mask registers, which are not cleared.
//
// The stack is written from the stack pointer down, so that a stack that is
// too short ends at its guard page.
//
// With AVX, `vpxor` on XMM registers clears the whole YMM and ZMM registers.
// The block ends with `vzeroupper`, not with the 256-bit stores: after them,
// an Intel processor up to Broadwell changes from AVX to SSE at the next SSE
// instruction and back at the next clearing, and the two changes take longer
// than the clearing. A `vzeroall` before the stores does not prevent this.
#[cfg(all(target_arch = "x86_64", not(oxirush_security_unwiped)))]
#[inline(always)]
pub(crate) fn clear(depth: usize) {
    if avx::get() {
        // SAFETY: `avx` has just seen the instructions of AVX. The compiler is
        // told which registers are written. Nothing lives below the stack
        // pointer: the compiler is not told that the block leaves the stack
        // alone, so it keeps nothing there. The block reads no memory.
        unsafe {
            core::arch::asm!(
                "vpxor xmm0, xmm0, xmm0",
                "vpxor xmm1, xmm1, xmm1",
                "vpxor xmm2, xmm2, xmm2",
                "vpxor xmm3, xmm3, xmm3",
                "vpxor xmm4, xmm4, xmm4",
                "vpxor xmm5, xmm5, xmm5",
                "vpxor xmm6, xmm6, xmm6",
                "vpxor xmm7, xmm7, xmm7",
                "vpxor xmm8, xmm8, xmm8",
                "vpxor xmm9, xmm9, xmm9",
                "vpxor xmm10, xmm10, xmm10",
                "vpxor xmm11, xmm11, xmm11",
                "vpxor xmm12, xmm12, xmm12",
                "vpxor xmm13, xmm13, xmm13",
                "vpxor xmm14, xmm14, xmm14",
                "vpxor xmm15, xmm15, xmm15",
                "mov rax, rsp",
                "neg rcx",
                "add rcx, rax",
                // The 64 octets below the stack pointer, then whole lines of 64
                // octets.
                "vmovdqu ymmword ptr [rax - 32], ymm0",
                "vmovdqu ymmword ptr [rax - 64], ymm0",
                "and rax, -64",
                "2:",
                "sub rax, 64",
                "vmovdqa ymmword ptr [rax], ymm0",
                "vmovdqa ymmword ptr [rax + 32], ymm0",
                "cmp rax, rcx",
                "ja 2b",
                "vzeroupper",
                "xor eax, eax",
                "xor ecx, ecx",
                "xor edx, edx",
                "xor esi, esi",
                "xor edi, edi",
                "xor r8d, r8d",
                "xor r9d, r9d",
                "xor r10d, r10d",
                "xor r11d, r11d",
                inout("rcx") depth => _,
                out("rax") _, out("rdx") _, out("rsi") _, out("rdi") _,
                out("r8") _, out("r9") _, out("r10") _, out("r11") _,
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            );
        }
    } else {
        // SAFETY: as above, with SSE2, which every x86-64 processor has.
        unsafe {
            core::arch::asm!(
                "pxor xmm0, xmm0",
                "pxor xmm1, xmm1",
                "pxor xmm2, xmm2",
                "pxor xmm3, xmm3",
                "pxor xmm4, xmm4",
                "pxor xmm5, xmm5",
                "pxor xmm6, xmm6",
                "pxor xmm7, xmm7",
                "pxor xmm8, xmm8",
                "pxor xmm9, xmm9",
                "pxor xmm10, xmm10",
                "pxor xmm11, xmm11",
                "pxor xmm12, xmm12",
                "pxor xmm13, xmm13",
                "pxor xmm14, xmm14",
                "pxor xmm15, xmm15",
                "mov rax, rsp",
                "neg rcx",
                "add rcx, rax",
                "movdqu xmmword ptr [rax - 16], xmm0",
                "movdqu xmmword ptr [rax - 32], xmm0",
                "movdqu xmmword ptr [rax - 48], xmm0",
                "movdqu xmmword ptr [rax - 64], xmm0",
                "and rax, -64",
                "2:",
                "sub rax, 64",
                "movdqa xmmword ptr [rax], xmm0",
                "movdqa xmmword ptr [rax + 16], xmm0",
                "movdqa xmmword ptr [rax + 32], xmm0",
                "movdqa xmmword ptr [rax + 48], xmm0",
                "cmp rax, rcx",
                "ja 2b",
                "xor eax, eax",
                "xor ecx, ecx",
                "xor edx, edx",
                "xor esi, esi",
                "xor edi, edi",
                "xor r8d, r8d",
                "xor r9d, r9d",
                "xor r10d, r10d",
                "xor r11d, r11d",
                inout("rcx") depth => _,
                out("rax") _, out("rdx") _, out("rsi") _, out("rdi") _,
                out("r8") _, out("r9") _, out("r10") _, out("r11") _,
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            );
        }
    }
}

// As on x86-64. The registers are X0 to X17 and the thirty-two vector
// registers.
//
// A function must give back the low halves of V8 to V15. The compiler is told
// that the block writes them, and keeps the caller's.
#[cfg(all(target_arch = "aarch64", not(oxirush_security_unwiped)))]
#[inline(always)]
pub(crate) fn clear(depth: usize) {
    // SAFETY: the compiler is told which registers are written. Nothing lives
    // below the stack pointer: the compiler is not told that the block leaves
    // the stack alone, so it keeps nothing there. The block reads no memory.
    // Every AArch64 processor has its instructions.
    unsafe {
        core::arch::asm!(
            "mov x9, sp",
            "sub x10, x9, x10",
            "2:",
            "stp xzr, xzr, [x9, #-16]!",
            "stp xzr, xzr, [x9, #-16]!",
            "stp xzr, xzr, [x9, #-16]!",
            "stp xzr, xzr, [x9, #-16]!",
            "cmp x9, x10",
            "b.hi 2b",
            "mov x0, xzr",
            "mov x1, xzr",
            "mov x2, xzr",
            "mov x3, xzr",
            "mov x4, xzr",
            "mov x5, xzr",
            "mov x6, xzr",
            "mov x7, xzr",
            "mov x8, xzr",
            "mov x9, xzr",
            "mov x10, xzr",
            "mov x11, xzr",
            "mov x12, xzr",
            "mov x13, xzr",
            "mov x14, xzr",
            "mov x15, xzr",
            "mov x16, xzr",
            "mov x17, xzr",
            inout("x10") depth => _,
            out("x0") _, out("x1") _, out("x2") _, out("x3") _, out("x4") _, out("x5") _,
            out("x6") _, out("x7") _, out("x8") _, out("x9") _, out("x11") _,
            out("x12") _, out("x13") _, out("x14") _, out("x15") _, out("x16") _, out("x17") _,
        );
    }
    // SAFETY: the block writes only registers, and the compiler is told which.
    // The build has NEON for every processor of the target.
    #[cfg(target_feature = "neon")]
    unsafe {
        core::arch::asm!(
            "movi v0.16b, #0",
            "movi v1.16b, #0",
            "movi v2.16b, #0",
            "movi v3.16b, #0",
            "movi v4.16b, #0",
            "movi v5.16b, #0",
            "movi v6.16b, #0",
            "movi v7.16b, #0",
            "movi v8.16b, #0",
            "movi v9.16b, #0",
            "movi v10.16b, #0",
            "movi v11.16b, #0",
            "movi v12.16b, #0",
            "movi v13.16b, #0",
            "movi v14.16b, #0",
            "movi v15.16b, #0",
            "movi v16.16b, #0",
            "movi v17.16b, #0",
            "movi v18.16b, #0",
            "movi v19.16b, #0",
            "movi v20.16b, #0",
            "movi v21.16b, #0",
            "movi v22.16b, #0",
            "movi v23.16b, #0",
            "movi v24.16b, #0",
            "movi v25.16b, #0",
            "movi v26.16b, #0",
            "movi v27.16b, #0",
            "movi v28.16b, #0",
            "movi v29.16b, #0",
            "movi v30.16b, #0",
            "movi v31.16b, #0",
            out("v0") _, out("v1") _, out("v2") _, out("v3") _, out("v4") _, out("v5") _,
            out("v6") _, out("v7") _, out("v8") _, out("v9") _, out("v10") _, out("v11") _,
            out("v12") _, out("v13") _, out("v14") _, out("v15") _, out("v16") _,
            out("v17") _, out("v18") _, out("v19") _, out("v20") _, out("v21") _,
            out("v22") _, out("v23") _, out("v24") _, out("v25") _, out("v26") _,
            out("v27") _, out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            options(nomem, nostack),
        );
    }
}

// For the scan of `leftovers/`: [`clear`] has just written what is below it.
#[cfg(all(
    oxirush_security_hooks,
    not(oxirush_security_unwiped),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[inline(always)]
pub(crate) fn stack_pointer() -> usize {
    let pointer: usize;
    // SAFETY: the instruction only reads the stack pointer.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {}, rsp", out(reg) pointer, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("mov {}, sp", out(reg) pointer, options(nomem, nostack, preserves_flags));
    }
    pointer
}

// Exists only on a processor with the instructions: [`Snow3g::new`] checks.
pub(crate) struct Snow3g {
    // The stages are `lfsr[at..at + 16]`. Three clocks write the next three
    // words after them.
    lfsr: [u32; 32],
    at: usize,
    // R1, R2 and R3.
    r: [u32; 3],
    // The words of the last three clocks. The last `pending` ones are not
    // taken yet.
    ready: [u32; 3],
    pending: usize,
}

impl Snow3g {
    pub(crate) fn new(stages: [u32; 16]) -> Option<Self> {
        if !available() {
            return None;
        }
        // SAFETY: `available` has just seen the instructions.
        Some(unsafe { arch::snow3g_new(stages) })
    }

    pub(crate) fn fill(&mut self, words: &mut [u32]) {
        // SAFETY: `new` found the instructions.
        unsafe { arch::snow3g_fill(self, words) }
    }
}

impl Zeroize for Snow3g {
    fn zeroize(&mut self) {
        self.lfsr.zeroize();
        self.at.zeroize();
        self.r.zeroize();
        self.ready.zeroize();
        self.pending.zeroize();
    }
}

// Exists only on a processor with the instructions: [`Zuc::new`] checks.
pub(crate) struct Zuc {
    // The stages are `lfsr[at..at + 16]`. A clock writes the next one after
    // them.
    lfsr: [u32; 32],
    at: usize,
    // R1 and R2.
    r: [u32; 2],
}

impl Zuc {
    pub(crate) fn new(stages: [u32; 16]) -> Option<Self> {
        if !available() {
            return None;
        }
        // SAFETY: `available` has just seen the instructions.
        Some(unsafe { arch::zuc_new(stages) })
    }

    pub(crate) fn fill(&mut self, words: &mut [u32]) {
        // SAFETY: `new` found the instructions.
        unsafe { arch::zuc_fill(self, words) }
    }
}

impl Zeroize for Zuc {
    fn zeroize(&mut self) {
        self.lfsr.zeroize();
        self.at.zeroize();
        self.r.zeroize();
    }
}

// `N` messages at once: word `i` of every array is that of message `i`.
//
// Exists only on a processor with the instructions for `N`: `new` checks.
#[cfg(feature = "batch")]
pub(crate) struct Snow3gLanes<const N: usize> {
    // The stages are `lfsr[at..at + 16]`. A clock writes the next ones after
    // them.
    lfsr: [[u32; N]; 32],
    // R1, R2 and R3.
    r: [[u32; N]; 3],
    at: usize,
}

// As [`Snow3gLanes`].
#[cfg(feature = "batch")]
pub(crate) struct ZucLanes<const N: usize> {
    // The stages are `lfsr[at..at + 16]`. A clock writes the next ones after
    // them.
    lfsr: [[u32; N]; 32],
    // R1 and R2.
    r: [[u32; N]; 2],
    at: usize,
}

#[cfg(feature = "batch")]
pub(crate) trait Generators<const N: usize>: Zeroize {
    // Sets the registers to zero too.
    fn load(&mut self, lane: usize, stages: &[u32; 16]);

    // One clock for each of `words`. A generator whose word of
    // `initialization` is all ones is in its initialization, and its word
    // means nothing.
    fn clocks(&mut self, initialization: [u32; N], words: &mut [[u32; N]]);
}

#[cfg(feature = "batch")]
macro_rules! lane_generators {
    ($generators:ident, $registers:literal, $lanes:literal, $available:path, $clocks:path) => {
        impl $generators<$lanes> {
            // Generators without a key.
            pub(crate) fn new() -> Option<Self> {
                $available().then_some(Self {
                    lfsr: [[0; $lanes]; 32],
                    r: [[0; $lanes]; $registers],
                    at: 0,
                })
            }
        }

        impl Generators<$lanes> for $generators<$lanes> {
            fn load(&mut self, lane: usize, stages: &[u32; 16]) {
                for (stage, word) in self.lfsr[self.at..].iter_mut().zip(stages) {
                    stage[lane] = *word;
                }
                for register in &mut self.r {
                    register[lane] = 0;
                }
            }

            fn clocks(&mut self, initialization: [u32; $lanes], words: &mut [[u32; $lanes]]) {
                // SAFETY: `new` found the instructions.
                unsafe { $clocks(self, initialization, words) }
            }
        }

        impl Zeroize for $generators<$lanes> {
            fn zeroize(&mut self) {
                self.lfsr.zeroize();
                self.r.zeroize();
                self.at.zeroize();
            }
        }
    };
}

#[cfg(feature = "batch")]
lane_generators!(Snow3gLanes, 3, 4, available, arch::snow3g_lanes_clocks);
#[cfg(feature = "batch")]
lane_generators!(ZucLanes, 2, 4, available, arch::zuc_lanes_clocks);
#[cfg(all(target_arch = "x86_64", feature = "batch"))]
lane_generators!(Snow3gLanes, 3, 8, wide_available, wide::snow3g_lanes_clocks);
#[cfg(all(target_arch = "x86_64", feature = "batch"))]
lane_generators!(ZucLanes, 2, 8, wide_available, wide::zuc_lanes_clocks);

// Above this many messages, eight generators are faster than four.
#[cfg(all(target_arch = "x86_64", feature = "batch"))]
const WIDE_FROM: usize = 4;

// Returns `false` on a processor without the instructions, and then does
// nothing.
#[cfg(feature = "batch")]
pub(crate) fn snow3g_lanes<S: lanes::Stream>(
    count: usize,
    streams: impl Iterator<Item = S>,
) -> bool {
    if count == 0 {
        return available();
    }
    #[cfg(target_arch = "x86_64")]
    if count > WIDE_FROM
        && let Some(mut generators) = Snow3gLanes::<8>::new()
    {
        lanes::run(&mut generators, streams);
        return true;
    }
    let Some(mut generators) = Snow3gLanes::<4>::new() else {
        return false;
    };
    lanes::run(&mut generators, streams);
    true
}

// As [`snow3g_lanes`].
#[cfg(feature = "batch")]
pub(crate) fn zuc_lanes<S: lanes::Stream>(count: usize, streams: impl Iterator<Item = S>) -> bool {
    if count == 0 {
        return available();
    }
    #[cfg(target_arch = "x86_64")]
    if count > WIDE_FROM
        && let Some(mut generators) = ZucLanes::<8>::new()
    {
        lanes::run(&mut generators, streams);
        return true;
    }
    let Some(mut generators) = ZucLanes::<4>::new() else {
        return false;
    };
    lanes::run(&mut generators, streams);
    true
}

// The eleven round keys of AES-128. The first octet is the low one of the
// number.
pub(crate) type AesSchedule = [u128; 11];

// Proof that the processor has the instructions.
#[derive(Clone, Copy)]
pub(crate) struct Instructions(());

impl Instructions {
    pub(crate) fn detect() -> Option<Self> {
        available().then_some(Self(()))
    }

    // Returns the tag and the window after the groups.
    pub(crate) fn eia3_groups(
        self,
        tag: u32,
        window: u64,
        groups: &[[u8; 4]],
        words: &[u32],
    ) -> (u32, u64) {
        // SAFETY: `detect` found the instructions.
        unsafe { arch::eia3_groups(tag, window, groups, words) }
    }

    // The caller has the array: returned from here, it would be copied.
    pub(crate) fn aes_schedules<const N: usize>(
        self,
        keys: [&[u8; 16]; N],
        schedules: &mut [AesSchedule; N],
    ) {
        // SAFETY: `detect` found the instructions.
        unsafe { arch::aes_schedules(keys, schedules) }
    }

    pub(crate) fn aes_encrypt<const N: usize>(
        self,
        schedules: [&AesSchedule; N],
        blocks: &mut [u128; N],
    ) {
        // One block goes through registers. In memory, the program writes it as
        // two halves, and a load of the whole then waits for both.
        if let [block] = blocks.as_mut_slice() {
            // SAFETY: `detect` found the instructions.
            *block = unsafe { arch::aes_encrypt_block(schedules[0], *block) };
            return;
        }
        // SAFETY: `detect` found the instructions.
        unsafe { arch::aes_encrypt(schedules, blocks) }
    }

    // The blocks of a message are `first`, if there is one, `body` and `last`.
    pub(crate) fn aes_cbc_mac<const N: usize>(
        self,
        schedules: [&AesSchedule; N],
        first: [Option<u128>; N],
        body: [&[[u8; 16]]; N],
        last: &[u128; N],
    ) -> [u128; N] {
        // SAFETY: `detect` found the instructions.
        unsafe { arch::aes_cbc_mac(schedules, first, body, last) }
    }

    // A counter block is the eight octets of `prefix`, then its number.
    pub(crate) fn aes_ctr(self, schedule: &AesSchedule, prefix: u64, data: &mut [u8]) {
        // SAFETY: `detect` found the instructions.
        unsafe { arch::aes_ctr(schedule, prefix, data) }
    }

    // The polynomial of the blocks at P, times P.
    pub(crate) fn eia1_blocks(self, p: u64, blocks: &[[u8; 8]], last: Option<u64>) -> u64 {
        // SAFETY: `detect` found the instructions.
        unsafe { arch::eia1_blocks(p, blocks, last) }
    }
}

// The low word, then the high word.
#[inline]
pub(crate) fn carry_less_product(x: u64, y: u64) -> Option<(u64, u64)> {
    if !available() {
        return None;
    }
    // SAFETY: `available` has just seen the instructions.
    Some(unsafe { arch::carry_less_product(x, y) })
}

#[cfg(test)]
impl Snow3g {
    pub(crate) fn is_wiped(&self) -> bool {
        (self.lfsr, self.at, self.r, self.ready, self.pending) == ([0; 32], 0, [0; 3], [0; 3], 0)
    }
}

#[cfg(test)]
impl Zuc {
    pub(crate) fn is_wiped(&self) -> bool {
        (self.lfsr, self.at, self.r) == ([0; 32], 0, [0; 2])
    }
}

#[cfg(test)]
mod tests {
    use super::{available, scalar};
    use crate::common::ct::{clmul64, clmul128};
    use crate::common::input::{Bearer, Direction};
    use crate::common::nea::{nea_cipher, nea_cipher_bits};
    use crate::common::nia::{nia_mac, nia_mac_bits};
    use crate::common::snow3g::Snow3G;
    use crate::common::zuc::Zuc;
    use oxirush_utils::identity::Algorithm;

    // The vector generator of ZUC is wiped whole: its stages, where they start, and
    // R1 and R2.
    #[test]
    fn the_vector_generator_of_zuc_is_zero_once_wiped() {
        let Some(mut zuc) = super::Zuc::new([0x1234_5678; 16]) else {
            return;
        };
        let mut words = [0; 4];
        zuc.fill(&mut words);
        zeroize::Zeroize::zeroize(&mut zuc);
        assert_eq!((zuc.lfsr, zuc.at, zuc.r), ([0; 32], 0, [0; 2]));
    }

    // The vector generator of SNOW 3G is wiped whole: its stages, where they
    // start, R1 to R3, and the words that no call has taken yet.
    #[test]
    fn the_vector_generator_of_snow_3g_is_zero_once_wiped() {
        let Some(mut snow3g) = super::Snow3g::new([0x1234_5678; 16]) else {
            return;
        };
        let mut words = [0; 4];
        snow3g.fill(&mut words);
        assert_ne!(snow3g.pending, 0);
        zeroize::Zeroize::zeroize(&mut snow3g);
        assert_eq!((snow3g.lfsr, snow3g.at, snow3g.r), ([0; 32], 0, [0; 3]));
        assert_eq!((snow3g.ready, snow3g.pending), ([0; 3], 0));
    }

    // What wipes itself when it is dropped is zero after its drop: the
    // generators of SNOW 3G and ZUC, and the tag and the window of
    // 128-EIA3.
    #[test]
    fn what_wipes_itself_is_zero_once_dropped() {
        crate::bounded(|| {
            use crate::common::nia::{BitString, Eia3};
            use core::mem::ManuallyDrop;
            let mut words = [0; 4];
            let mut snow3g = ManuallyDrop::new(Snow3G::start([1, 2, 3, 4], [5, 6, 7, 8]));
            snow3g.fill(&mut words);
            let mut zuc = ManuallyDrop::new(Zuc::new(&[1; 16], &[2; 16]));
            zuc.fill(&mut words);
            let message = [0x5a; 9];
            let mut eia3 = ManuallyDrop::new(Eia3::new(BitString::whole(&message)));
            let keystream: Vec<u32> = (1..=eia3.words() as u32)
                .map(|i| 0x9e37_79b9u32.wrapping_mul(i))
                .collect();
            eia3.take(&keystream);
            assert!(!snow3g.is_wiped() && !zuc.is_wiped() && !eia3.is_wiped());
            // SAFETY: each value is dropped once and only read after. Its
            // fields are integers, which its drop sets to zero.
            unsafe {
                ManuallyDrop::drop(&mut snow3g);
                ManuallyDrop::drop(&mut zuc);
                ManuallyDrop::drop(&mut eia3);
            }
            assert!(snow3g.is_wiped());
            assert!(zuc.is_wiped());
            assert!(eia3.is_wiped());
        });
    }

    // The instructions are found where the vector paths are, and not where
    // `scalar` turns those off.
    #[test]
    fn the_instructions_are_found_where_the_vector_paths_are() {
        assert_eq!(super::Instructions::detect().is_some(), available());
        assert!(scalar(|| super::Instructions::detect().is_none()));
    }

    // The instruction gives the carry-less product where the vector paths
    // are, and nothing where they are not.
    #[test]
    fn the_instruction_gives_the_carry_less_product_where_the_vector_paths_are() {
        let (x, y) = (0x8000_0000_0000_0001, u64::MAX);
        let product = scalar(|| clmul128(x, y));
        assert_eq!(
            super::carry_less_product(x, y),
            available().then_some(product)
        );
        assert_eq!(scalar(|| super::carry_less_product(x, y)), None);
    }

    // Numbers that look random, the same at every run.
    fn random(seed: u64) -> impl FnMut() -> u64 {
        let mut state = seed;
        move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        }
    }

    fn octets<const N: usize>(next: &mut impl FnMut() -> u64) -> [u8; N] {
        core::array::from_fn(|_| next() as u8)
    }

    // The tests below compare what the vector instructions give with what
    // the scalar code gives. On a processor without the instructions both
    // are the scalar code, and they say so.
    fn vector_path() -> bool {
        if !available() {
            eprintln!("this processor has no vector path: the scalar code is compared with itself");
        }
        available()
    }

    // The words of both generators, taken in pieces of every length so
    // that SNOW 3G, which makes three at once, has words left over in
    // every way.
    #[test]
    fn the_vector_generators_give_the_words_of_the_scalar_ones() {
        vector_path();
        let mut next = random(0x9e37_79b9_7f4a_7c15);
        for round in 0..400 {
            let (key, iv): ([u8; 16], [u8; 16]) = (octets(&mut next), octets(&mut next));
            // A key and an IV of one repeated octet now and then: the
            // S-boxes then see the same octet in every place
            let (key, iv) = match round % 8 {
                6 => ([key[0]; 16], [iv[0]; 16]),
                7 => ([0xff; 16], [0x00; 16]),
                _ => (key, iv),
            };
            let pieces: Vec<usize> = (0..40).map(|_| (next() % 9) as usize).collect();

            let mut vector = Snow3G::new(&key, &iv);
            let mut reference = scalar(|| Snow3G::new(&key, &iv));
            for &piece in &pieces {
                let (mut words, mut expected) = (vec![0; piece], vec![0; piece]);
                vector.fill(&mut words);
                reference.fill(&mut expected);
                assert_eq!(words, expected, "SNOW 3G, key {key:02x?}, IV {iv:02x?}");
                assert_eq!(vector.next_word(), reference.next_word());
            }

            let mut vector = Zuc::new(&key, &iv);
            let mut reference = scalar(|| Zuc::new(&key, &iv));
            for &piece in &pieces {
                let (mut words, mut expected) = (vec![0; piece], vec![0; piece]);
                vector.fill(&mut words);
                reference.fill(&mut expected);
                assert_eq!(words, expected, "ZUC, key {key:02x?}, IV {iv:02x?}");
                assert_eq!(vector.next_word(), reference.next_word());
            }
        }
    }

    // The six algorithms on both paths, on messages of every length up to
    // 300 octets and of some longer ones, in whole octets and at every
    // number of bits of the last octet.
    #[test]
    fn the_six_algorithms_give_the_same_on_both_paths() {
        crate::bounded(|| {
            vector_path();
            let mut next = random(0xd1b5_4a32_d192_ed03);
            let lengths = (0..=300).chain([511, 512, 513, 767, 768, 1500, 2999, 3000]);
            for length in lengths {
                let key: [u8; 16] = octets(&mut next);
                let count = next() as u32;
                let bearer = Bearer::new((next() % 32) as u8).unwrap();
                let direction = Direction::try_from((next() % 2) as u8).unwrap();
                let message: Vec<u8> = (0..length).map(|_| next() as u8).collect();
                let bits = (8 * length as u64).saturating_sub(next() % 8);

                for algorithm in [Algorithm::Snow3g, Algorithm::Aes, Algorithm::Zuc] {
                    let (mut data, mut expected) = (message.clone(), message.clone());
                    nea_cipher(&key, count, bearer, direction, &mut data, algorithm);
                    scalar(|| nea_cipher(&key, count, bearer, direction, &mut expected, algorithm));
                    assert_eq!(data, expected, "{algorithm:?}, {length} octets");

                    let (mut data, mut expected) = (message.clone(), message.clone());
                    nea_cipher_bits(&key, count, bearer, direction, &mut data, bits, algorithm)
                        .unwrap();
                    scalar(|| {
                        nea_cipher_bits(
                            &key,
                            count,
                            bearer,
                            direction,
                            &mut expected,
                            bits,
                            algorithm,
                        )
                    })
                    .unwrap();
                    assert_eq!(data, expected, "{algorithm:?}, {bits} bits");
                }

                for algorithm in [Algorithm::Snow3g, Algorithm::Aes, Algorithm::Zuc] {
                    let mac = nia_mac(&key, count, bearer, direction, &message, algorithm);
                    let expected =
                        scalar(|| nia_mac(&key, count, bearer, direction, &message, algorithm));
                    assert_eq!(mac, expected, "{algorithm:?}, {length} octets");

                    let mac =
                        nia_mac_bits(&key, count, bearer, direction, &message, bits, algorithm);
                    let expected = scalar(|| {
                        nia_mac_bits(&key, count, bearer, direction, &message, bits, algorithm)
                    });
                    assert_eq!(mac, expected, "{algorithm:?}, {bits} bits");
                }
            }
        });
    }

    #[test]
    fn the_carry_less_product_is_that_of_the_scalar_code() {
        vector_path();
        let mut next = random(0x2545_f491_4f6c_dd1d);
        let edges = [0, 1, u64::MAX, 1 << 63, 0x8000_0000_0000_0001];
        for round in 0..20_000 {
            let (x, y) = match round {
                0..25 => (edges[round / 5], edges[round % 5]),
                _ => (next(), next()),
            };
            assert_eq!(clmul128(x, y), scalar(|| clmul128(x, y)), "{x:#x} {y:#x}");
            assert_eq!(clmul64(x, y), scalar(|| clmul64(x, y)), "{x:#x} {y:#x}");
        }
    }

    // The key expansion and the cipher of FIPS 197, Appendices A.1 and
    // C.1, and several keys side by side against the `aes` crate.
    #[test]
    fn aes_on_the_instructions_is_that_of_fips_197() {
        use aes::Aes128Enc;
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        let Some(instructions) = super::Instructions::detect() else {
            eprintln!("this processor has no AES instructions: nothing is compared");
            return;
        };

        let key = 0x2b7e_1516_28ae_d2a6_abf7_1588_09cf_4f3cu128.to_be_bytes();
        let mut schedules = [[0; 11]];
        instructions.aes_schedules([&key], &mut schedules);
        let round_key = |round: usize| u128::from_be_bytes(schedules[0][round].to_le_bytes());
        assert_eq!(round_key(0), u128::from_be_bytes(key));
        assert_eq!(round_key(1), 0xa0fa_fe17_8854_2cb1_23a3_3939_2a6c_7605);
        assert_eq!(round_key(10), 0xd014_f9a8_c9ee_2589_e13f_0cc8_b663_0ca6);

        let key = 0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0fu128.to_be_bytes();
        let plaintext = 0x0011_2233_4455_6677_8899_aabb_ccdd_eeffu128.to_be_bytes();
        let mut schedules = [[0; 11]];
        instructions.aes_schedules([&key], &mut schedules);
        let mut block = [u128::from_le_bytes(plaintext)];
        instructions.aes_encrypt(schedules.each_ref(), &mut block);
        assert_eq!(
            u128::from_be_bytes(block[0].to_le_bytes()),
            0x69c4_e0d8_6a7b_0430_d8cd_b780_70b4_c55a
        );

        let mut next = random(0x510e_527f_ade6_82d1);
        for _ in 0..200 {
            let keys: [[u8; 16]; 8] = core::array::from_fn(|_| octets(&mut next));
            let blocks: [[u8; 16]; 8] = core::array::from_fn(|_| octets(&mut next));
            let mut schedules = [[0; 11]; 8];
            instructions.aes_schedules(keys.each_ref(), &mut schedules);
            let mut encrypted = blocks.map(u128::from_le_bytes);
            instructions.aes_encrypt(schedules.each_ref(), &mut encrypted);
            for ((key, block), encrypted) in keys.iter().zip(blocks).zip(encrypted) {
                let mut expected = block;
                Aes128Enc::new(key.into()).encrypt_block((&mut expected).into());
                assert_eq!(encrypted.to_le_bytes(), expected, "key {key:02x?}");
            }
        }
    }

    // `scalar` turns the vector paths off for its closure and for nothing
    // after it.
    #[test]
    fn scalar_turns_the_vector_paths_off_for_its_closure_alone() {
        let before = available();
        assert!(!scalar(available));
        assert!(!scalar(|| scalar(available) || available()));
        assert_eq!(available(), before);
    }
}
