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

//! Clears what an operation leaves behind it.
//!
//! `Zeroizing` wipes the values that a function names. It does not reach the
//! copies that the compiler makes on the stack and in the registers. So the
//! work of each public operation with a key runs in a frame of its own, and
//! then:
//!
//! - the stack below is set to zero, deeper than the work went;
//! - on x86-64 and AArch64, the registers that a call may change are set to
//!   zero.
//!
//! `leftovers/` measures how deep each operation goes, and fails when a depth
//! below is no longer enough. A build with `--cfg oxirush_security_unwiped`
//! clears nothing.

// Octets of stack cleared after each kind of work: multiples of 64, and at
// least twice the deepest that `leftovers/` measured. The scan fails above
// three quarters.
pub(crate) mod depth {
    // AES on its instructions, with the round keys of a context.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(crate) const AES_KEYED: usize = 1792;
    // AES on its instructions, from a key.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(crate) const AES: usize = 2304;
    // SNOW 3G or ZUC on one message, or a new generator.
    pub(crate) const MESSAGE: usize = 4096;
    // The `aes` crate, from a key. On x86 it has AVX-512F code that no machine
    // here runs: its frames were read in the binary, and are up to 1700 octets
    // larger.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub(crate) const PORTABLE: usize = 8192;
    // The `aes` crate, on a target where it has one code on instructions at
    // most.
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    pub(crate) const PORTABLE: usize = 6144;
    // Several messages side by side.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[cfg(feature = "batch")]
    pub(crate) const LANES: usize = 18432;
    // Words of keystream, a comparison, or a key that becomes another type.
    pub(crate) const WORDS: usize = 1536;
    // One HMAC-SHA-256.
    pub(crate) const DERIVATION: usize = 4096;
    // A scalar multiplication on Curve25519 or secp256r1.
    #[cfg(feature = "suci")]
    pub(crate) const SUCI: usize = 12288;
    // [`crate::wiped`]: twice the deepest operation that makes a keyed context.
    pub(crate) const CALLER: usize = 8192;
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
pub(crate) fn aes_keyed<R>(work: impl FnOnce() -> R) -> R {
    after::<{ depth::AES_KEYED }, R>(work)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
pub(crate) fn aes<R>(work: impl FnOnce() -> R) -> R {
    after::<{ depth::AES }, R>(work)
}

#[inline(always)]
pub(crate) fn message<R>(work: impl FnOnce() -> R) -> R {
    after::<{ depth::MESSAGE }, R>(work)
}

#[inline(always)]
pub(crate) fn portable<R>(work: impl FnOnce() -> R) -> R {
    after::<{ depth::PORTABLE }, R>(work)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
#[cfg(feature = "batch")]
pub(crate) fn lanes<R>(work: impl FnOnce() -> R) -> R {
    after::<{ depth::LANES }, R>(work)
}

#[inline(always)]
pub(crate) fn words<R>(work: impl FnOnce() -> R) -> R {
    after::<{ depth::WORDS }, R>(work)
}

#[inline(always)]
pub(crate) fn derivation<R>(work: impl FnOnce() -> R) -> R {
    after::<{ depth::DERIVATION }, R>(work)
}

#[inline(always)]
pub(crate) fn caller<R>(work: impl FnOnce() -> R) -> R {
    after::<{ depth::CALLER }, R>(work)
}

#[cfg(feature = "suci")]
#[inline(always)]
pub(crate) fn suci<R>(work: impl FnOnce() -> R) -> R {
    after::<{ depth::SUCI }, R>(work)
}

// Runs `work` in a frame of its own, then clears the registers and `DEPTH`
// octets of the stack below the caller.
//
// A function calls this last, so that it holds no copy of the result:
//
// - a result of one word stays in a register that the clearing does not write.
//   The clearing runs here, without a call that would save it on the stack;
// - `work` writes a larger result where the program wants it. The clearing then
//   runs in a drop, after the result is in its place.
#[inline(always)]
fn after<const DEPTH: usize, R>(work: impl FnOnce() -> R) -> R {
    #[cfg(oxirush_security_unwiped)]
    return work();
    #[cfg(not(oxirush_security_unwiped))]
    {
        let clear = Clear::<DEPTH>;
        if size_of::<R>() <= size_of::<usize>() {
            let result = below(work);
            clear.now();
            result
        } else {
            let _clear = clear;
            below(work)
        }
    }
}

// Never inlined: the stack of `work` is below the caller.
#[cfg(not(oxirush_security_unwiped))]
#[inline(never)]
fn below<R>(work: impl FnOnce() -> R) -> R {
    work()
}

// Clears when it is dropped, or at [`now`](Self::now).
#[cfg(not(oxirush_security_unwiped))]
struct Clear<const DEPTH: usize>;

#[cfg(not(oxirush_security_unwiped))]
impl<const DEPTH: usize> Clear<DEPTH> {
    #[inline(always)]
    fn now(self) {
        core::mem::ManuallyDrop::new(self).clear();
    }
}

// For a build with debug assertions, whose code goes several times deeper:
// twice the deepest measured.
#[cfg(not(oxirush_security_unwiped))]
const UNOPTIMIZED: usize = 49152;

#[cfg(not(oxirush_security_unwiped))]
impl<const DEPTH: usize> Drop for Clear<DEPTH> {
    #[inline(always)]
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(not(oxirush_security_unwiped))]
impl<const DEPTH: usize> Clear<DEPTH> {
    #[inline(always)]
    fn clear(&self) {
        // In assembly, without a call.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let depth = if cfg!(debug_assertions) {
                UNOPTIMIZED
            } else {
                DEPTH
            };
            // The scan is told first, so that what this puts on the stack is
            // cleared too. It is told as well when it has turned the clearing
            // off.
            #[cfg(oxirush_security_hooks)]
            {
                hooks::note(crate::common::simd::stack_pointer() - depth, depth);
                if !hooks::wiping() {
                    return;
                }
            }
            crate::common::simd::clear(depth);
        }
        // The frame of a function is where those of the work were. The
        // registers stay as they are.
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            #[cfg(oxirush_security_hooks)]
            if !hooks::wiping() {
                return;
            }
            if cfg!(debug_assertions) {
                stack::<UNOPTIMIZED>();
            } else {
                stack::<DEPTH>();
            }
        }
    }
}

// The frame of this function is where those of the work were.
#[cfg(not(any(
    oxirush_security_unwiped,
    target_arch = "x86_64",
    target_arch = "aarch64"
)))]
#[inline(never)]
fn stack<const DEPTH: usize>() {
    let mut area = [0u8; DEPTH];
    // The compiler cannot tell that nothing reads the zeros.
    core::hint::black_box(&mut area);
    #[cfg(oxirush_security_hooks)]
    hooks::note(area.as_ptr() as usize, DEPTH);
}

// For the scan of `leftovers/`.
#[cfg(all(oxirush_security_hooks, not(oxirush_security_unwiped)))]
pub(crate) mod hooks {
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    static UNWIPED: AtomicBool = AtomicBool::new(false);
    // How many areas were cleared, and the address and octets of the first
    // ones.
    static AREAS: AtomicUsize = AtomicUsize::new(0);
    static NOTED: [[AtomicUsize; 2]; KEPT] =
        [const { [AtomicUsize::new(0), AtomicUsize::new(0)] }; KEPT];
    pub(crate) const KEPT: usize = 8;

    pub(crate) fn wiping() -> bool {
        !UNWIPED.load(Ordering::Relaxed)
    }

    // Runs `work` without the clearing.
    pub(crate) fn unwiped<R>(work: impl FnOnce() -> R) -> R {
        let before = UNWIPED.swap(true, Ordering::Relaxed);
        let result = work();
        UNWIPED.store(before, Ordering::Relaxed);
        result
    }

    #[inline(always)]
    pub(super) fn note(address: usize, octets: usize) {
        let at = AREAS.fetch_add(1, Ordering::Relaxed);
        if let Some([noted_address, noted_octets]) = NOTED.get(at) {
            noted_address.store(address, Ordering::Relaxed);
            noted_octets.store(octets, Ordering::Relaxed);
        }
    }

    // The areas cleared since the last call.
    pub(crate) fn cleared() -> (usize, [(usize, usize); KEPT]) {
        let areas = AREAS.swap(0, Ordering::Relaxed);
        let noted = core::array::from_fn(|at| {
            let [address, octets] = &NOTED[at];
            (
                address.load(Ordering::Relaxed),
                octets.load(Ordering::Relaxed),
            )
        });
        (areas, noted)
    }
}
