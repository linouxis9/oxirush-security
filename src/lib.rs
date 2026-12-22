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

//! Security for 5G and 4G NAS: authentication, key derivation, integrity,
//! ciphering and SUCI.
//!
//! # Examples
//!
//! ```rust
//! use oxirush_security::identity::Algorithm;
//! use oxirush_security::nas_5gs::{
//!     KAmf, NasConnection, derive_knas_enc, derive_knas_int, nas_cipher, nas_mac,
//! };
//! use oxirush_security::{Direction, NasCount};
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // KAMF, the key of the AMF
//!     let k_amf = "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4";
//!     let k_amf = KAmf::from_slice(&hex::decode(k_amf)?)?;
//!
//!     // The NAS keys of the algorithms that the AMF selected: 128-NEA2 and
//!     // 128-NIA2, both AES
//!     let (nea2, nia2) = (Algorithm::Aes, Algorithm::Aes);
//!     let k_nas_enc = derive_knas_enc(&k_amf, nea2);
//!     let k_nas_int = derive_knas_int(&k_amf, nia2);
//!     assert_eq!(hex::encode(k_nas_enc.as_octets()), "f47ae570afde775373d1b313d2176f54");
//!     assert_eq!(hex::encode(k_nas_int.as_octets()), "28ddb5356880149b9fee22f2367522a4");
//!
//!     // An uplink SECURITY MODE COMPLETE on 3GPP access with NAS COUNT 0: cipher
//!     // it, then compute the MAC over the sequence number and the ciphertext
//!     let (count, access, uplink) = (NasCount::ZERO, NasConnection::ThreeGpp, Direction::Uplink);
//!     let mut message = [0x7e, 0x00, 0x5e];
//!     nas_cipher(&k_nas_enc, count, access, uplink, &mut message, nea2);
//!     let protected = [&[count.sequence_number()][..], &message].concat();
//!     let mac = nas_mac(&k_nas_int, count, access, uplink, &protected, nia2);
//!     assert_eq!((hex::encode(message), mac), ("b57dc8".to_string(), 0x6d23_a0b3));
//!     Ok(())
//! }
//! ```
//!
//! The [README](https://github.com/linouxis9/oxirush-security#readme) has an
//! example for each task.
//!
//! # Modules
//!
//! | Module | Contents |
//! |--------|----------|
//! | [`milenage`] | MILENAGE, and the authentication of a subscriber on both sides |
//! | [`eap_aka_prime`] | The keys of EAP-AKA' |
//! | [`nas_5gs`] | 5G keys, NAS protection and SUCI (TS 33.501) |
//! | [`nas_eps`] | 4G keys and NAS protection (TS 33.401) |
//! | [`batch`] | Many messages or subscribers in one call |
//! | [`kdf`] | The 3GPP key derivation function, for a key that the crate does not derive |
//! | [`identity`] | PLMN, SUPI, SUCI and GUTI, from `oxirush-utils` |
//!
//! # Protecting messages
//!
//! | Use | For |
//! |-----|-----|
//! | `nas_cipher`, `nas_mac` | One message |
//! | [`CipheringContext`], [`IntegrityContext`] | Several messages with one key: with the AES instructions, the key is prepared once |
//! | [`batch::cipher`], [`batch::mac`] | Messages of many UEs at the same time |
//!
//! The caller keeps the NAS COUNTs, and never uses one twice with the same key
//! in the same direction. See [`NasCount`].
//!
//! No public function panics on its arguments. You can pass octets from a peer.
//!
//! # Secrets
//!
//! Keys and responses are wiped when they are dropped, and `{:?}` hides their
//! octets.
//!
//! On x86-64 and AArch64, each operation that computes with a key also clears
//! the stack and the registers that it used. On other targets it clears the
//! stack only.
//!
//! Some copies can remain:
//!
//! - A key, a context or a response that you move leaves its octets at the old
//!   address, on the stack or in the heap. `?`, `unwrap` and a `Vec` that grows
//!   also move. Create it where it stays and pass references, or use [`wiped`].
//! - `new`, `from`, `from_slice` and `clone` of a key copy its octets and clear
//!   nothing, and so does `clone` of a context or a `Milenage`. Call them inside
//!   [`wiped`] if the stack matters.
//! - The crate clears a fixed depth of the stack, at least twice what was
//!   measured. Another processor, compiler or dependency can use more.
//! - An unoptimized build uses more stack than the crate clears, unless debug
//!   assertions are on. It also leaves a result of up to 8 octets, such as that
//!   of `next_word` or `f2`.
//! - The system can write memory to swap or to a core dump.
//!
//! # Timing
//!
//! The NAS algorithms and MILENAGE have no branch and no memory access that
//! depends on a secret. This was checked in the code, not with time
//! measurements. The key derivations use the crate `sha2`, and SUCI uses
//! `x25519-dalek` and `p256`: their code was not checked.
//!
//! The code without vector instructions shifts and multiplies secret values. On
//! a small processor, this may not take constant time.
//!
//! Compare a MAC or a response with [`constant_time_eq`] or with the `accepts`
//! method of its type.
//!
//! # Stack
//!
//! | Call | Release build |
//! |------|--------------:|
//! | One message, a derivation, MILENAGE | 9 KiB |
//! | SUCI | 14 KiB |
//! | A batch | 19 KiB |
//!
//! With debug assertions, any call needs up to 53 KiB. These figures are from
//! Rust 1.98.1 on an AMD Ryzen 7 5800X3D (x86-64), rounded up. Leave room for
//! your own frames.
//!
//! Most of it is the clearing, which costs about 0.1 µs for each call. To turn
//! the clearing off for a whole program, build with
//! `RUSTFLAGS="--cfg oxirush_security_unwiped"`. Keys are still wiped.
//!
//! # Features
//!
//! | Feature | Adds | Needs |
//! |---------|------|-------|
//! | none | Everything that is not below | `no_std`, no allocator |
//! | `std` (default) | CPU detection on AArch64 systems other than Linux, Android and Apple's; `alloc` | The standard library |
//! | `alloc` | Functions that return a `Vec` or a `String` | An allocator |
//! | `suci` | [`nas_5gs::conceal_imsi`], [`nas_5gs::conceal_nai`] and [`nas_5gs::deconceal`] | `alloc`, and random numbers from `getrandom` |
//! | `batch` | The module [`batch`] | Nothing |
//! | `idna` | Checks of internationalized realms and usernames in a SUPI | `suci` |
//!
//! The crate uses vector and AES instructions if the processor has them.
//! Without an operating system it cannot detect them: enable them in the build,
//! for example with `-C target-feature=+ssse3,+sse4.1,+aes,+pclmulqdq` or
//! `+neon,+aes`. Add `+avx2` for eight messages side by side in a batch.
//! [`implementation`] returns what is in use.
//!
//! # Limits
//!
//! - The crate has not had a security audit.
//! - It does not encode NAS messages. `oxirush-nas` does.
//! - It has MILENAGE, not TUAK (TS 35.231).
//! - 3GPP publishes no test data for most key derivations. The 5G AKA keys and
//!   the keys of a move between 5G and 4G are checked against a second
//!   implementation. The other derivations are only checked against the text of
//!   the specification.
//!
//! # The OxiRush family
//!
//! - [oxirush-utils](https://docs.rs/oxirush-utils): 3GPP identities and JSON
//!   trees.
//! - [oxirush-aper](https://docs.rs/oxirush-aper): the aligned PER codec of
//!   NGAP and S1AP.
//! - [oxirush-nas](https://docs.rs/oxirush-nas): the NAS messages of 5G and 4G.
//! - [oxirush-security](https://docs.rs/oxirush-security): NAS security, AKA
//!   and key derivation.
//! - [oxirush-ngap](https://docs.rs/oxirush-ngap): NGAP, between a gNB and an
//!   AMF.
//! - [oxirush-s1ap](https://docs.rs/oxirush-s1ap): S1AP, between an eNB and an
//!   MME.
//! - [oxirush-gtp-u](https://docs.rs/oxirush-gtp-u): GTP-U tunnels and a test
//!   UPF.
//! - [oxirush-pfcp](https://docs.rs/oxirush-pfcp): PFCP, between an SMF and a
//!   UPF.
//! - [oxirush-sctp](https://docs.rs/oxirush-sctp): SCTP sockets for NGAP and
//!   S1AP.

// The tests use the standard library, whatever the features of the build.
#![cfg_attr(not(test), no_std)]
// The build of every feature checks the links to what a feature brings.
#![cfg_attr(
    not(all(feature = "batch", feature = "suci")),
    allow(rustdoc::broken_intra_doc_links)
)]
// Only `common::simd` allows `unsafe`, and says why.
#![deny(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(all(feature = "std", not(test)))]
extern crate std;

#[cfg(feature = "batch")]
#[cfg_attr(docsrs, doc(cfg(feature = "batch")))]
pub mod batch;
mod common;
pub mod eap_aka_prime;
pub mod milenage;
pub mod nas_5gs;
pub mod nas_eps;

// Runs the examples of the README as doctests. They need every feature.
#[cfg(all(doctest, feature = "suci", feature = "batch"))]
#[doc = include_str!("../README.md")]
struct Readme;

// Ends the whole run if `test` takes more than 2 minutes. A thread that loops for
// good cannot be stopped, and would slow the other tests down.
#[cfg(test)]
fn bounded(test: impl FnOnce() + Send + 'static) {
    use std::io::Write;
    let name = std::thread::current().name().unwrap_or("a test").to_owned();
    let (done, finished) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        test();
        let _ = done.send(());
    });
    let bound = core::time::Duration::from_secs(120);
    if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = finished.recv_timeout(bound) {
        let _ = writeln!(std::io::stderr(), "{name} still runs after {bound:?}");
        std::process::exit(101);
    }
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}

/// The 3GPP key derivation function (TS 33.220 Annex B.2).
///
/// Use it for a key that the crate does not derive.
pub mod kdf {
    pub use crate::common::kdf::{derive_algorithm_key, extract_128, kdf};
}

// What 5GS and EPS share. The keys of a system are in its module.
pub use common::algo::{
    DEFAULT_CIPHERING_PREFERENCE, DEFAULT_INTEGRITY_PREFERENCE, select_ciphering_algorithm,
    select_integrity_algorithm,
};
pub use common::code::{Implementation, implementation};
pub use common::context::{CipheringContext, IntegrityContext};
pub use common::ct::constant_time_eq;
pub use common::error::SecurityError;
pub use common::input::{AccessKeyCount, Bearer, Count, Direction, NasCount};
pub use common::keys::{Autn, CipheringKey, Ck, Ik, IntegrityKey, Rand};
pub use common::snow3g::Snow3G;
pub use common::zuc::Zuc;
/// Runs `work`, then clears 8 KiB of the stack below the caller, and the
/// registers.
///
/// Use it when you move a key, for example to the heap. A move leaves the
/// octets of the key at the old address.
///
/// - On targets other than x86-64 and AArch64, it does not clear the registers.
/// - With debug assertions it clears 48 KiB, and needs that much stack.
/// - With `--cfg oxirush_security_unwiped` it clears nothing.
///
/// # Examples
///
/// ```
/// use oxirush_security::nas_5gs::{KAmf, derive_knas_int};
/// use oxirush_security::identity::Algorithm;
///
/// let kamf = KAmf::new(&[0x11; 32]);
/// let key = oxirush_security::wiped(|| Box::new(derive_knas_int(&kamf, Algorithm::Aes)));
/// # let _ = key;
/// ```
#[inline(always)]
pub fn wiped<R>(work: impl FnOnce() -> R) -> R {
    common::wipe::caller(work)
}

/// The identities of 3GPP networks.
///
/// This is the module `identity` of oxirush-utils. In its examples, read
/// `oxirush_security` for `oxirush_utils`.
///
/// ---
pub use oxirush_utils::identity;

// For the fuzz targets, the emulated AArch64 program and the scan of leftovers.
#[cfg(oxirush_security_hooks)]
#[doc(hidden)]
pub mod hooks {
    // Turns the clearing off for the whole program while `work` runs.
    #[cfg(not(oxirush_security_unwiped))]
    pub fn unwiped<R>(work: impl FnOnce() -> R) -> R {
        crate::common::wipe::hooks::unwiped(work)
    }

    // How many areas were cleared since the last call, and the address and the
    // length of the first eight. Under [`unwiped`], those that would have been
    // cleared.
    #[cfg(not(oxirush_security_unwiped))]
    pub fn cleared() -> (usize, [(usize, usize); 8]) {
        crate::common::wipe::hooks::cleared()
    }

    // Turns the vector code off for the whole program while `work` runs.
    pub fn scalar<R>(work: impl FnOnce() -> R) -> R {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        return crate::common::simd::scalar(work);
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        work()
    }

    pub use crate::common::nea::{nea_cipher, nea_cipher_bits};
    pub use crate::common::nia::{nia_mac, nia_mac_bits};

    // Turns the vectors of 256 bits off for the whole program while `work`
    // runs.
    pub fn narrow<R>(work: impl FnOnce() -> R) -> R {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        return crate::common::simd::narrow(work);
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        work()
    }
}
