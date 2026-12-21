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

//! The key derivation function of TS 33.220 Annex B.2.

use crate::common::error::SecurityError;
use crate::common::wipe;
use zeroize::Zeroizing;

// The length of a parameter has two octets.
const MAXIMUM_PARAMETER: usize = u16::MAX as usize;

/// Returns HMAC-SHA-256 of `s` with `key`, the KDF of TS 33.220 Annex B.2.
///
/// `s` is what [`build_s`](crate::kdf::build_s) returns. The result is a key,
/// which is wiped when it is dropped.
pub fn kdf(key: &[u8], s: &[u8]) -> Zeroizing<[u8; 32]> {
    wipe::derivation(|| Zeroizing::new(super::sha256::hmac_sha256(key, s)))
}

/// Builds the string S of the KDF: `fc`, then each parameter with its length.
///
/// # Errors
///
/// [`InputTooLong`](SecurityError::InputTooLong) if a parameter is longer than
/// 65,535 octets.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn build_s(fc: u8, params: &[&[u8]]) -> Result<alloc::vec::Vec<u8>, SecurityError> {
    // The vector never grows: a move would leave a copy of a key in freed
    // memory.
    let mut s =
        alloc::vec::Vec::with_capacity(1 + params.iter().map(|p| p.len() + 2).sum::<usize>());
    s.push(fc);
    for parameter in params {
        s.extend_from_slice(checked_parameter(parameter)?);
        s.extend_from_slice(&(parameter.len() as u16).to_be_bytes());
    }
    Ok(s)
}

pub(crate) fn checked_parameter(parameter: &[u8]) -> Result<&[u8], SecurityError> {
    if parameter.len() > MAXIMUM_PARAMETER {
        Err(SecurityError::InputTooLong {
            maximum: MAXIMUM_PARAMETER,
            got: parameter.len(),
        })
    } else {
        Ok(parameter)
    }
}

// The KDF, whose hasher gets the parameters one after the other: S would be a
// copy of a key in memory.
//
// The parameters fit their length: they are arrays, or went through
// [`checked_parameter`].
pub(crate) fn derive(key: &[u8], fc: u8, params: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest;
    super::sha256::hmac_sha256_of(key, |s| {
        s.update([fc]);
        for parameter in params {
            debug_assert!(parameter.len() <= MAXIMUM_PARAMETER);
            s.update(parameter);
            s.update((parameter.len() as u16).to_be_bytes());
        }
    })
}

// The parameters of TS 33.501 Annex A.8 and TS 33.401 Annex A.7.
pub(crate) fn algorithm_key(key: &[u8; 32], fc: u8, algo_type: u8, algo_id: u8) -> [u8; 16] {
    let mut full = derive(key, fc, &[&[algo_type], &[algo_id]]);
    let algorithm_key = low_128(&full);
    zeroize::Zeroize::zeroize(&mut full);
    algorithm_key
}

/// Derives the key of an algorithm from its numbers (TS 33.501 Annex A.8 and
/// A.9, TS 33.401 Annex A.7).
///
/// The typed functions, such as
/// [`nas_5gs::derive_knas_int`](crate::nas_5gs::derive_knas_int), take the four
/// known algorithms. Use this one for another identity.
///
/// - `fc` is 0x69 for KAMF, KgNB or KSN, and 0x15 for KASME or KeNB.
/// - `algorithm_type` is the type distinguisher: 0x01 for NAS ciphering, 0x02
///   for NAS integrity, up to 0x06 for UP integrity.
/// - `algorithm` is the identity of the algorithm.
///
/// # Examples
///
/// ```
/// use oxirush_security::kdf::derive_algorithm_key;
/// use oxirush_security::identity::Algorithm;
/// use oxirush_security::nas_5gs::{KAmf, derive_knas_int};
///
/// let k_amf = "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4";
/// let k_amf: [u8; 32] = hex::decode(k_amf).unwrap().try_into().unwrap();
/// // KNASint of 128-NIA2: the type distinguisher 0x02, the identity 2
/// let key = derive_algorithm_key(&k_amf, 0x69, 0x02, 2);
/// assert_eq!(hex::encode(*key), "28ddb5356880149b9fee22f2367522a4");
/// assert_eq!(*key, *derive_knas_int(&KAmf::new(&k_amf), Algorithm::Aes).as_octets());
/// ```
pub fn derive_algorithm_key(
    key: &[u8; 32],
    fc: u8,
    algorithm_type: u8,
    algorithm: u8,
) -> Zeroizing<[u8; 16]> {
    wipe::derivation(|| Zeroizing::new(algorithm_key(key, fc, algorithm_type, algorithm)))
}

/// Returns the 128 least significant bits of a KDF output, as the algorithm
/// keys use them.
pub fn extract_128(full: &[u8; 32]) -> Zeroizing<[u8; 16]> {
    wipe::words(|| Zeroizing::new(low_128(full)))
}

pub(crate) fn low_128(full: &[u8; 32]) -> [u8; 16] {
    let mut key = [0; 16];
    key.copy_from_slice(&full[16..]);
    key
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    /// TS 33.220 Annex B.2: S = FC || P0 || L0 || P1 || L1, each L the
    /// two-octet length of its P.
    #[test]
    fn s_is_the_fc_then_each_parameter_and_its_length() {
        assert_eq!(
            build_s(0x6a, &[b"ab", &[], &[0xff; 3]]),
            Ok(vec![
                0x6a, b'a', b'b', 0x00, 0x02, 0x00, 0x00, 0xff, 0xff, 0xff, 0x00, 0x03
            ])
        );
        assert_eq!(build_s(0x10, &[]), Ok(vec![0x10]));
    }

    /// The derivations give the hasher FC and the parameters part after
    /// part: the key is that of the S that `build_s` lays out.
    #[test]
    fn a_key_is_derived_from_s_without_s_in_memory() {
        let key = [0x4b; 32];
        let long = vec![0xa5; 300];
        let sets: [&[&[u8]]; 5] = [
            &[],
            &[&[]],
            &[b"5G:mnc093.mcc208.3gppnetwork.org", &[0x55; 6]],
            &[&[0x01], &[0x02], &[], &[0x03; 32]],
            &[&long, &[0xff; 64], &long[..63]],
        ];
        for (fc, params) in (0x10..).zip(sets) {
            let s = build_s(fc, params).unwrap();
            assert_eq!(derive(&key, fc, params), *kdf(&key, &s), "FC {fc:#x}");
        }
    }

    /// The key of an algorithm is that of the derivation of its system,
    /// and a number that names no algorithm gives one too.
    #[test]
    fn an_algorithm_key_is_that_of_its_system() {
        use crate::identity::Algorithm;
        let root = [0x5c; 32];
        let kamf = crate::nas_5gs::KAmf::new(&root);
        let kasme = crate::nas_eps::KAsme::new(&root);
        assert_eq!(
            *derive_algorithm_key(&root, 0x69, 0x02, 2),
            *crate::nas_5gs::derive_knas_int(&kamf, Algorithm::Aes).as_octets()
        );
        assert_eq!(
            *derive_algorithm_key(&root, 0x15, 0x01, 3),
            *crate::nas_eps::derive_knas_enc(&kasme, Algorithm::Zuc).as_octets()
        );
        let s = build_s(0x69, &[&[0x01], &[0x0f]]).unwrap();
        assert_eq!(
            *derive_algorithm_key(&root, 0x69, 0x01, 0x0f),
            *extract_128(&kdf(&root, &s))
        );
    }

    #[test]
    fn a_parameter_longer_than_its_length_field_is_refused() {
        let longest = vec![0; 65535];
        assert_eq!(build_s(0x6a, &[&longest]).unwrap().len(), 1 + 65535 + 2);
        let too_long = vec![0; 65536];
        assert_eq!(
            build_s(0x6a, &[&[1], &too_long]),
            Err(SecurityError::InputTooLong {
                maximum: 65535,
                got: 65536
            })
        );
    }
}
