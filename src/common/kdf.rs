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
use crate::common::keys::{Ck, Ik};
use crate::common::wipe;
use zeroize::Zeroizing;

// The length of a parameter has two octets.
const MAXIMUM_PARAMETER: usize = u16::MAX as usize;

/// Derives a key with the KDF of TS 33.220 Annex B.2.
///
/// It is HMAC-SHA-256 with `key` of the string S: `fc`, then each parameter with
/// its length. The result is wiped when it is dropped.
///
/// # Errors
///
/// [`InputTooLong`](SecurityError::InputTooLong) if a parameter is longer than
/// 65,535 octets.
///
/// # Examples
///
/// ```
/// use oxirush_security::kdf::kdf;
/// use oxirush_security::nas_5gs::{KGnb, KAmf, derive_nh};
///
/// // NH from KAMF and KgNB (TS 33.501 Annex A.10): FC 0x6f, and KgNB as P0
/// let (k_amf, k_gnb) = (KAmf::new(&[0x11; 32]), KGnb::new(&[0x22; 32]));
/// let nh = kdf(k_amf.as_octets(), 0x6f, &[k_gnb.as_octets()])?;
/// assert_eq!(*nh, *derive_nh(&k_amf, &k_gnb).as_octets());
/// # Ok::<(), oxirush_security::SecurityError>(())
/// ```
pub fn kdf(key: &[u8], fc: u8, parameters: &[&[u8]]) -> Result<Zeroizing<[u8; 32]>, SecurityError> {
    wipe::derivation(|| {
        for parameter in parameters {
            checked_parameter(parameter)?;
        }
        Ok(Zeroizing::new(derive(key, fc, parameters)))
    })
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

// The identity of a SUPI. `imsi-` in front of the digits, as TS 23.003 writes a
// SUPI, would give another key.
pub(crate) fn checked_supi(identity: &[u8]) -> Result<&[u8], SecurityError> {
    match identity.strip_prefix(b"imsi-") {
        Some(digits) if digits.iter().all(u8::is_ascii_digit) => {
            Err(SecurityError::InvalidParameter(
                "SUPI: expected the digits of the IMSI, without imsi- in front",
            ))
        }
        _ => checked_parameter(identity),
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

// The input key of a derivation from CK and IK.
pub(crate) fn ck_ik(ck: &Ck, ik: &Ik) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    key[..16].copy_from_slice(ck.as_octets());
    key[16..].copy_from_slice(ik.as_octets());
    key
}

// The parameters of TS 33.501 Annex A.8 and TS 33.401 Annex A.7.
pub(crate) fn algorithm_key(key: &[u8; 32], fc: u8, algo_type: u8, algo_id: u8) -> [u8; 16] {
    let mut full = derive(key, fc, &[&[algo_type], &[algo_id]]);
    let algorithm_key = low_128(&full);
    zeroize::Zeroize::zeroize(&mut full);
    algorithm_key
}

/// Derives the key of an algorithm from its numbers (TS 33.501 Annex A.8, TS
/// 33.401 Annex A.7).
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
        let key = [0x4b; 32];
        let of = |s: &[u8]| crate::common::sha256::hmac_sha256(&key, s);
        let parameters: [&[u8]; 3] = [b"ab", &[], &[0xff; 3]];
        assert_eq!(
            *kdf(&key, 0x6a, &parameters).unwrap(),
            of(&[
                0x6a, b'a', b'b', 0x00, 0x02, 0x00, 0x00, 0xff, 0xff, 0xff, 0x00, 0x03
            ])
        );
        assert_eq!(*kdf(&key, 0x10, &[]).unwrap(), of(&[0x10]));
        // The length in two octets, of parameters longer than a block
        let long = [0xa5; 300];
        let s = [
            &[0x11][..],
            &long,
            &[0x01, 0x2c],
            &long[..63],
            &[0x00, 0x3f],
        ]
        .concat();
        assert_eq!(*kdf(&key, 0x11, &[&long, &long[..63]]).unwrap(), of(&s));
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
        let full = kdf(&root, 0x69, &[&[0x01], &[0x0f]]).unwrap();
        assert_eq!(
            *derive_algorithm_key(&root, 0x69, 0x01, 0x0f),
            *extract_128(&full)
        );
    }

    #[test]
    fn a_parameter_longer_than_its_length_field_is_refused() {
        let longest = vec![0; 65535];
        assert!(kdf(&[], 0x6a, &[&longest]).is_ok());
        let too_long = vec![0; 65536];
        assert_eq!(
            kdf(&[], 0x6a, &[&[1], &too_long]),
            Err(SecurityError::InputTooLong {
                maximum: 65535,
                got: 65536
            })
        );
    }
}
