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

//! The integrity and the ciphering of EPS NAS messages.

use super::keys::{KNasEnc, KNasInt};
use crate::common::error::SecurityError;
use crate::common::input::{Bearer, Direction, NasCount};
use crate::common::nea::nea_cipher;
use crate::common::nia::{nia_mac, nia_mac_bits};
use oxirush_utils::identity::Algorithm;

/// Computes the MAC of an EPS NAS message.
///
/// - `count` is the NAS COUNT of the message, for its direction. See
///   [`NasCount`].
/// - `message` is the sequence number octet, then the NAS message. If the message
///   is ciphered, cipher it first.
///
/// If you keep the key between messages, use an
/// [`IntegrityContext`](crate::IntegrityContext).
///
/// # Examples
///
/// ```
/// use oxirush_security::identity::{Algorithm, Plmn};
/// use oxirush_security::nas_eps::{derive_kasme, derive_knas_int, nas_mac};
/// use oxirush_security::{Autn, Ck, Direction, Ik, NasCount};
///
/// // KASME of a CK, an IK and an AUTN, and the ciphered SECURITY MODE COMPLETE of
/// // the example of `nas_cipher`, after its sequence number
/// let (ck, ik, autn) = (Ck::new(&[0x11; 16]), Ik::new(&[0x22; 16]), Autn::new(&[0; 16]));
/// let kasme = derive_kasme(&ck, &ik, Plmn::new("208", "93").unwrap(), &autn);
/// let eia2 = Algorithm::Aes;
/// let k_nas_int = derive_knas_int(&kasme, eia2);
/// let protected = [0x00, 0xb0, 0x12];
/// let mac = nas_mac(&k_nas_int, NasCount::ZERO, Direction::Uplink, &protected, eia2);
/// assert_eq!(mac, 0x1d77_0428);
/// ```
pub fn nas_mac(
    key: &KNasInt,
    count: NasCount,
    direction: Direction,
    message: &[u8],
    algorithm: Algorithm,
) -> u32 {
    nia_mac(
        key,
        count.get(),
        Bearer::ZERO,
        direction,
        message,
        algorithm,
    )
}

/// Ciphers or deciphers an EPS NAS message in place.
///
/// `count` is the same as for the MAC of the message. See [`nas_mac`].
///
/// If you keep the key between messages, use a
/// [`CipheringContext`](crate::CipheringContext).
///
/// # Examples
///
/// ```
/// use oxirush_security::identity::{Algorithm, Plmn};
/// use oxirush_security::nas_eps::{derive_kasme, derive_knas_enc, nas_cipher};
/// use oxirush_security::{Autn, Ck, Direction, Ik, NasCount};
///
/// // KASME of a CK, an IK and an AUTN, and an uplink SECURITY MODE COMPLETE of
/// // NAS COUNT 0, with 128-EEA2
/// let (ck, ik, autn) = (Ck::new(&[0x11; 16]), Ik::new(&[0x22; 16]), Autn::new(&[0; 16]));
/// let kasme = derive_kasme(&ck, &ik, Plmn::new("208", "93").unwrap(), &autn);
/// let eea2 = Algorithm::Aes;
/// let k_nas_enc = derive_knas_enc(&kasme, eea2);
/// let mut message = [0x07, 0x5e];
/// nas_cipher(&k_nas_enc, NasCount::ZERO, Direction::Uplink, &mut message, eea2);
/// assert_eq!(message, [0xb0, 0x12]);
/// ```
pub fn nas_cipher(
    key: &KNasEnc,
    count: NasCount,
    direction: Direction,
    data: &mut [u8],
    algorithm: Algorithm,
) {
    nea_cipher(key, count.get(), Bearer::ZERO, direction, data, algorithm);
}

/// The two MACs of [`re_establishment_nas_mac`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReEstablishmentNasMac {
    /// UL_NAS_MAC, which the UE sends to show that it asks for the
    /// re-establishment.
    pub ul_nas_mac: u16,
    /// DL_NAS_MAC, with which the MME answers. The UE compares it with the one
    /// that it computed, its XDL_NAS_MAC.
    pub dl_nas_mac: u16,
}

/// Computes the two MACs of an RRC connection re-establishment with Control
/// Plane CIoT EPS optimisation (TS 33.401 §7.4.4).
///
/// - `target_cell_id` is the 28-bit E-UTRAN Cell Identifier.
/// - The NAS COUNT is that of the next uplink message. The UE must then
///   increment it.
///
/// The specification does not say how the cell identity is encoded. This
/// function takes its 28 bits, high bit first. No test data exists to check
/// this.
///
/// # Errors
///
/// [`OutOfRange`](SecurityError::OutOfRange) if `target_cell_id` has more than
/// 28 bits.
pub fn re_establishment_nas_mac(
    key: &KNasInt,
    ul_count: NasCount,
    target_cell_id: u32,
    algorithm: Algorithm,
) -> Result<ReEstablishmentNasMac, SecurityError> {
    if target_cell_id > 0x0fff_ffff {
        return Err(SecurityError::OutOfRange {
            field: "E-UTRAN Cell Identifier",
            maximum: 0x0fff_ffff,
            got: target_cell_id.into(),
        });
    }
    let encoded = (target_cell_id << 4).to_be_bytes();
    let mac = nia_mac_bits(
        key,
        ul_count.get(),
        Bearer::ZERO,
        Direction::Uplink,
        &encoded,
        28,
        algorithm,
    )?;
    Ok(ReEstablishmentNasMac {
        ul_nas_mac: (mac >> 16) as u16,
        dl_nas_mac: mac as u16,
    })
}

/// Computes the short MAC of a SERVICE REQUEST (TS 24.301 §9.9.3.28).
///
/// - `count` is the uplink NAS COUNT of the message. A receiver gets it with
///   [`estimate_from_low_bits(octet, 5)`](NasCount::estimate_from_low_bits),
///   where `octet` is the second octet.
/// - `first_octet` is the first octet of the message: 0xC7 when you send one. A
///   received one can also be 0xD7, 0xE7 or 0xF7.
/// - `ksi_and_sequence_number` is the second octet: the KSI in the high 3 bits,
///   the sequence number in the low 5 bits.
///
/// # Errors
///
/// [`InvalidParameter`](SecurityError::InvalidParameter) if `first_octet` has
/// another value.
pub fn service_request_short_mac(
    key: &KNasInt,
    count: NasCount,
    direction: Direction,
    first_octet: u8,
    ksi_and_sequence_number: u8,
    algorithm: Algorithm,
) -> Result<u16, SecurityError> {
    if !matches!(first_octet, 0xc7 | 0xd7 | 0xe7 | 0xf7) {
        return Err(SecurityError::InvalidParameter(
            "first octet of a SERVICE REQUEST: expected 0xc7, 0xd7, 0xe7 or 0xf7",
        ));
    }
    Ok(nas_mac(
        key,
        count,
        direction,
        &[first_octet, ksi_and_sequence_number],
        algorithm,
    ) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn re_establishment_mac_authenticates_the_28_bit_cell_id() {
        let key = KNasInt::new(&[0x33; 16]);
        assert_eq!(
            re_establishment_nas_mac(
                &key,
                NasCount::from_parts(0, 7),
                0x0123_4567,
                Algorithm::Aes
            ),
            Ok(ReEstablishmentNasMac {
                ul_nas_mac: 0xe14e,
                dl_nas_mac: 0xc9e7
            })
        );
        assert!(
            re_establishment_nas_mac(&key, NasCount::ZERO, 0x0fff_ffff, Algorithm::Aes).is_ok()
        );
        assert_eq!(
            re_establishment_nas_mac(&key, NasCount::ZERO, 0x1000_0000, Algorithm::Aes),
            Err(SecurityError::OutOfRange {
                field: "E-UTRAN Cell Identifier",
                maximum: 0x0fff_ffff,
                got: 0x1000_0000
            })
        );
    }

    #[test]
    fn eps_nas_uses_the_algorithms_with_bearer_zero() {
        crate::bounded(|| {
            let (int, enc) = (KNasInt::new(&[0x23; 16]), KNasEnc::new(&[0x23; 16]));
            let mut payload = b"EPS NAS security".to_vec();
            let (count, uplink) = (NasCount::from_parts(0, 10), Direction::Uplink);
            for (integrity, ciphering) in [
                (Algorithm::Null, Algorithm::Null),
                (Algorithm::Snow3g, Algorithm::Snow3g),
                (Algorithm::Aes, Algorithm::Aes),
                (Algorithm::Zuc, Algorithm::Zuc),
            ] {
                let mac = nas_mac(&int, count, uplink, &payload, integrity);
                assert_eq!(
                    mac,
                    nia_mac(&int, 10, Bearer::ZERO, uplink, &payload, integrity)
                );
                let original = payload.clone();
                nas_cipher(&enc, count, uplink, &mut payload, ciphering);
                let mut expected = original.clone();
                nea_cipher(&enc, 10, Bearer::ZERO, uplink, &mut expected, ciphering);
                assert_eq!(payload, expected);
                nas_cipher(&enc, count, uplink, &mut payload, ciphering);
                assert_eq!(payload, original);
            }
        });
    }

    /// TS 24.301 §9.9.3.28: the short MAC is the 2 least significant octets
    /// of the MAC over octets 1 and 2 of the SERVICE REQUEST.
    #[test]
    fn the_short_mac_covers_the_first_two_octets() {
        let key = KNasInt::new(&[0x23; 16]);
        let (count, uplink) = (NasCount::from_parts(0, 10), Direction::Uplink);
        let over = |octets: [u8; 2]| {
            nia_mac(&key, 10, Bearer::ZERO, uplink, &octets, Algorithm::Aes) as u16
        };
        for first_octet in [0xc7, 0xd7, 0xe7, 0xf7] {
            assert_eq!(
                service_request_short_mac(&key, count, uplink, first_octet, 0x2a, Algorithm::Aes),
                Ok(over([first_octet, 0x2a]))
            );
        }
        for first_octet in [0x07, 0x17, 0xb7, 0xc0, 0xc2] {
            assert!(
                service_request_short_mac(&key, count, uplink, first_octet, 0x2a, Algorithm::Aes)
                    .is_err()
            );
        }
    }
}
