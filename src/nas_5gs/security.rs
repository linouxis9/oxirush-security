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

//! The integrity and the ciphering of 5GS NAS messages.

use super::keys::{KNasEnc, KNasInt};
use crate::common::error::SecurityError;
use crate::common::input::{Bearer, Direction, NasCount};
use crate::common::nea::nea_cipher;
use crate::common::nia::nia_mac;
use oxirush_utils::identity::Algorithm;

/// The access that a NAS message uses. It is the BEARER of the algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NasConnection {
    /// 3GPP access, identifier 1.
    ThreeGpp = 1,
    /// Non-3GPP access, identifier 2.
    Non3Gpp = 2,
}

impl TryFrom<u8> for NasConnection {
    type Error = SecurityError;

    fn try_from(identifier: u8) -> Result<Self, SecurityError> {
        match identifier {
            1 => Ok(Self::ThreeGpp),
            2 => Ok(Self::Non3Gpp),
            _ => Err(SecurityError::InvalidParameter(
                "NAS connection identifier: expected 1 or 2",
            )),
        }
    }
}

impl From<NasConnection> for u8 {
    fn from(connection: NasConnection) -> u8 {
        connection as u8
    }
}

impl From<NasConnection> for Bearer {
    fn from(connection: NasConnection) -> Bearer {
        // 1 or 2 fits the five bits of a BEARER.
        Bearer(connection as u8)
    }
}

/// Computes the MAC of a 5GS NAS message.
///
/// - `count` is the NAS COUNT of the message, for its direction and its access.
///   See [`NasCount`].
/// - `message` is the sequence number octet, then the NAS message. If the message
///   is ciphered, cipher it first.
///
/// If you keep the key between messages, use an
/// [`IntegrityContext`](crate::IntegrityContext).
///
/// # Examples
///
/// ```
/// use oxirush_security::identity::Algorithm;
/// use oxirush_security::nas_5gs::{KNasInt, NasConnection, nas_mac};
/// use oxirush_security::{Direction, NasCount};
///
/// // The ciphered SECURITY MODE COMPLETE of the example of `nas_cipher`, after its
/// // sequence number
/// let k_nas_int = hex::decode("28ddb5356880149b9fee22f2367522a4").unwrap();
/// let k_nas_int = KNasInt::from_slice(&k_nas_int).unwrap();
/// let (count, access, uplink) = (NasCount::ZERO, NasConnection::ThreeGpp, Direction::Uplink);
/// let protected = [0x00, 0xb5, 0x7d, 0xc8];
/// let mac = nas_mac(&k_nas_int, count, access, uplink, &protected, Algorithm::Aes);
/// assert_eq!(mac, 0x6d23_a0b3);
/// ```
pub fn nas_mac(
    key: &KNasInt,
    count: NasCount,
    connection: NasConnection,
    direction: Direction,
    message: &[u8],
    algorithm: Algorithm,
) -> u32 {
    nia_mac(
        key,
        count.get(),
        connection.into(),
        direction,
        message,
        algorithm,
    )
}

/// Ciphers or deciphers a 5GS NAS message in place.
///
/// `count` is the same as for the MAC of the message. See [`nas_mac`].
///
/// If you keep the key between messages, use a
/// [`CipheringContext`](crate::CipheringContext).
///
/// # Examples
///
/// ```
/// use oxirush_security::identity::Algorithm;
/// use oxirush_security::nas_5gs::{KNasEnc, NasConnection, nas_cipher};
/// use oxirush_security::{Direction, NasCount};
///
/// // An uplink SECURITY MODE COMPLETE of NAS COUNT 0, with 128-NEA2
/// let k_nas_enc = hex::decode("f47ae570afde775373d1b313d2176f54").unwrap();
/// let k_nas_enc = KNasEnc::from_slice(&k_nas_enc).unwrap();
/// let (count, access, uplink) = (NasCount::ZERO, NasConnection::ThreeGpp, Direction::Uplink);
/// let mut message = [0x7e, 0x00, 0x5e];
/// nas_cipher(&k_nas_enc, count, access, uplink, &mut message, Algorithm::Aes);
/// assert_eq!(message, [0xb5, 0x7d, 0xc8]);
///
/// // The same call deciphers
/// nas_cipher(&k_nas_enc, count, access, uplink, &mut message, Algorithm::Aes);
/// assert_eq!(message, [0x7e, 0x00, 0x5e]);
/// ```
pub fn nas_cipher(
    key: &KNasEnc,
    count: NasCount,
    connection: NasConnection,
    direction: Direction,
    data: &mut [u8],
    algorithm: Algorithm,
) {
    nea_cipher(
        key,
        count.get(),
        connection.into(),
        direction,
        data,
        algorithm,
    );
}

/// Computes the MAC of the NAS container of a handover.
///
/// It is for an N2 handover that changes the NAS security context, and for a
/// handover from EPS (TS 33.501 §6.9.2.3.3, §8.4.2).
///
/// `message` is the part of the container after its MAC:
///
/// - Intra N1 mode: the algorithms, the octet with the ngKSI, the sequence
///   number;
/// - S1 mode to N1 mode: the algorithms, the octet with the NCC and the ngKSI,
///   two spare octets.
///
/// The COUNT of this MAC is always 2^32 - 1. The AMF still increments the
/// downlink NAS COUNT after it creates the container.
pub fn nas_container_mac(key: &KNasInt, message: &[u8], algorithm: Algorithm) -> u32 {
    nia_mac(
        key,
        u32::MAX,
        NasConnection::ThreeGpp.into(),
        Direction::Downlink,
        message,
        algorithm,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 16] = [0x11; 16];

    fn bearer(value: u8) -> Bearer {
        Bearer::new(value).unwrap()
    }

    /// TS 33.501 §6.9.2.3.3. The message is octets 7 to 9 of an Intra N1
    /// mode NAS transparent container: 128-5G-EA2 and 128-5G-IA2, a new
    /// KAMF with ngKSI 5, and the sequence number 0x22.
    #[test]
    fn nas_container_mac_uses_the_reserved_count() {
        let key = KNasInt::new(&KEY);
        let container = [0x22, 0x15, 0x22];
        let mac = |count| {
            nia_mac(
                &key,
                count,
                bearer(1),
                Direction::Downlink,
                &container,
                Algorithm::Aes,
            )
        };
        assert_eq!(
            nas_container_mac(&key, &container, Algorithm::Aes),
            mac(0xffff_ffff)
        );
        assert_ne!(
            nas_container_mac(&key, &container, Algorithm::Aes),
            mac(0x00ff_ffff)
        );
    }

    /// TS 33.501 §6.4.2.2: "0x01" for 3GPP access and "0x02" for non-3GPP
    /// access, and §6.4.3.1: the BEARER input is that identifier.
    #[test]
    fn nas_connection_identifier_is_one_or_two() {
        assert_eq!(NasConnection::try_from(1), Ok(NasConnection::ThreeGpp));
        assert_eq!(NasConnection::try_from(2), Ok(NasConnection::Non3Gpp));
        assert!(NasConnection::try_from(0).is_err());
        assert!(NasConnection::try_from(3).is_err());
        assert_eq!(u8::from(NasConnection::Non3Gpp), 2);
        assert_eq!(Bearer::from(NasConnection::ThreeGpp), bearer(1));
        assert_eq!(Bearer::from(NasConnection::Non3Gpp), bearer(2));

        let key = KNasInt::new(&KEY);
        let payload = [0x7e, 0x00, 0x41, 0x01];
        let count = NasCount::from_parts(0, 1);
        let mac = |connection| {
            nas_mac(
                &key,
                count,
                connection,
                Direction::Uplink,
                &payload,
                Algorithm::Aes,
            )
        };
        assert_eq!(mac(NasConnection::ThreeGpp), 0x7f88_ff87);
        assert_eq!(
            mac(NasConnection::Non3Gpp),
            nia_mac(
                &key,
                1,
                bearer(2),
                Direction::Uplink,
                &payload,
                Algorithm::Aes
            )
        );
    }

    /// The functions of NAS take a NAS COUNT, which has 24 bits; the
    /// algorithms take any 32-bit COUNT.
    #[test]
    fn nas_ciphering_is_the_algorithm_with_the_nas_connection() {
        let key = KNasEnc::new(&KEY);
        let payload = [0x7e, 0x00, 0x41, 0x01];
        let (connection, uplink) = (NasConnection::ThreeGpp, Direction::Uplink);
        assert!(NasCount::new(1 << 24).is_err());

        let mut ciphered = payload;
        nas_cipher(
            &key,
            NasCount::MAX,
            connection,
            uplink,
            &mut ciphered,
            Algorithm::Aes,
        );
        let mut expected = payload;
        nea_cipher(
            &key,
            0x00ff_ffff,
            bearer(1),
            uplink,
            &mut expected,
            Algorithm::Aes,
        );
        assert_eq!(ciphered, expected);
        assert_ne!(ciphered, payload);
    }
}
