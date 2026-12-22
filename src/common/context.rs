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

//! A key with its algorithm, for many messages.
//!
//! A context keeps what an algorithm computes from the key alone: the AES round
//! keys and the CMAC subkeys. SNOW 3G and ZUC have nothing to keep.

#[cfg(feature = "batch")]
use crate::batch::{CipherJob, MacJob};
use crate::common::aes128::{Expanded, RoundKeys, Schedule, expand, no_round_keys};
use crate::common::error::SecurityError;
use crate::common::input::{Bearer, Count, Direction};
use crate::common::keys::{CipheringKey, IntegrityKey};
use crate::common::nea::{cipher_bits, cipher_message, nea2_message_keyed};
#[cfg(feature = "batch")]
use crate::common::nea::{cipher_octets, nea2_cipher_keyed};
use crate::common::nia::{BitString, CmacBlocks, cmac_message, cmac_subkeys, mac_message};
#[cfg(feature = "batch")]
use crate::common::nia::{cmac, mac_of_bits};
use crate::common::wipe;
use core::fmt;
use oxirush_utils::identity::Algorithm;
use zeroize::Zeroizing;

/// An integrity key with its algorithm.
///
/// Make one for each security context, and use it for every message in both
/// directions. With SNOW 3G and ZUC it saves nothing. With AES it saves the
/// CMAC subkeys, and on a processor with the AES instructions also the key
/// expansion.
///
/// On x86-64 a context has 240 octets, against 16 for a key. It is wiped when
/// it is dropped.
///
/// # Examples
///
/// ```
/// use oxirush_security::identity::Algorithm;
/// use oxirush_security::nas_5gs::{KNasInt, NasConnection, nas_mac};
/// use oxirush_security::{Direction, IntegrityContext, NasCount};
///
/// let key = KNasInt::new(&[0x2b; 16]);
/// let context = IntegrityContext::new(&key, Algorithm::Aes);
///
/// let (count, message) = (NasCount::new(7)?, [0x07, 0x7e, 0x00, 0x43]);
/// let (access, uplink) = (NasConnection::ThreeGpp, Direction::Uplink);
/// let mac = context.mac(count, access, uplink, &message);
/// assert_eq!(mac, nas_mac(&key, count, access, uplink, &message, Algorithm::Aes));
/// # Ok::<(), oxirush_security::SecurityError>(())
/// ```
#[derive(Clone)]
pub struct IntegrityContext {
    algorithm: Algorithm,
    key: Zeroizing<[u8; 16]>,
    // For 128-EIA2 only.
    expanded: Expanded,
    schedule: Schedule,
    subkeys: Zeroizing<[u128; 2]>,
}

impl IntegrityContext {
    /// Creates a context from a key and an algorithm.
    pub fn new(key: &impl IntegrityKey, algorithm: Algorithm) -> Self {
        let key = key.key_octets();
        wipe::portable(|| {
            let key = Zeroizing::new(*key);
            let ((mut expanded, mut schedule), mut subkeys) =
                (no_round_keys(), Zeroizing::new([0; 2]));
            if algorithm == Algorithm::Aes {
                (expanded, schedule) = expand(&key);
                *subkeys = cmac_subkeys(&key, RoundKeys::of(&expanded, &schedule));
            }
            Self {
                algorithm,
                key,
                expanded,
                schedule,
                subkeys,
            }
        })
    }

    /// Returns the algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Returns the 32-bit MAC of `message`.
    ///
    /// `count` is a [`NasCount`](crate::NasCount) or a `u32`. `bearer` is a
    /// [`Bearer`], or the [`NasConnection`](crate::nas_5gs::NasConnection) of a
    /// 5GS NAS message. An EPS NAS message has [`Bearer::ZERO`].
    ///
    /// The null algorithm gives zero.
    pub fn mac(
        &self,
        count: impl Into<Count>,
        bearer: impl Into<Bearer>,
        direction: Direction,
        message: &[u8],
    ) -> u32 {
        let message = BitString::whole(message);
        self.mac_message(count.into().get(), bearer.into(), direction, message)
    }

    /// Returns the MAC of the first `bit_length` bits of `message`.
    ///
    /// # Errors
    ///
    /// [`BitLengthExceedsData`](SecurityError::BitLengthExceedsData) if
    /// `message` is shorter than `bit_length`.
    pub fn mac_bits(
        &self,
        count: impl Into<Count>,
        bearer: impl Into<Bearer>,
        direction: Direction,
        message: &[u8],
        bit_length: u64,
    ) -> Result<u32, SecurityError> {
        let (count, bearer, bits) = (
            count.into().get(),
            bearer.into(),
            BitString::new(message, bit_length)?,
        );
        Ok(self.mac_message(count, bearer, direction, bits))
    }

    /// Creates a job for [`batch::mac`](crate::batch::mac).
    #[cfg(feature = "batch")]
    #[cfg_attr(docsrs, doc(cfg(feature = "batch")))]
    pub fn job<'a>(
        &'a self,
        count: impl Into<Count>,
        bearer: impl Into<Bearer>,
        direction: Direction,
        message: &'a [u8],
    ) -> MacJob<'a> {
        let bits = BitString::whole(message);
        MacJob::of_context(self, count.into().get(), bearer.into(), direction, bits)
    }

    /// Creates a job for the first `bit_length` bits of `message`.
    ///
    /// # Errors
    ///
    /// Same as [`mac_bits`](Self::mac_bits).
    #[cfg(feature = "batch")]
    #[cfg_attr(docsrs, doc(cfg(feature = "batch")))]
    pub fn job_bits<'a>(
        &'a self,
        count: impl Into<Count>,
        bearer: impl Into<Bearer>,
        direction: Direction,
        message: &'a [u8],
        bit_length: u64,
    ) -> Result<MacJob<'a>, SecurityError> {
        let bits = BitString::new(message, bit_length)?;
        Ok(MacJob::of_context(
            self,
            count.into().get(),
            bearer.into(),
            direction,
            bits,
        ))
    }

    #[cfg(feature = "batch")]
    pub(crate) fn key(&self) -> &[u8; 16] {
        &self.key
    }

    fn round_keys(&self) -> RoundKeys<'_> {
        RoundKeys::of(&self.expanded, &self.schedule)
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[cfg(feature = "batch")]
    pub(crate) fn cmac_key(&self) -> Option<crate::common::nia::CmacKey<'_>> {
        let (_, schedule) = self.round_keys().schedule()?;
        Some(crate::common::nia::CmacKey::Keyed(schedule, &self.subkeys))
    }

    // Clears the stack.
    fn mac_message(
        &self,
        count: u32,
        bearer: Bearer,
        direction: Direction,
        message: BitString<'_>,
    ) -> u32 {
        match self.algorithm {
            Algorithm::Aes => {
                let blocks = CmacBlocks::new(count, bearer, direction, message);
                cmac_message(&self.key, self.round_keys(), &self.subkeys, &blocks)
            }
            algorithm => mac_message(&self.key, count, bearer, direction, message, algorithm),
        }
    }

    // The caller clears the stack.
    #[cfg(feature = "batch")]
    pub(crate) fn mac_of(
        &self,
        count: u32,
        bearer: Bearer,
        direction: Direction,
        message: BitString<'_>,
    ) -> u32 {
        match self.algorithm {
            Algorithm::Aes => {
                let blocks = CmacBlocks::new(count, bearer, direction, message);
                cmac(&self.key, self.round_keys(), &self.subkeys, &blocks)
            }
            algorithm => mac_of_bits(&self.key, count, bearer, direction, message, algorithm),
        }
    }
}

// Shows nothing of the key.
impl fmt::Debug for IntegrityContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntegrityContext")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// A ciphering key with its algorithm.
///
/// Make one for each security context, and use it for every message in both
/// directions. With AES, on a processor with the AES instructions, it saves the
/// key expansion of each message. Otherwise it saves nothing.
///
/// On x86-64 a context has 208 octets, against 16 for a key. It is wiped when
/// it is dropped.
///
/// # Examples
///
/// ```
/// use oxirush_security::identity::Algorithm;
/// use oxirush_security::nas_eps::KNasEnc;
/// use oxirush_security::{Bearer, CipheringContext, Direction, NasCount};
///
/// let key = KNasEnc::new(&[0x2b; 16]);
/// let context = CipheringContext::new(&key, Algorithm::Aes);
///
/// let mut message = *b"an EPS NAS message";
/// let count = NasCount::new(7)?;
/// context.cipher(count, Bearer::ZERO, Direction::Downlink, &mut message);
/// assert_ne!(&message, b"an EPS NAS message");
/// // To decipher is the same operation
/// context.cipher(count, Bearer::ZERO, Direction::Downlink, &mut message);
/// assert_eq!(&message, b"an EPS NAS message");
/// # Ok::<(), oxirush_security::SecurityError>(())
/// ```
#[derive(Clone)]
pub struct CipheringContext {
    algorithm: Algorithm,
    key: Zeroizing<[u8; 16]>,
    // For 128-EEA2 only.
    expanded: Expanded,
    schedule: Schedule,
}

impl CipheringContext {
    /// Creates a context from a key and an algorithm.
    pub fn new(key: &impl CipheringKey, algorithm: Algorithm) -> Self {
        let key = key.key_octets();
        wipe::portable(|| {
            let key = Zeroizing::new(*key);
            let (expanded, schedule) = match algorithm {
                Algorithm::Aes => expand(&key),
                _ => no_round_keys(),
            };
            Self {
                algorithm,
                key,
                expanded,
                schedule,
            }
        })
    }

    /// Returns the algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Ciphers or deciphers `data` in place. Both are the same operation.
    ///
    /// `count` is a [`NasCount`](crate::NasCount) or a `u32`. `bearer` is a
    /// [`Bearer`], or the [`NasConnection`](crate::nas_5gs::NasConnection) of a
    /// 5GS NAS message. An EPS NAS message has [`Bearer::ZERO`].
    ///
    /// The null algorithm changes nothing.
    pub fn cipher(
        &self,
        count: impl Into<Count>,
        bearer: impl Into<Bearer>,
        direction: Direction,
        data: &mut [u8],
    ) {
        self.cipher_message(count.into().get(), bearer.into(), direction, data);
    }

    /// Ciphers or deciphers the first `bit_length` bits of `data`.
    ///
    /// The other bits are unchanged.
    ///
    /// # Errors
    ///
    /// [`BitLengthExceedsData`](SecurityError::BitLengthExceedsData) if `data`
    /// is shorter than `bit_length`. `data` is then unchanged.
    ///
    /// # Examples
    ///
    /// 128-EEA2 test set 1 of TS 33.401 Annex C.1.1, 253 bits:
    ///
    /// ```
    /// use oxirush_security::identity::Algorithm;
    /// use oxirush_security::{Bearer, CipheringContext, Direction, nas_eps::KNasEnc};
    ///
    /// let key = KNasEnc::from_slice(&hex::decode("d3c5d592327fb11c4035c6680af8c6d1")?)?;
    /// let mut data = hex::decode("981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0")?;
    /// let (count, bearer, downlink) = (0x398a_59b4_u32, Bearer::new(0x15)?, Direction::Downlink);
    /// let context = CipheringContext::new(&key, Algorithm::Aes);
    /// context.cipher_bits(count, bearer, downlink, &mut data, 253)?;
    /// let ciphered = "e9fed8a63d155304d71df20bf3e82214b20ed7dad2f233dc3c22d7bdeeed8e78";
    /// assert_eq!(hex::encode(&data), ciphered);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn cipher_bits(
        &self,
        count: impl Into<Count>,
        bearer: impl Into<Bearer>,
        direction: Direction,
        data: &mut [u8],
        bit_length: u64,
    ) -> Result<(), SecurityError> {
        let (count, bearer) = (count.into().get(), bearer.into());
        cipher_bits(data, bit_length, |octets| {
            self.cipher_message(count, bearer, direction, octets);
        })
    }

    /// Creates a job for [`batch::cipher`](crate::batch::cipher).
    #[cfg(feature = "batch")]
    #[cfg_attr(docsrs, doc(cfg(feature = "batch")))]
    pub fn job<'a>(
        &'a self,
        count: impl Into<Count>,
        bearer: impl Into<Bearer>,
        direction: Direction,
        data: &'a mut [u8],
    ) -> CipherJob<'a> {
        CipherJob::of_context(self, count.into().get(), bearer.into(), direction, data)
    }

    /// Creates a job for the first `bit_length` bits of `data`.
    ///
    /// # Errors
    ///
    /// Same as [`cipher_bits`](Self::cipher_bits).
    #[cfg(feature = "batch")]
    #[cfg_attr(docsrs, doc(cfg(feature = "batch")))]
    pub fn job_bits<'a>(
        &'a self,
        count: impl Into<Count>,
        bearer: impl Into<Bearer>,
        direction: Direction,
        data: &'a mut [u8],
        bit_length: u64,
    ) -> Result<CipherJob<'a>, SecurityError> {
        let job = CipherJob::of_context(self, count.into().get(), bearer.into(), direction, data);
        job.with_bits(bit_length)
    }

    #[cfg(feature = "batch")]
    pub(crate) fn key(&self) -> &[u8; 16] {
        &self.key
    }

    // Clears the stack.
    fn cipher_message(&self, count: u32, bearer: Bearer, direction: Direction, data: &mut [u8]) {
        match self.algorithm {
            Algorithm::Aes if data.is_empty() => {}
            Algorithm::Aes => {
                let round_keys = RoundKeys::of(&self.expanded, &self.schedule);
                nea2_message_keyed(&self.key, round_keys, count, bearer, direction, data);
            }
            algorithm => cipher_message(&self.key, count, bearer, direction, data, algorithm),
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[cfg(feature = "batch")]
    pub(crate) fn schedule(&self) -> Option<&crate::common::simd::AesSchedule> {
        let (_, schedule) = RoundKeys::of(&self.expanded, &self.schedule).schedule()?;
        Some(schedule)
    }

    // The caller clears the stack.
    #[cfg(feature = "batch")]
    pub(crate) fn cipher_whole(
        &self,
        count: u32,
        bearer: Bearer,
        direction: Direction,
        data: &mut [u8],
    ) {
        match self.algorithm {
            Algorithm::Aes if data.is_empty() => {}
            Algorithm::Aes => {
                let round_keys = RoundKeys::of(&self.expanded, &self.schedule);
                nea2_cipher_keyed(&self.key, round_keys, count, bearer, direction, data)
            }
            algorithm => cipher_octets(&self.key, count, bearer, direction, data, algorithm),
        }
    }
}

// Shows nothing of the key.
impl fmt::Debug for CipheringContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CipheringContext")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "batch")]
    use crate::batch::{self, CipherJob, MacJob};
    use crate::common::nea::{nea_cipher, nea_cipher_bits};
    use crate::common::nia::{nia_mac, nia_mac_bits};
    use crate::nas_5gs::NasConnection;
    use crate::{NasCount, nas_eps};

    /// Octets that look random, the same at every run.
    fn octets(seed: u32, length: usize) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9e37_79b9) | 1;
        (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                (state >> 24) as u8
            })
            .collect()
    }

    const LENGTHS: [usize; 16] = [
        0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1500,
    ];

    /// Run a comparison on every code that the processor has: the vector
    /// instructions, those of 128 bits alone, and none.
    fn on_every_code(work: impl Fn()) {
        work();
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            crate::common::simd::narrow(&work);
            crate::common::simd::scalar(&work);
        }
    }

    #[test]
    fn an_integrity_context_gives_the_macs_of_the_function() {
        crate::bounded(|| {
            on_every_code(|| {
                for identifier in 0..=3 {
                    let algorithm = Algorithm::try_from(identifier).unwrap();
                    let key: [u8; 16] = octets(identifier.into(), 16).try_into().unwrap();
                    let context = IntegrityContext::new(&key, algorithm);
                    assert_eq!(context.algorithm(), algorithm);
                    for (index, length) in LENGTHS.into_iter().enumerate() {
                        let message = octets(length as u32 + 7, length);
                        let count = 0xfedc_ba00 + index as u32;
                        let bearer = Bearer::new(index as u8 * 2).unwrap();
                        for direction in [Direction::Uplink, Direction::Downlink] {
                            assert_eq!(
                                context.mac(count, bearer, direction, &message),
                                nia_mac(&key, count, bearer, direction, &message, algorithm),
                                "{algorithm:?} of {length} octets"
                            );
                            for bits in (8 * length as u64).saturating_sub(9)..=8 * length as u64 {
                                assert_eq!(
                                    context.mac_bits(count, bearer, direction, &message, bits),
                                    nia_mac_bits(
                                        &key, count, bearer, direction, &message, bits, algorithm
                                    ),
                                    "{algorithm:?} of {bits} bits"
                                );
                            }
                        }
                    }
                    let bits = 8 * 4 + 1;
                    assert_eq!(
                        context.mac_bits(0u32, Bearer::ZERO, Direction::Uplink, &[0; 4], bits),
                        Err(SecurityError::BitLengthExceedsData { bits, octets: 4 })
                    );
                }
            });
        });
    }

    #[test]
    fn a_ciphering_context_ciphers_as_the_function_does() {
        on_every_code(|| {
            for identifier in 0..=3 {
                let algorithm = Algorithm::try_from(identifier).unwrap();
                let key: [u8; 16] = octets(identifier.into(), 16).try_into().unwrap();
                let context = CipheringContext::new(&key, algorithm);
                assert_eq!(context.algorithm(), algorithm);
                for (index, length) in LENGTHS.into_iter().enumerate() {
                    let plain = octets(length as u32 + 11, length);
                    let count = 0x0123_4500 + index as u32;
                    let bearer = Bearer::new(31 - index as u8).unwrap();
                    for direction in [Direction::Uplink, Direction::Downlink] {
                        let mut expected = plain.clone();
                        nea_cipher(&key, count, bearer, direction, &mut expected, algorithm);
                        let mut data = plain.clone();
                        context.cipher(count, bearer, direction, &mut data);
                        assert_eq!(data, expected, "{algorithm:?} of {length} octets");
                        // To decipher is the same operation
                        context.cipher(count, bearer, direction, &mut data);
                        assert_eq!(data, plain);

                        for bits in (8 * length as u64).saturating_sub(9)..=8 * length as u64 {
                            let mut expected = plain.clone();
                            nea_cipher_bits(
                                &key,
                                count,
                                bearer,
                                direction,
                                &mut expected,
                                bits,
                                algorithm,
                            )
                            .unwrap();
                            let mut data = plain.clone();
                            context
                                .cipher_bits(count, bearer, direction, &mut data, bits)
                                .unwrap();
                            assert_eq!(data, expected, "{algorithm:?} of {bits} bits");
                        }
                    }
                }
                let mut data = [0x5a; 4];
                assert_eq!(
                    context.cipher_bits(0u32, Bearer::ZERO, Direction::Uplink, &mut data, 33),
                    Err(SecurityError::BitLengthExceedsData {
                        bits: 33,
                        octets: 4
                    })
                );
                assert_eq!(data, [0x5a; 4]);
            }
        });
    }

    /// The jobs of contexts and those of keys, of every algorithm, in one
    /// batch: each has the value of its message alone.
    #[cfg(feature = "batch")]
    #[test]
    fn the_jobs_of_contexts_are_computed_in_a_batch() {
        crate::bounded(|| {
            on_every_code(|| {
                let keys: Vec<[u8; 16]> = (0..24).map(|index| [index as u8 + 1; 16]).collect();
                let messages: Vec<Vec<u8>> = (0..24)
                    .map(|index| octets(index, 3 * index as usize))
                    .collect();
                let integrity = |index: usize| Algorithm::try_from(index as u8 % 4).unwrap();
                let ciphering = |index: usize| Algorithm::try_from(index as u8 % 4).unwrap();
                let (bearer, direction) = (Bearer::new(3).unwrap(), Direction::Downlink);

                let contexts: Vec<IntegrityContext> = (0..24)
                    .map(|index| IntegrityContext::new(&keys[index], integrity(index)))
                    .collect();
                let mut jobs: Vec<MacJob<'_>> = (0..24)
                    .map(|index| {
                        let (count, message) = (index as u32, &messages[index][..]);
                        // Every third message has the octets of its key, and
                        // every fifth the first bits of its message
                        if index % 3 == 0 {
                            MacJob::new(
                                &keys[index],
                                count,
                                bearer,
                                direction,
                                message,
                                integrity(index),
                            )
                        } else if index % 5 == 0 {
                            let bits = 8 * message.len() as u64 - 3;
                            contexts[index]
                                .job_bits(count, bearer, direction, message, bits)
                                .unwrap()
                        } else {
                            contexts[index].job(count, bearer, direction, message)
                        }
                    })
                    .collect();
                batch::mac(&mut jobs);
                for (index, job) in jobs.iter().enumerate() {
                    let message = &messages[index];
                    let bits = match index {
                        index if index % 3 != 0 && index % 5 == 0 => 8 * message.len() as u64 - 3,
                        _ => 8 * message.len() as u64,
                    };
                    let algorithm = integrity(index);
                    let expected = nia_mac_bits(
                        &keys[index],
                        index as u32,
                        bearer,
                        direction,
                        message,
                        bits,
                        algorithm,
                    );
                    assert_eq!(job.mac(), expected.ok(), "message {index}, {algorithm:?}");
                }

                let contexts: Vec<CipheringContext> = (0..24)
                    .map(|index| CipheringContext::new(&keys[index], ciphering(index)))
                    .collect();
                let mut data = messages.clone();
                let mut jobs: Vec<CipherJob<'_>> = data
                    .iter_mut()
                    .enumerate()
                    .map(|(index, data)| {
                        let count = index as u32;
                        if index % 3 == 0 {
                            CipherJob::new(
                                &keys[index],
                                count,
                                bearer,
                                direction,
                                data,
                                ciphering(index),
                            )
                        } else if index % 5 == 0 {
                            let bits = 8 * data.len() as u64 - 3;
                            contexts[index]
                                .job_bits(count, bearer, direction, data, bits)
                                .unwrap()
                        } else {
                            contexts[index].job(count, bearer, direction, data)
                        }
                    })
                    .collect();
                batch::cipher(&mut jobs);
                for (index, data) in data.iter().enumerate() {
                    let mut expected = messages[index].clone();
                    let bits = match index {
                        index if index % 3 != 0 && index % 5 == 0 => 8 * expected.len() as u64 - 3,
                        _ => 8 * expected.len() as u64,
                    };
                    let algorithm = ciphering(index);
                    nea_cipher_bits(
                        &keys[index],
                        index as u32,
                        bearer,
                        direction,
                        &mut expected,
                        bits,
                        algorithm,
                    )
                    .unwrap();
                    assert_eq!(data, &expected, "message {index}, {algorithm:?}");
                }
                let mut short = [0u8; 2];
                assert!(
                    contexts[1]
                        .job_bits(0u32, bearer, direction, &mut short, 17)
                        .is_err()
                );
            });
        });
    }

    /// A NAS COUNT and a NAS connection are taken as they are, and the
    /// keys of both systems.
    #[test]
    fn a_context_takes_the_inputs_of_nas() {
        let message = *b"\x07a 5GS NAS message";
        let count = NasCount::new(0x01_0207).unwrap();
        let key = crate::nas_5gs::KNasInt::new(&[0x2b; 16]);
        let context = IntegrityContext::new(&key, Algorithm::Aes);
        for connection in [NasConnection::ThreeGpp, NasConnection::Non3Gpp] {
            assert_eq!(
                context.mac(count, connection, Direction::Uplink, &message),
                crate::nas_5gs::nas_mac(
                    &key,
                    count,
                    connection,
                    Direction::Uplink,
                    &message,
                    Algorithm::Aes
                )
            );
        }
        let key = nas_eps::KNasEnc::new(&[0x2b; 16]);
        let context = CipheringContext::new(&key, Algorithm::Aes);
        let (mut data, mut expected) = (message, message);
        context.cipher(count, Bearer::ZERO, Direction::Downlink, &mut data);
        nas_eps::nas_cipher(
            &key,
            count,
            Direction::Downlink,
            &mut expected,
            Algorithm::Aes,
        );
        assert_eq!(data, expected);
    }

    /// A `u32`, a number and a NAS COUNT are the same COUNT, in a context and in
    /// a job. The type `Count` has the forms that do not compile.
    #[test]
    fn a_count_is_a_nas_count_or_a_u32() {
        let (nas_count, bearer) = (NasCount::new(263).unwrap(), Bearer::new(1).unwrap());
        let key = nas_eps::KNasInt::new(&[0x2b; 16]);
        let context = IntegrityContext::new(&key, Algorithm::Aes);
        let expected = nia_mac(&key, 263, bearer, Direction::Uplink, b"ab", Algorithm::Aes);
        for mac in [
            context.mac(nas_count, bearer, Direction::Uplink, b"ab"),
            context.mac(263_u32, bearer, Direction::Uplink, b"ab"),
            context.mac(263, bearer, Direction::Uplink, b"ab"),
        ] {
            assert_eq!(mac, expected);
        }
        #[cfg(feature = "batch")]
        {
            let (uplink, eia2) = (Direction::Uplink, Algorithm::Aes);
            let mut jobs = [
                MacJob::new(&key, nas_count, bearer, uplink, b"ab", eia2),
                MacJob::new(&key, 263_u32, bearer, uplink, b"ab", eia2),
                MacJob::new(&key, 263, bearer, uplink, b"ab", eia2),
            ];
            batch::mac(&mut jobs);
            assert!(jobs.iter().all(|job| job.mac() == Some(expected)));
        }
    }

    #[test]
    fn a_context_shows_its_algorithm_alone() {
        let key = [0x42; 16];
        let integrity = IntegrityContext::new(&key, Algorithm::Aes);
        assert_eq!(
            format!("{integrity:?}"),
            "IntegrityContext { algorithm: Aes, .. }"
        );
        let ciphering = CipheringContext::new(&key, Algorithm::Snow3g);
        assert_eq!(
            format!("{ciphering:?}"),
            "CipheringContext { algorithm: Snow3g, .. }"
        );
        // A context is shared between the threads of a server, and a copy
        // of it is a context of its own
        fn shared<T: Send + Sync + Clone>() {}
        // The round keys that a context keeps are those of the AES
        // instructions, and never the larger ones of the `aes` crate
        assert!(size_of::<IntegrityContext>() <= 240);
        assert!(size_of::<CipheringContext>() <= 208);
        shared::<IntegrityContext>();
        shared::<CipheringContext>();
    }
}
