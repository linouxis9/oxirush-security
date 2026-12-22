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

//! The inputs of the algorithms and of the key derivations.

use crate::common::error::SecurityError;

/// The direction of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Direction {
    /// From the UE to the network.
    Uplink = 0,
    /// From the network to the UE.
    Downlink = 1,
}

impl TryFrom<u8> for Direction {
    type Error = SecurityError;

    fn try_from(bit: u8) -> Result<Self, SecurityError> {
        match bit {
            0 => Ok(Self::Uplink),
            1 => Ok(Self::Downlink),
            _ => Err(SecurityError::OutOfRange {
                field: "DIRECTION",
                maximum: 1,
                got: bit.into(),
            }),
        }
    }
}

impl From<Direction> for u8 {
    fn from(direction: Direction) -> u8 {
        direction as u8
    }
}

/// The five-bit BEARER of the algorithms.
///
/// You need it only to call the algorithms directly. In 5GS NAS it is the
/// [`NasConnection`](crate::nas_5gs::NasConnection), which converts into this
/// type. In EPS NAS it is zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bearer(pub(crate) u8);

impl Bearer {
    /// BEARER 0, for EPS NAS.
    pub const ZERO: Self = Self(0);
    /// The largest BEARER, 31.
    pub const MAX: Self = Self(0x1f);

    /// Creates a BEARER.
    ///
    /// # Errors
    ///
    /// [`OutOfRange`](SecurityError::OutOfRange) above 31.
    pub const fn new(value: u8) -> Result<Self, SecurityError> {
        if value <= Self::MAX.0 {
            Ok(Self(value))
        } else {
            Err(SecurityError::OutOfRange {
                field: "BEARER",
                maximum: Self::MAX.0 as u64,
                got: value as u64,
            })
        }
    }

    /// Returns the value, 0 to 31.
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for Bearer {
    type Error = SecurityError;

    fn try_from(value: u8) -> Result<Self, SecurityError> {
        Self::new(value)
    }
}

impl From<Bearer> for u8 {
    fn from(bearer: Bearer) -> u8 {
        bearer.0
    }
}

/// The number of a NAS message in one direction, 24 bits.
///
/// It is the 16-bit NAS overflow counter, then the 8-bit NAS sequence number. A
/// message carries the sequence number only.
///
/// oxirush-security keeps no NAS COUNT: keep one for each direction of a
/// security context, and in 5GS for each access:
///
/// - A sender uses its COUNT for a message, then keeps [`next`](Self::next).
/// - A receiver calls [`estimate`](Self::estimate) on the lowest COUNT that it
///   accepts. When the MAC is right, it keeps [`next`](Self::next) of the
///   estimate.
///
/// Only a security context with null integrity wraps around. Use
/// [`wrapping_next`](Self::wrapping_next) and
/// [`wrapping_estimate`](Self::wrapping_estimate) for it.
///
/// # Examples
///
/// ```
/// use oxirush_security::{NasCount, SecurityError};
///
/// // A sender: the COUNT of this message, then the one after it
/// let uplink = NasCount::new(0x0000_01ff)?;
/// assert_eq!(uplink.next()?, NasCount::from_parts(0x0002, 0x00));
/// assert_eq!(NasCount::MAX.next(), Err(SecurityError::NasCountExhausted));
///
/// // A receiver: the lowest COUNT that it still accepts is 0x1fe, and a
/// // message comes with the sequence number 0x01
/// let lowest = NasCount::new(0x0000_01fe)?;
/// let received = lowest.estimate(0x01)?;
/// assert_eq!(received, NasCount::from_parts(0x0002, 0x01));
/// // Once the MAC of the message is verified with it
/// let lowest = received.next()?;
/// assert_eq!(lowest.get(), 0x0000_0202);
/// # Ok::<(), SecurityError>(())
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NasCount(u32);

const LOW_BITS: &str = "number of low bits: expected 1 to 8";

impl NasCount {
    /// NAS COUNT 0, the first of a security context.
    pub const ZERO: Self = Self(0);
    /// The largest NAS COUNT, 2^24 - 1.
    pub const MAX: Self = Self(0x00ff_ffff);

    /// Creates a NAS COUNT.
    ///
    /// # Errors
    ///
    /// [`OutOfRange`](SecurityError::OutOfRange) above 2^24 - 1.
    pub const fn new(value: u32) -> Result<Self, SecurityError> {
        if value <= Self::MAX.0 {
            Ok(Self(value))
        } else {
            Err(SecurityError::OutOfRange {
                field: "NAS COUNT",
                maximum: Self::MAX.0 as u64,
                got: value as u64,
            })
        }
    }

    /// Creates a NAS COUNT from its overflow counter and its sequence number.
    pub const fn from_parts(overflow: u16, sequence_number: u8) -> Self {
        Self(((overflow as u32) << 8) | sequence_number as u32)
    }

    /// Returns the value, 0 to 2^24 - 1.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Returns the NAS overflow counter, the high 16 bits.
    pub const fn overflow(self) -> u16 {
        (self.0 >> 8) as u16
    }

    /// Returns the NAS sequence number, the low 8 bits, which a message
    /// carries.
    pub const fn sequence_number(self) -> u8 {
        self.0 as u8
    }

    /// Returns the next NAS COUNT.
    ///
    /// # Errors
    ///
    /// [`NasCountExhausted`](SecurityError::NasCountExhausted) after 2^24 - 1.
    /// The network must activate new NAS keys before that. A node without a
    /// COUNT releases the NAS connection instead of sending (TS 24.501
    /// §4.4.3.5).
    pub const fn next(self) -> Result<Self, SecurityError> {
        if self.0 < Self::MAX.0 {
            Ok(Self(self.0 + 1))
        } else {
            Err(SecurityError::NasCountExhausted)
        }
    }

    /// Returns the next NAS COUNT, which is zero after 2^24 - 1.
    ///
    /// Use this only with null integrity. With any other algorithm, use
    /// [`next`](Self::next): a COUNT must not protect two messages with the
    /// same key.
    pub const fn wrapping_next(self) -> Self {
        Self((self.0 + 1) & Self::MAX.0)
    }

    /// Returns the NAS COUNT of a received message from its sequence number.
    ///
    /// `self` is the lowest COUNT that the receiver accepts: one more than the
    /// largest that it verified, or zero in a new security context. The
    /// estimate is the first COUNT from there on with this sequence number.
    ///
    /// A replayed message gets another COUNT than its own, so its MAC is wrong.
    /// Null integrity does not detect a replay. Change the lowest COUNT only
    /// after the MAC was right.
    ///
    /// After 256 lost messages in a row, the estimate is wrong.
    ///
    /// # Errors
    ///
    /// [`NasCountExhausted`](SecurityError::NasCountExhausted) if the estimate
    /// is above 2^24 - 1.
    pub const fn estimate(self, sequence_number: u8) -> Result<Self, SecurityError> {
        self.estimate_from_low_bits(sequence_number, 8)
    }

    /// Returns the NAS COUNT of a message that carries only its `bits` low
    /// bits.
    ///
    /// It works as [`estimate`](Self::estimate), but the estimate is wrong after
    /// 2^`bits` lost messages in a row: 32 for 5 bits. `bits` depends on the
    /// message:
    ///
    /// | `bits` | Message |
    /// |--------|---------|
    /// | 5 | An EPS SERVICE REQUEST, or an RRC connection re-establishment with Control Plane CIoT |
    /// | 4 | A handover from E-UTRAN to UTRAN or GERAN, or SRVCC from 5GS |
    /// | 8 | An N2 handover, or a handover from 5GS to EPS |
    ///
    /// The other bits of `low_bits` are ignored.
    ///
    /// # Errors
    ///
    /// - [`InvalidParameter`](SecurityError::InvalidParameter): `bits` is not 1 to 8.
    /// - [`NasCountExhausted`](SecurityError::NasCountExhausted): the estimate
    ///   is above 2^24 - 1.
    pub const fn estimate_from_low_bits(
        self,
        low_bits: u8,
        bits: u32,
    ) -> Result<Self, SecurityError> {
        match self.ahead(low_bits, bits) {
            Ok(estimate) if estimate <= Self::MAX.0 => Ok(Self(estimate)),
            Ok(_) => Err(SecurityError::NasCountExhausted),
            Err(error) => Err(error),
        }
    }

    /// Same as [`estimate`](Self::estimate), but wraps around to zero.
    ///
    /// Use this only with null integrity.
    pub const fn wrapping_estimate(self, sequence_number: u8) -> Self {
        match self.ahead(sequence_number, 8) {
            Ok(estimate) => Self(estimate & Self::MAX.0),
            // Eight bits are within the range.
            Err(_) => self,
        }
    }

    /// Same as [`estimate_from_low_bits`](Self::estimate_from_low_bits), but
    /// wraps around to zero.
    ///
    /// Use this only with null integrity.
    ///
    /// # Errors
    ///
    /// [`InvalidParameter`](SecurityError::InvalidParameter) if `bits` is not 1 to
    /// 8.
    pub const fn wrapping_estimate_from_low_bits(
        self,
        low_bits: u8,
        bits: u32,
    ) -> Result<Self, SecurityError> {
        match self.ahead(low_bits, bits) {
            Ok(estimate) => Ok(Self(estimate & Self::MAX.0)),
            Err(error) => Err(error),
        }
    }

    // At most 2^24 + 254.
    const fn ahead(self, low_bits: u8, bits: u32) -> Result<u32, SecurityError> {
        if bits == 0 || bits > 8 {
            return Err(SecurityError::InvalidParameter(LOW_BITS));
        }
        let mask = (1u32 << bits) - 1;
        let ahead = (low_bits as u32 & mask).wrapping_sub(self.0 & mask) & mask;
        Ok(self.0 + ahead)
    }
}

impl TryFrom<u32> for NasCount {
    type Error = SecurityError;

    fn try_from(value: u32) -> Result<Self, SecurityError> {
        Self::new(value)
    }
}

impl From<NasCount> for u32 {
    fn from(count: NasCount) -> u32 {
        count.0
    }
}

/// The 32-bit COUNT of a message, for a context or a batch.
///
/// A [`NasCount`] converts into it, and so does the `u32` of a PDCP COUNT. Pass
/// one of them: you need this type only for a function of your own that takes
/// both.
///
/// A sequence number does not convert. It starts again after 256 messages, and
/// the same COUNT gives the same keystream.
///
/// # Examples
///
/// ```
/// use oxirush_security::{Count, NasCount};
///
/// assert_eq!(Count::from(NasCount::from_parts(1, 7)), Count::from(0x0107));
/// ```
///
/// The sequence number of a [`NasCount`] is not a COUNT:
///
/// ```compile_fail,E0277
/// use oxirush_security::{Count, NasCount};
///
/// Count::from(NasCount::from_parts(1, 7).sequence_number());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Count(u32);

impl Count {
    /// Returns the value.
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for Count {
    fn from(count: u32) -> Self {
        Self(count)
    }
}

impl From<NasCount> for Count {
    fn from(count: NasCount) -> Self {
        Self(count.0)
    }
}

/// The COUNT that a KgNB or a KeNB is derived from.
///
/// It is the uplink NAS COUNT of a message, or 2^32 - 1 if the handover itself
/// brings a new key. A [`NasCount`] converts into it.
///
/// # Examples
///
/// ```
/// use oxirush_security::{AccessKeyCount, NasCount, SecurityError};
///
/// // A stored 32-bit value is one or the other, or an error
/// assert_eq!(AccessKeyCount::try_from(7)?, AccessKeyCount::Nas(NasCount::new(7)?));
/// assert_eq!(AccessKeyCount::try_from(u32::MAX)?, AccessKeyCount::HandoverWithNewKey);
/// assert!(AccessKeyCount::try_from(1 << 24).is_err());
/// # Ok::<(), SecurityError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccessKeyCount {
    /// The uplink NAS COUNT of the message that started the derivation.
    Nas(NasCount),
    /// 2^32 - 1, which no message has: for a KAMF or a KASME that the handover
    /// itself brings.
    ///
    /// - An N2 handover with a KAMF of
    ///   [`derive_kamf_prime_handover`](crate::nas_5gs::derive_kamf_prime_handover).
    /// - A handover between EPS and 5GS.
    /// - A handover from UTRAN or GERAN to EPS.
    ///
    /// If a SECURITY MODE COMMAND brought the new key before the handover, use
    /// the NAS COUNT of its SECURITY MODE COMPLETE (TS 33.501 §6.9.2.3.3).
    HandoverWithNewKey,
}

impl AccessKeyCount {
    /// Returns the 32-bit value.
    pub const fn get(self) -> u32 {
        match self {
            Self::Nas(count) => count.get(),
            Self::HandoverWithNewKey => u32::MAX,
        }
    }
}

impl From<NasCount> for AccessKeyCount {
    fn from(count: NasCount) -> Self {
        Self::Nas(count)
    }
}

impl TryFrom<u32> for AccessKeyCount {
    type Error = SecurityError;

    fn try_from(value: u32) -> Result<Self, SecurityError> {
        if value == u32::MAX {
            Ok(Self::HandoverWithNewKey)
        } else {
            NasCount::new(value).map(Self::Nas)
        }
    }
}

impl From<AccessKeyCount> for u32 {
    fn from(count: AccessKeyCount) -> u32 {
        count.get()
    }
}

// The octets that hold `bit_length` bits.
pub(crate) fn octets_of(bit_length: u64, available: usize) -> Result<usize, SecurityError> {
    usize::try_from(bit_length.div_ceil(8))
        .ok()
        .filter(|octets| *octets <= available)
        .ok_or(SecurityError::BitLengthExceedsData {
            bits: bit_length,
            octets: available,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TS 24.501 §4.4.3.1 and TS 24.301 §4.4.3.1: the sender increases
    /// the NAS COUNT by one after each message, and the overflow counter
    /// with it when the sequence number wraps around.
    #[test]
    fn a_sender_has_the_next_nas_count_until_the_last() {
        let count = |value| NasCount::new(value).unwrap();
        assert_eq!(NasCount::ZERO.next(), Ok(count(1)));
        assert_eq!(count(0xff).next(), Ok(NasCount::from_parts(1, 0)));
        assert_eq!(count(0x00ff_fffe).next(), Ok(NasCount::MAX));
        // No COUNT is used twice: there is none after the last
        assert_eq!(NasCount::MAX.next(), Err(SecurityError::NasCountExhausted));
        // A context keeps `None` from there on
        assert_eq!(NasCount::MAX.next().ok(), None);
    }

    /// TS 24.501 §4.4.3.5 and TS 24.301 §4.4.3.5: "When the 5G-IA0 is used
    /// as the NAS integrity algorithm, the UE and the AMF shall allow NAS
    /// COUNT wrap around."
    #[test]
    fn the_nas_count_of_the_null_integrity_algorithm_wraps_around() {
        let count = |value| NasCount::new(value).unwrap();
        assert_eq!(NasCount::ZERO.wrapping_next(), count(1));
        assert_eq!(count(0xff).wrapping_next(), count(0x100));
        assert_eq!(NasCount::MAX.wrapping_next(), NasCount::ZERO);

        // Below the last COUNTs, the estimates are those that do not wrap
        for (lowest, sequence_number) in [(0, 0), (0x105, 0x04), (0x1ff, 0x00), (0xff_ff00, 0xff)] {
            let lowest = count(lowest);
            assert_eq!(
                Ok(lowest.wrapping_estimate(sequence_number)),
                lowest.estimate(sequence_number)
            );
        }
        // After them, the overflow counter goes on from zero
        assert_eq!(count(0x00ff_ff01).wrapping_estimate(0x00), NasCount::ZERO);
        assert_eq!(count(0x00ff_fff0).wrapping_estimate(0x05), count(0x05));
        assert_eq!(NasCount::MAX.wrapping_estimate(0xff), NasCount::MAX);
        assert_eq!(NasCount::MAX.wrapping_estimate(0xfe), count(0xfe));
        let estimate =
            |lowest, low_bits, bits| count(lowest).wrapping_estimate_from_low_bits(low_bits, bits);
        assert_eq!(estimate(0x00ff_ffff, 0x00, 5), Ok(NasCount::ZERO));
        assert_eq!(estimate(0x00ff_fffe, 0x1f, 5), Ok(NasCount::MAX));
        assert_eq!(estimate(0x25, 0x04, 5), Ok(count(0x44)));
        assert_eq!(estimate(0x1f8, 0x2, 4), Ok(count(0x202)));
        assert!(estimate(0, 0, 0).is_err());
        assert!(estimate(0, 0, 9).is_err());
        // Every lowest COUNT near the end and every sequence number: the
        // first COUNT from there on, modulo 2^24, that ends with it
        for lowest in 0x00ff_fe00..=0x00ff_ffff {
            for sequence_number in 0..=255u8 {
                let expected = (lowest..lowest + 256)
                    .find(|value| *value as u8 == sequence_number)
                    .unwrap();
                assert_eq!(
                    count(lowest).wrapping_estimate(sequence_number),
                    count(expected & 0x00ff_ffff)
                );
            }
        }
    }

    /// TS 24.501 §4.4.3.1.
    #[test]
    fn a_receiver_estimates_the_nas_count_from_the_sequence_number() {
        let count = |value| NasCount::new(value).unwrap();
        for (lowest, sequence_number, estimate) in [
            // The message that is expected, and one after a gap
            (0x0000_0000, 0x00, 0x0000_0000),
            (0x0000_0105, 0x05, 0x0000_0105),
            (0x0000_0105, 0x90, 0x0000_0190),
            (0x0000_0005, 0x90, 0x0000_0090),
            // A sequence number below the expected one: the overflow
            // counter went up
            (0x0000_01f0, 0x02, 0x0000_0202),
            (0x0000_01ff, 0x00, 0x0000_0200),
            (0x0000_0105, 0x04, 0x0000_0204),
            (0x00ff_ff00, 0xff, 0x00ff_ffff),
        ] {
            let got = count(lowest).estimate(sequence_number).unwrap();
            assert_eq!(got, count(estimate), "{lowest:#x}, {sequence_number:#x}");
            assert_eq!(got.sequence_number(), sequence_number);
            assert!(got >= count(lowest));
            assert!(got.get() - lowest < 256);
        }
        // A message that is replayed has an estimate above the COUNT that
        // protected it: 0x105 was verified, and comes again
        let lowest = count(0x0105).next().unwrap();
        assert_eq!(lowest.estimate(0x05), Ok(count(0x0205)));
        // No estimate after the last COUNT
        assert_eq!(
            count(0x00ff_ff01).estimate(0x00),
            Err(SecurityError::NasCountExhausted)
        );
        assert_eq!(NasCount::MAX.estimate(0xff), Ok(NasCount::MAX));
    }

    /// The five bits of the sequence number of an EPS SERVICE REQUEST
    /// (TS 24.301 §9.9.3.19), and the four of a downlink NAS COUNT at a
    /// handover (§9.9.2.6).
    #[test]
    fn a_nas_count_is_estimated_from_fewer_bits() {
        let count = |value| NasCount::new(value).unwrap();
        let estimate =
            |lowest, low_bits, bits| count(lowest).estimate_from_low_bits(low_bits, bits);
        assert_eq!(estimate(0x1f8, 0x2, 4), Ok(count(0x202)));
        assert_eq!(estimate(0x1f8, 0xf8, 8), Ok(count(0x1f8)));
        assert_eq!(estimate(0x25, 0x04, 5), Ok(count(0x44)));
        assert_eq!(estimate(0x25, 0x05, 5), Ok(count(0x25)));
        // The bits above those that are carried are ignored: the octet of
        // a SERVICE REQUEST has its KSI there
        assert_eq!(estimate(0x25, 0xe5, 5), Ok(count(0x25)));
        assert_eq!(estimate(0x00ff_ffff, 0x0f, 4), Ok(NasCount::MAX));
        assert_eq!(
            estimate(0x00ff_ffff, 0x00, 8),
            Err(SecurityError::NasCountExhausted)
        );
        for bits in [0, 9, 32, u32::MAX] {
            assert_eq!(
                estimate(0, 0, bits),
                Err(SecurityError::InvalidParameter(LOW_BITS))
            );
        }
        // With eight bits, every lowest COUNT and every sequence number
        for lowest in (0..0x400).chain(0x00ff_fe00..=0x00ff_ffff) {
            for sequence_number in 0..=255u8 {
                let expected = (lowest..lowest + 256)
                    .find(|value| *value as u8 == sequence_number)
                    .unwrap();
                assert_eq!(
                    count(lowest).estimate(sequence_number).ok(),
                    NasCount::new(expected).ok()
                );
            }
        }
    }

    #[test]
    fn direction_is_one_bit() {
        assert_eq!(Direction::try_from(0), Ok(Direction::Uplink));
        assert_eq!(Direction::try_from(1), Ok(Direction::Downlink));
        assert_eq!(u8::from(Direction::Downlink), 1);
        assert!(Direction::try_from(2).is_err());
    }

    #[test]
    fn bearer_is_five_bits() {
        assert_eq!(Bearer::new(31), Ok(Bearer::MAX));
        assert_eq!(Bearer::try_from(0), Ok(Bearer::ZERO));
        assert_eq!(Bearer::try_from(5).map(Bearer::get), Ok(5));
        assert!(Bearer::try_from(32).is_err());
        assert_eq!(u8::from(Bearer::MAX), 31);
        assert_eq!(
            Bearer::new(32),
            Err(SecurityError::OutOfRange {
                field: "BEARER",
                maximum: 31,
                got: 32
            })
        );
    }

    /// TS 24.501 §4.4.3.1: a NAS sequence number (8 least significant bits)
    /// concatenated with a NAS overflow counter (16 most significant bits).
    #[test]
    fn nas_count_is_twenty_four_bits() {
        assert_eq!(NasCount::new(0x00ff_ffff), Ok(NasCount::MAX));
        assert_eq!(NasCount::from_parts(0xffff, 0xff), NasCount::MAX);
        assert_eq!(NasCount::from_parts(0x1234, 0x56).get(), 0x0012_3456);
        assert_eq!(NasCount::MAX.overflow(), 0xffff);
        assert_eq!(NasCount::new(0x0102).unwrap().sequence_number(), 0x02);
        assert_eq!(NasCount::try_from(7), NasCount::new(7));
        assert_eq!(NasCount::from_parts(0, 7), NasCount::new(7).unwrap());
        assert_eq!(u32::from(NasCount::MAX), 0x00ff_ffff);
        assert_eq!(
            NasCount::try_from(0x0100_0000),
            Err(SecurityError::OutOfRange {
                field: "NAS COUNT",
                maximum: 0x00ff_ffff,
                got: 0x0100_0000
            })
        );
        assert!(NasCount::new(u32::MAX).is_err());
    }

    /// TS 33.501 §6.9.2.3.3: 2^32 - 1 is "not in the normal NAS COUNT
    /// range", so it is a value of its own and nothing between is one.
    #[test]
    fn access_key_count_is_a_nas_count_or_all_ones() {
        assert_eq!(AccessKeyCount::from(NasCount::MAX).get(), 0x00ff_ffff);
        assert_eq!(AccessKeyCount::HandoverWithNewKey.get(), u32::MAX);
        assert_eq!(u32::from(AccessKeyCount::HandoverWithNewKey), u32::MAX);
        assert_eq!(
            AccessKeyCount::try_from(u32::MAX),
            Ok(AccessKeyCount::HandoverWithNewKey)
        );
        assert!(AccessKeyCount::try_from(u32::MAX - 1).is_err());
        assert!(AccessKeyCount::try_from(0x0100_0000).is_err());
    }

    #[test]
    fn a_bit_length_is_within_the_buffer() {
        assert_eq!(octets_of(0, 0), Ok(0));
        assert_eq!(octets_of(1, 1), Ok(1));
        assert_eq!(octets_of(8, 1), Ok(1));
        assert_eq!(octets_of(9, 2), Ok(2));
        assert_eq!(
            octets_of(9, 1),
            Err(SecurityError::BitLengthExceedsData { bits: 9, octets: 1 })
        );
        assert!(octets_of(u64::MAX, 16).is_err());
    }
}
