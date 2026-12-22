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

//! The error type of the crate.

/// The error of the functions of oxirush-security.
///
/// The SUCI functions return [`SuciError`](crate::nas_5gs::SuciError).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityError {
    /// A key or another value has the wrong number of octets.
    InvalidKeyLength {
        /// The type, such as `K`, `KAmf` or `Rand`.
        name: &'static str,
        /// The number of octets of the type.
        expected: usize,
        /// The number of octets given.
        got: usize,
    },
    /// A parameter is not valid.
    ///
    /// The text is its name and what is expected, such as `ABBA: expected 2 to 255
    /// octets`.
    InvalidParameter(&'static str),
    /// An identity is not valid.
    ///
    /// No function of oxirush-security returns this. It is for a `?` of your own
    /// on an error of [`identity`](crate::identity), such as that of
    /// [`Algorithm::try_from`](crate::identity::Algorithm).
    Identity(oxirush_utils::identity::Error),
    /// A parameter of a key derivation is too long for its two-octet length.
    InputTooLong {
        /// The largest number of octets.
        maximum: usize,
        /// The number of octets given.
        got: usize,
    },
    /// A number is too large for its field, such as a NAS COUNT, a BEARER or an
    /// ARFCN.
    OutOfRange {
        /// The field, as the specification names it.
        field: &'static str,
        /// The largest value of the field.
        maximum: u64,
        /// The value given.
        got: u64,
    },
    /// The length in bits is longer than the buffer.
    BitLengthExceedsData {
        /// The number of bits given.
        bits: u64,
        /// The number of octets of the buffer.
        octets: usize,
    },
    /// There is no NAS COUNT after 2^24 - 1.
    ///
    /// Replace the security context: a NAS COUNT must not protect two messages
    /// with the same key.
    NasCountExhausted,
    /// The MAC of an AUTN or an AUTS is wrong.
    ///
    /// A UE answers a wrong AUTN with the cause "MAC failure". After a wrong
    /// AUTS, a home network keeps the SQN of the subscriber as it is.
    MacFailure,
}

impl core::fmt::Display for SecurityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidKeyLength {
                name,
                expected,
                got,
            } => write!(f, "invalid {name}: expected {expected} octets, found {got}"),
            Self::InvalidParameter(reason) => write!(f, "invalid {reason}"),
            Self::Identity(error) => error.fmt(f),
            Self::InputTooLong { maximum, got } => {
                write!(
                    f,
                    "input too long: expected at most {maximum} octets, found {got}"
                )
            }
            Self::OutOfRange {
                field,
                maximum,
                got,
            } => write!(
                f,
                "invalid {field}: expected at most {maximum}, found {got}"
            ),
            Self::BitLengthExceedsData { bits, octets } => write!(
                f,
                "invalid bit length: expected at most the bits of {octets} octets, found {bits}"
            ),
            Self::NasCountExhausted => {
                f.write_str("no NAS COUNT after 16777215: a new security context is needed")
            }
            Self::MacFailure => f.write_str("wrong MAC in the AUTN or the AUTS"),
        }
    }
}

// No source: the text of `Identity` is that of its error.
impl core::error::Error for SecurityError {}

impl From<oxirush_utils::identity::Error> for SecurityError {
    fn from(error: oxirush_utils::identity::Error) -> Self {
        Self::Identity(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxirush_utils::identity::Algorithm;

    /// A program that prints an error and its sources prints each text once.
    #[test]
    fn an_error_of_an_identity_is_printed_once() {
        use core::error::Error;
        let error =
            SecurityError::from(oxirush_utils::identity::Plmn::new("208", "9").unwrap_err());
        let mut texts = vec![error.to_string()];
        let mut source = error.source();
        while let Some(error) = source {
            texts.push(error.to_string());
            source = error.source();
        }
        assert_eq!(texts, ["invalid mnc: expected 2 or 3 digits, found 1"]);
    }

    /// The text of each variant.
    #[test]
    fn each_error_says_what_was_refused() {
        for (error, text) in [
            (
                SecurityError::InvalidKeyLength {
                    name: "KAmf",
                    expected: 32,
                    got: 31,
                },
                "invalid KAmf: expected 32 octets, found 31",
            ),
            (
                SecurityError::InvalidParameter("ABBA: expected 2 to 255 octets"),
                "invalid ABBA: expected 2 to 255 octets",
            ),
            (
                SecurityError::from(oxirush_utils::identity::Plmn::new("208", "9").unwrap_err()),
                "invalid mnc: expected 2 or 3 digits, found 1",
            ),
            (
                SecurityError::InputTooLong {
                    maximum: 65535,
                    got: 65536,
                },
                "input too long: expected at most 65535 octets, found 65536",
            ),
            (
                SecurityError::OutOfRange {
                    field: "NAS COUNT",
                    maximum: 0x00ff_ffff,
                    got: 0x0100_0000,
                },
                "invalid NAS COUNT: expected at most 16777215, found 16777216",
            ),
            (
                SecurityError::from(Algorithm::try_from(5).unwrap_err()),
                "invalid algorithm: expected at most 3, found 5",
            ),
            (
                SecurityError::BitLengthExceedsData {
                    bits: 17,
                    octets: 2,
                },
                "invalid bit length: expected at most the bits of 2 octets, found 17",
            ),
            (
                SecurityError::NasCountExhausted,
                "no NAS COUNT after 16777215: a new security context is needed",
            ),
            (
                SecurityError::MacFailure,
                "wrong MAC in the AUTN or the AUTS",
            ),
        ] {
            assert_eq!(error.to_string(), text);
        }
        // It is an error type that crosses threads and boxes
        fn is_an_error<T: core::error::Error + Send + Sync + 'static>() {}
        is_an_error::<SecurityError>();
    }
}
