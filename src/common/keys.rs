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

//! The types of the keys and of the values of an authentication.
//!
//! A key is wiped when it is dropped, is not `Copy`, and never prints its
//! octets. It is built from a reference: an array passed by value would leave a
//! copy. RAND and AUTN are public: they print their octets and are not wiped.

// What a key and a public value share.
macro_rules! octets_type {
    ($(#[$attribute:meta])* $name:ident, $octets:literal) => {
        $(#[$attribute])*
        #[derive(Clone)]
        pub struct $name([u8; $octets]);

        impl $name {
            #[doc = concat!("Creates it from ", stringify!($octets), " octets.")]
            pub const fn new(octets: &[u8; $octets]) -> Self {
                Self(*octets)
            }

            /// Creates it from a slice.
            ///
            /// # Errors
            ///
            #[doc = concat!(
                "[`InvalidKeyLength`](crate::SecurityError::InvalidKeyLength) if the slice is ",
                "not ", stringify!($octets), " octets long."
            )]
            pub fn from_slice(octets: &[u8]) -> Result<Self, $crate::common::error::SecurityError> {
                match octets.try_into() {
                    Ok(octets) => Ok(Self(octets)),
                    Err(_) => Err($crate::common::error::SecurityError::InvalidKeyLength {
                        name: stringify!($name),
                        expected: $octets,
                        got: octets.len(),
                    }),
                }
            }

            /// Returns the octets.
            pub const fn as_octets(&self) -> &[u8; $octets] {
                &self.0
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                $crate::common::ct::constant_time_eq(&self.0, &other.0)
            }
        }

        impl Eq for $name {}

        impl PartialEq<[u8; $octets]> for $name {
            fn eq(&self, octets: &[u8; $octets]) -> bool {
                $crate::common::ct::constant_time_eq(&self.0, octets)
            }
        }
    };
}
pub(crate) use octets_type;

macro_rules! key {
    ($(#[$attribute:meta])* $name:ident, $octets:literal) => {
        $crate::common::keys::octets_type! {
            $(#[$attribute])*
            $name, $octets
        }

        impl Drop for $name {
            fn drop(&mut self) {
                zeroize::Zeroize::zeroize(&mut self.0);
            }
        }

        impl zeroize::ZeroizeOnDrop for $name {}

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}
pub(crate) use key;

macro_rules! algorithm_keys {
    ($role:ident: $($name:ident),+) => {$(
        impl $crate::common::keys::sealed::Key128 for $name {
            fn key_octets(&self) -> &[u8; 16] {
                self.as_octets()
            }
        }

        impl $crate::common::keys::$role for $name {}
    )+};
}
pub(crate) use algorithm_keys;

// A program cannot implement the key traits for its own types.
pub(crate) mod sealed {
    pub trait Key128 {
        fn key_octets(&self) -> &[u8; 16];
    }

    pub trait Key256 {
        fn key_octets(&self) -> &[u8; 32];
    }
}

/// A key of an integrity algorithm: KNASint, KRRCint or KUPint.
///
/// The key types of [`nas_5gs`](crate::nas_5gs) and [`nas_eps`](crate::nas_eps)
/// implement it. You cannot implement it for your own type.
pub trait IntegrityKey: sealed::Key128 {}

/// A key of a ciphering algorithm: KNASenc, KRRCenc or KUPenc.
///
/// The key types of [`nas_5gs`](crate::nas_5gs) and [`nas_eps`](crate::nas_eps)
/// implement it. You cannot implement it for your own type.
pub trait CipheringKey: sealed::Key128 {}

// The unit tests take their keys as octets.
#[cfg(test)]
impl sealed::Key128 for [u8; 16] {
    fn key_octets(&self) -> &[u8; 16] {
        self
    }
}
#[cfg(test)]
impl IntegrityKey for [u8; 16] {}
#[cfg(test)]
impl CipheringKey for [u8; 16] {}

key! {
    /// CK, the ciphering key of an authentication.
    Ck, 16
}
key! {
    /// IK, the integrity key of an authentication.
    Ik, 16
}
macro_rules! public_value {
    ($(#[$attribute:meta])* $name:ident, $octets:literal) => {
        $crate::common::keys::octets_type! {
            $(#[$attribute])*
            #[derive(Copy)]
            $name, $octets
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "("))?;
                for octet in &self.0 {
                    write!(f, "{octet:02x}")?;
                }
                f.write_str(")")
            }
        }
    };
}
pub(crate) use public_value;

public_value! {
    /// RAND, the random challenge of an authentication.
    ///
    /// It is not secret: `{:?}` prints its octets, and it is not wiped.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_security::Rand;
    ///
    /// // The RAND of an AUTHENTICATION REQUEST, as its IE has it
    /// let octets = hex::decode("23553cbe9637a89d218ae64dae47bf35").unwrap();
    /// let rand = Rand::from_slice(&octets).unwrap();
    /// assert_eq!(format!("{rand:?}"), "Rand(23553cbe9637a89d218ae64dae47bf35)");
    ///
    /// // Of sixteen octets that a program draws, by reference
    /// let drawn = [0x11; 16];
    /// assert_eq!(Rand::new(&drawn).as_octets(), &drawn);
    /// ```
    Rand, 16
}
public_value! {
    /// AUTN, the token that proves to a UE that the challenge is from its
    /// network.
    ///
    /// It holds SQN ⊕ AK, the AMF and the MAC (TS 33.102 §6.3.2). It is not
    /// secret: `{:?}` prints its octets, and it is not wiped.
    Autn, 16
}

impl Autn {
    /// Returns SQN ⊕ AK, the first six octets.
    pub fn sqn_xor_ak(&self) -> &[u8; 6] {
        self.0.first_chunk().expect("AUTN has sixteen octets")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::error::SecurityError;

    #[test]
    fn a_key_is_built_from_octets_and_shows_none() {
        let ck = Ck::new(&[0x11; 16]);
        assert_eq!(ck.as_octets(), &[0x11; 16]);
        assert_eq!(format!("{ck:?}"), "Ck(..)");
        assert_eq!(ck, ck.clone());
        assert_eq!(ck, [0x11; 16]);
        assert_ne!(ck, Ck::new(&[0x12; 16]));

        assert_eq!(Ik::from_slice(&[0x22; 16]), Ok(Ik::new(&[0x22; 16])));
        assert_eq!(
            Ik::from_slice(&[0x22; 15]),
            Err(SecurityError::InvalidKeyLength {
                name: "Ik",
                expected: 16,
                got: 15
            })
        );
    }

    #[test]
    fn rand_and_autn_are_printed_whole() {
        let rand = Rand::new(&[
            0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d, 0x21, 0x8a, 0xe6, 0x4d, 0xae, 0x47,
            0xbf, 0x35,
        ]);
        assert_eq!(
            format!("{rand:?}"),
            "Rand(23553cbe9637a89d218ae64dae47bf35)"
        );
        let autn = Autn::new(&[
            0x55, 0xf3, 0x28, 0xb4, 0x35, 0x77, 0xb9, 0xb9, 0x4a, 0x9f, 0xfa, 0xc3, 0x54, 0xdf,
            0xaf, 0xb3,
        ]);
        assert_eq!(
            format!("{autn:?}"),
            "Autn(55f328b43577b9b94a9ffac354dfafb3)"
        );
        // Built, viewed and compared as a key is
        assert_eq!(Rand::from_slice(rand.as_octets()), Ok(rand));
        assert_eq!(autn, *autn.as_octets());
        assert_eq!(
            Autn::from_slice(&[0; 15]),
            Err(SecurityError::InvalidKeyLength {
                name: "Autn",
                expected: 16,
                got: 15
            })
        );
    }

    #[test]
    fn autn_gives_sqn_xor_ak() {
        let autn = Autn::new(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        assert_eq!(autn.sqn_xor_ak(), &[1, 2, 3, 4, 5, 6]);
    }
}
