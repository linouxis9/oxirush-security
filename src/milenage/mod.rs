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

//! MILENAGE and the authentication of a subscriber.
//!
//! MILENAGE is the 3GPP example set of the functions f1 to f5\* (TS 35.206). A
//! [`Milenage`] is one subscriber. Its methods do both sides of AKA:
//!
//! | Side | Method | Does |
//! |------|--------|------|
//! | Home network | [`authentication_vector`](Milenage::authentication_vector) | Makes the challenge (RAND and AUTN) and the keys |
//! | Home network | [`verify_auts`](Milenage::verify_auts) | Reads the SQN of a USIM that asks to re-synchronise |
//! | UE | [`answer_challenge`](Milenage::answer_challenge) | Checks a challenge and gives the answer |
//! | UE | [`check_autn`](Milenage::check_autn) | Checks only the MAC. The caller judges the SQN and the AMF |
//! | UE | [`auts`](Milenage::auts) | Makes the AUTS of a re-synchronisation |
//!
//! For 5G AKA, [`AuthenticationVector::xres_star`] and
//! [`UsimResponse::res_star`] give XRES\* and RES\*.
//!
//! TUAK, the other algorithm set of 3GPP (TS 35.231), is not supported.
//!
//! # Examples
//!
//! ```rust
//! use oxirush_security::milenage::{Amf, K, Milenage, Opc, Sqn};
//! use oxirush_security::Rand;
//!
//! // A subscriber: K and OPc, which its USIM and its home network share
//! let octets = |s: &str| hex::decode(s).unwrap();
//! let k = K::from_slice(&octets("465b5ce8b199b49faa5f0a2ee238a6bc"))?;
//! let opc = Opc::from_slice(&octets("cd63cb71954a9f4e48a5994e37a02baf"))?;
//! let subscriber = Milenage::new(&k, &opc);
//!
//! // Home network: an authentication vector for a RAND, its next SQN and
//! // an AMF with the separation bit
//! let rand = Rand::from_slice(&octets("23553cbe9637a89d218ae64dae47bf35"))?;
//! let (sqn, amf) = (Sqn::try_from(0x2a)?, Amf::new(&[0x80, 0x00]));
//! let vector = subscriber.authentication_vector(&rand, &sqn, &amf);
//!
//! // UE: check the MAC of AUTN. Then the USIM judges the SQN, and the ME checks
//! // the separation bit of the AMF
//! let response = subscriber.check_autn(vector.rand(), vector.autn())?;
//! assert_eq!(response.sqn().get(), 0x2a);
//! assert!(response.amf().separation_bit());
//! assert!(vector.xres().accepts(response.res()));
//!
//! // A USIM whose SQNMS is ahead answers with an AUTS, which the home
//! // network reads back
//! let auts = subscriber.auts(&rand, &Sqn::try_from(0x40)?);
//! assert_eq!(subscriber.verify_auts(&rand, &auts)?.get(), 0x40);
//! # Ok::<(), oxirush_security::SecurityError>(())
//! ```
//!
//! # Secrets
//!
//! K, OP, OPc, AK, AK\*, RES and XRES are wiped when they are dropped, and
//! `{:?}` hides their octets. SQN, AMF, MAC-A, MAC-S and AUTS are not keys, and
//! `{:?}` prints them.

mod aka;
#[cfg(feature = "batch")]
pub(crate) mod batch;
mod kernel;
#[cfg(test)]
mod tests;
mod values;

pub use aka::{AuthenticationVector, ChallengeAnswer, UsimResponse};
pub use kernel::Constants;
pub use values::{Ak, AkStar, Amf, Auts, K, MacA, MacS, Op, Opc, Res, Sqn, Xres};

use crate::common::keys::{Ck, Ik, Rand};
use crate::common::wipe;
use core::fmt;
use kernel::{Temp, high_48, high_64, low_64, with_kernel};

/// A subscriber: its K, its OPc and the constants of MILENAGE.
///
/// It is wiped when it is dropped, and `{:?}` hides K and OPc.
///
/// # Examples
///
/// ```
/// use oxirush_security::milenage::{K, Milenage, Op, Opc};
/// use oxirush_security::Rand;
///
/// // TS 35.208 test set 1: OPc from OP, then f2 to f5
/// let k = K::new(&[
///     0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e, 0xe2, 0x38, 0xa6, 0xbc,
/// ]);
/// let op = Op::new(&[
///     0xcd, 0xc2, 0x02, 0xd5, 0x12, 0x3e, 0x20, 0xf6, 0x2b, 0x6d, 0x67, 0x6a, 0xc7, 0x2c, 0xb3, 0x18,
/// ]);
/// let rand = Rand::new(&[
///     0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d, 0x21, 0x8a, 0xe6, 0x4d, 0xae, 0x47, 0xbf, 0x35,
/// ]);
/// let subscriber = Milenage::new(&k, &Opc::from_op(&k, &op));
/// let (res, ck, ik, ak) = subscriber.f2345(&rand);
/// assert_eq!(res.as_octets(), &[0xa5, 0x42, 0x11, 0xd5, 0xe3, 0xba, 0x50, 0xbf]);
/// assert_eq!(ak.as_octets(), &[0xaa, 0x68, 0x9c, 0x64, 0x83, 0x70]);
/// assert_eq!(ck, subscriber.f3(&rand));
/// assert_eq!(ik, subscriber.f4(&rand));
/// ```
#[derive(Clone)]
pub struct Milenage {
    k: K,
    opc: Opc,
    constants: Constants,
}

impl Milenage {
    /// Creates a subscriber with the standard constants.
    ///
    /// If you have OP and not OPc, use [`Opc::from_op`] first.
    pub fn new(k: &K, opc: &Opc) -> Self {
        Self::with_constants(k, opc, Constants::default())
    }

    /// Creates a subscriber with constants that its operator chose.
    pub fn with_constants(k: &K, opc: &Opc, constants: Constants) -> Self {
        wipe::words(|| Self {
            k: k.clone(),
            opc: opc.clone(),
            constants,
        })
    }

    /// Returns the constants.
    pub fn constants(&self) -> Constants {
        self.constants
    }

    // Clears the stack and the registers after `work`.
    fn run<R>(&self, rand: &Rand, work: impl FnOnce(&Temp<'_>) -> R) -> R {
        let (k, opc, rand) = (self.k.as_octets(), self.opc.as_octets(), rand.as_octets());
        with_kernel(k, |kernel| {
            work(&Temp::new(kernel, &self.constants, opc, rand))
        })
    }

    /// Returns MAC-A, the MAC of an AUTN.
    pub fn f1(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> MacA {
        self.run(rand, |temp| {
            let out1 = temp.outputs([temp.input_1(sqn.as_octets(), amf.as_octets())]);
            MacA::new(&high_64(out1[0]))
        })
    }

    /// Returns MAC-S, the MAC of an AUTS.
    ///
    /// An AUTS uses an AMF of zeros. [`auts`](Self::auts) does it for you.
    pub fn f1_star(&self, rand: &Rand, sqn_ms: &Sqn, amf: &Amf) -> MacS {
        self.run(rand, |temp| {
            let out1 = temp.outputs([temp.input_1(sqn_ms.as_octets(), amf.as_octets())]);
            MacS::new(&low_64(out1[0]))
        })
    }

    /// Returns RES. In the home network, this is XRES.
    pub fn f2(&self, rand: &Rand) -> Res {
        self.run(rand, |temp| {
            Res::new(&low_64(temp.outputs([temp.input(2)])[0]))
        })
    }

    /// Returns CK.
    pub fn f3(&self, rand: &Rand) -> Ck {
        self.run(rand, |temp| {
            Ck::new(&temp.outputs([temp.input(3)])[0].to_be_bytes())
        })
    }

    /// Returns IK.
    pub fn f4(&self, rand: &Rand) -> Ik {
        self.run(rand, |temp| {
            Ik::new(&temp.outputs([temp.input(4)])[0].to_be_bytes())
        })
    }

    /// Returns AK, which hides the SQN of an AUTN.
    pub fn f5(&self, rand: &Rand) -> Ak {
        self.run(rand, |temp| {
            Ak::new(&high_48(temp.outputs([temp.input(2)])[0]))
        })
    }

    /// Returns AK\*, which hides the SQN of an AUTS.
    pub fn f5_star(&self, rand: &Rand) -> AkStar {
        self.run(rand, |temp| {
            AkStar::new(&high_48(temp.outputs([temp.input(5)])[0]))
        })
    }

    /// Returns RES, CK, IK and AK in one call.
    pub fn f2345(&self, rand: &Rand) -> (Res, Ck, Ik, Ak) {
        self.run(rand, |temp| {
            let out = temp.outputs([temp.input(2), temp.input(3), temp.input(4)]);
            (
                Res::new(&low_64(out[0])),
                Ck::new(&out[1].to_be_bytes()),
                Ik::new(&out[2].to_be_bytes()),
                Ak::new(&high_48(out[0])),
            )
        })
    }
}

// Shows nothing of K or OPc.
impl fmt::Debug for Milenage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Milenage")
            .field("constants", &self.constants)
            .finish_non_exhaustive()
    }
}
