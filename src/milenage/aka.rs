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

//! The authentication of TS 33.102 §6.3 on MILENAGE.

use super::Milenage;
use super::kernel::{Temp, high_64, low_64};
use super::values::{Amf, Auts, Res, Sqn, Xres};
use crate::common::error::SecurityError;
use crate::common::keys::{Autn, Ck, Ik, Rand};
use crate::nas_5gs::{ResStar, XresStar, compute_res_star, compute_xres_star};
use subtle::ConstantTimeEq;

// TS 33.102 §6.3.3.
const AUTS_AMF: [u8; 2] = [0; 2];

/// The authentication vector of a home network: RAND, XRES, CK, IK and AUTN.
///
/// XRES, CK and IK are wiped when it is dropped, and `{:?}` hides them.
#[derive(Clone, Debug)]
pub struct AuthenticationVector {
    rand: Rand,
    xres: Xres,
    ck: Ck,
    ik: Ik,
    autn: Autn,
}

impl AuthenticationVector {
    /// Returns RAND, the challenge.
    pub fn rand(&self) -> &Rand {
        &self.rand
    }

    /// Returns XRES, the expected response.
    pub fn xres(&self) -> &Xres {
        &self.xres
    }

    /// Returns CK.
    pub fn ck(&self) -> &Ck {
        &self.ck
    }

    /// Returns IK.
    pub fn ik(&self) -> &Ik {
        &self.ik
    }

    /// Returns AUTN: SQN ⊕ AK, the AMF and MAC-A.
    pub fn autn(&self) -> &Autn {
        &self.autn
    }

    /// Returns XRES\* for 5G AKA (TS 33.501 Annex A.4).
    ///
    /// `sn_name` is the serving network name: see
    /// [`serving_network_name`](crate::nas_5gs::serving_network_name).
    ///
    /// # Errors
    ///
    /// [`InputTooLong`](SecurityError::InputTooLong) if `sn_name` is longer
    /// than 65,535 octets.
    pub fn xres_star(&self, sn_name: &[u8]) -> Result<XresStar, SecurityError> {
        let xres = self.xres.as_octets();
        compute_xres_star(&self.ck, &self.ik, sn_name, &self.rand, xres)
    }
}

/// What a USIM gives for a challenge with a right MAC.
///
/// Before you use RES, CK and IK, check that [`sqn`](Self::sqn) is fresh and
/// that [`amf`](Self::amf) has the separation bit.
///
/// RES, CK and IK are wiped when it is dropped, and `{:?}` hides them.
#[derive(Clone, Debug)]
pub struct UsimResponse {
    rand: Rand,
    sqn: Sqn,
    amf: Amf,
    res: Res,
    ck: Ck,
    ik: Ik,
}

impl UsimResponse {
    /// Returns the SQN of the AUTN.
    ///
    /// If it is not fresh, answer with [`Milenage::auts`].
    pub fn sqn(&self) -> &Sqn {
        &self.sqn
    }

    /// Returns the AMF of the AUTN. EPS and 5GS require its separation bit.
    pub fn amf(&self) -> &Amf {
        &self.amf
    }

    /// Returns RES.
    pub fn res(&self) -> &Res {
        &self.res
    }

    /// Returns CK.
    pub fn ck(&self) -> &Ck {
        &self.ck
    }

    /// Returns IK.
    pub fn ik(&self) -> &Ik {
        &self.ik
    }

    /// Returns RES\* for 5G AKA (TS 33.501 Annex A.4).
    ///
    /// `sn_name` is the serving network name: see
    /// [`serving_network_name`](crate::nas_5gs::serving_network_name).
    ///
    /// # Errors
    ///
    /// [`InputTooLong`](SecurityError::InputTooLong) if `sn_name` is longer
    /// than 65,535 octets.
    pub fn res_star(&self, sn_name: &[u8]) -> Result<ResStar, SecurityError> {
        let res = self.res.as_octets();
        compute_res_star(&self.ck, &self.ik, sn_name, &self.rand, res)
    }
}

/// The answer of a UE to a challenge, from [`Milenage::answer_challenge`].
///
/// `{:?}` hides RES, CK and IK.
#[derive(Clone, Debug)]
pub enum ChallengeAnswer {
    /// The challenge is right.
    ///
    /// The UE answers with RES, or with RES\* in 5GS. Keep the SQN as the new
    /// highest one.
    Accepted(UsimResponse),
    /// The MAC is wrong. The cause is "MAC failure" (#20).
    MacFailure,
    /// The separation bit of the AMF is not set.
    ///
    /// The cause (#26) is "non-5G authentication unacceptable" in 5GS and
    /// "non-EPS authentication unacceptable" in EPS.
    NotSeparated,
    /// The SQN is not fresh. The cause is "synch failure" (#21).
    SynchFailure {
        /// The SQN of the AUTN.
        sqn: Sqn,
        /// The AUTS to send.
        auts: Auts,
    },
}

// With the high 48 bits of `block`: AK or AK\* hides or reveals a SQN.
fn xor_48(octets: &[u8; 6], block: u128) -> [u8; 6] {
    let mut number = [0u8; 8];
    number[2..].copy_from_slice(octets);
    let number = u64::from_be_bytes(number) ^ (block >> 80) as u64;
    *number.to_be_bytes().last_chunk().expect("eight octets")
}

impl Milenage {
    /// Makes an authentication vector, in the home network.
    ///
    /// - `rand` must be random and impossible to predict.
    /// - `sqn` is the next sequence number of the subscriber. The home network
    ///   keeps it.
    /// - `amf` needs the separation bit in EPS and 5GS: `Amf::new(&[0x80,
    ///   0x00])`.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_security::milenage::{Amf, K, Milenage, Opc, Sqn};
    /// use oxirush_security::Rand;
    ///
    /// // The subscriber and the challenge of TS 35.208 test set 1
    /// # let octets = |s: &str| hex::decode(s).unwrap();
    /// # let k = K::from_slice(&octets("465b5ce8b199b49faa5f0a2ee238a6bc")).unwrap();
    /// # let opc = Opc::from_slice(&octets("cd63cb71954a9f4e48a5994e37a02baf")).unwrap();
    /// # let rand = Rand::from_slice(&octets("23553cbe9637a89d218ae64dae47bf35")).unwrap();
    /// let subscriber = Milenage::new(&k, &opc);
    /// let (sqn, amf) = (Sqn::try_from(0xff9b_b4d0_b607).unwrap(), Amf::new(&[0xb9, 0xb9]));
    /// let vector = subscriber.authentication_vector(&rand, &sqn, &amf);
    /// assert_eq!(hex::encode(vector.autn().as_octets()), "55f328b43577b9b94a9ffac354dfafb3");
    /// assert_eq!(hex::encode(vector.xres().as_octets()), "a54211d5e3ba50bf");
    /// ```
    pub fn authentication_vector(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> AuthenticationVector {
        self.run(rand, |temp| vector(temp, rand, sqn, amf))
    }

    /// Checks the MAC of a challenge, in the USIM.
    ///
    /// The caller must then check two values of the response before it answers:
    ///
    /// - [`sqn`](UsimResponse::sqn) is fresh. If not, answer with
    ///   [`auts`](Self::auts);
    /// - [`amf`](UsimResponse::amf) has the separation bit, in EPS and 5GS.
    ///
    /// [`answer_challenge`](Self::answer_challenge) does all of this.
    ///
    /// # Errors
    ///
    /// [`MacFailure`](SecurityError::MacFailure) if the MAC is wrong. A UE
    /// answers with the cause "MAC failure".
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_security::milenage::{Amf, K, Milenage, Opc, Sqn};
    /// use oxirush_security::{Autn, Rand, SecurityError};
    ///
    /// // The AUTN of the example of `authentication_vector`, in the USIM
    /// # let octets = |s: &str| hex::decode(s).unwrap();
    /// # let k = K::from_slice(&octets("465b5ce8b199b49faa5f0a2ee238a6bc")).unwrap();
    /// # let opc = Opc::from_slice(&octets("cd63cb71954a9f4e48a5994e37a02baf")).unwrap();
    /// # let rand = Rand::from_slice(&octets("23553cbe9637a89d218ae64dae47bf35")).unwrap();
    /// let usim = Milenage::new(&k, &opc);
    /// let autn = Autn::from_slice(&octets("55f328b43577b9b94a9ffac354dfafb3")).unwrap();
    /// let response = usim.check_autn(&rand, &autn).unwrap();
    /// assert_eq!(response.sqn().get(), 0xff9b_b4d0_b607);
    /// assert!(response.amf().separation_bit());
    ///
    /// // An AUTN of another network is refused
    /// let forged = Autn::new(&[0; 16]);
    /// assert!(matches!(usim.check_autn(&rand, &forged), Err(SecurityError::MacFailure)));
    /// ```
    pub fn check_autn(&self, rand: &Rand, autn: &Autn) -> Result<UsimResponse, SecurityError> {
        self.run(rand, |temp| response(temp, rand, autn))
    }

    /// Returns the AUTS that asks the home network to re-synchronise.
    ///
    /// `rand` is that of the refused challenge. `sqn_ms` is the highest SQN
    /// that the USIM has accepted.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_security::milenage::{K, Milenage, Opc, Sqn};
    /// use oxirush_security::Rand;
    ///
    /// let subscriber = Milenage::new(&K::new(&[0x46; 16]), &Opc::new(&[0xcd; 16]));
    /// let rand = Rand::new(&[0x23; 16]);
    ///
    /// // The USIM is at SQN 64, and the home network reads it back
    /// let auts = subscriber.auts(&rand, &Sqn::try_from(64).unwrap());
    /// assert_eq!(format!("{auts:?}"), "Auts(5ef40417ef4cb9ac9e76640b820d)");
    /// assert_eq!(subscriber.verify_auts(&rand, &auts).unwrap().get(), 64);
    /// ```
    pub fn auts(&self, rand: &Rand, sqn_ms: &Sqn) -> Auts {
        self.run(rand, |temp| auts(temp, sqn_ms))
    }

    /// Checks an AUTS and returns the highest SQN of the USIM, in the home
    /// network.
    ///
    /// `rand` is that of the challenge that the USIM refused.
    ///
    /// # Errors
    ///
    /// [`MacFailure`](SecurityError::MacFailure) if the MAC is wrong. Then keep
    /// the SQN of the subscriber as it is.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_security::milenage::{Auts, K, Milenage, Opc};
    /// use oxirush_security::{Rand, SecurityError};
    ///
    /// // The AUTS of the example of `auts`, then the same with one bit changed
    /// let subscriber = Milenage::new(&K::new(&[0x46; 16]), &Opc::new(&[0xcd; 16]));
    /// let rand = Rand::new(&[0x23; 16]);
    /// let mut auts = *Auts::from_slice(&hex::decode("5ef40417ef4cb9ac9e76640b820d").unwrap())
    ///     .unwrap()
    ///     .as_octets();
    /// assert_eq!(subscriber.verify_auts(&rand, &Auts::new(&auts)).unwrap().get(), 64);
    /// auts[13] ^= 1;
    /// let refused = subscriber.verify_auts(&rand, &Auts::new(&auts));
    /// assert!(matches!(refused, Err(SecurityError::MacFailure)));
    /// ```
    pub fn verify_auts(&self, rand: &Rand, auts: &Auts) -> Result<Sqn, SecurityError> {
        self.run(rand, |temp| sqn_ms_of(temp, auts))
    }

    /// Checks a challenge and returns the answer of a UE.
    ///
    /// It checks the MAC, then the separation bit, then the SQN.
    ///
    /// `sqn_ms` is the highest SQN that the USIM has accepted. A SQN is fresh
    /// if it is above `sqn_ms`, however far. After
    /// [`Accepted`](ChallengeAnswer::Accepted), keep the new SQN.
    ///
    /// A USIM can also keep an array of SQNs (TS 33.102 Annex C). For that or
    /// for another rule, use [`check_autn`](Self::check_autn).
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_security::milenage::{Amf, ChallengeAnswer, K, Milenage, Opc, Sqn};
    /// use oxirush_security::Rand;
    ///
    /// let subscriber = Milenage::new(&K::new(&[0x46; 16]), &Opc::new(&[0xcd; 16]));
    /// let rand = Rand::new(&[0x23; 16]);
    /// let (sqn, amf) = (Sqn::try_from(0x41).unwrap(), Amf::new(&[0x80, 0x00]));
    /// let vector = subscriber.authentication_vector(&rand, &sqn, &amf);
    ///
    /// // A USIM at SQN 0x40 accepts the vector of SQN 0x41
    /// let sqn_ms = Sqn::try_from(0x40).unwrap();
    /// let answer = subscriber.answer_challenge(&rand, vector.autn(), &sqn_ms);
    /// assert!(matches!(&answer, ChallengeAnswer::Accepted(response) if response.sqn() == &sqn));
    ///
    /// // A USIM that took SQN 0x41 asks for a re-synchronisation
    /// match subscriber.answer_challenge(&rand, vector.autn(), &sqn) {
    ///     ChallengeAnswer::SynchFailure { auts, .. } => {
    ///         assert_eq!(subscriber.verify_auts(&rand, &auts).unwrap(), sqn);
    ///     }
    ///     other => panic!("{other:?}"),
    /// }
    /// ```
    pub fn answer_challenge(&self, rand: &Rand, autn: &Autn, sqn_ms: &Sqn) -> ChallengeAnswer {
        // All of it in one `run`, which clears the response that it moves.
        self.run(rand, |temp| {
            let Ok(response) = response(temp, rand, autn) else {
                return ChallengeAnswer::MacFailure;
            };
            if !response.amf().separation_bit() {
                return ChallengeAnswer::NotSeparated;
            }
            if response.sqn().get() <= sqn_ms.get() {
                return ChallengeAnswer::SynchFailure {
                    sqn: response.sqn().clone(),
                    auts: auts(temp, sqn_ms),
                };
            }
            ChallengeAnswer::Accepted(response)
        })
    }
}

pub(crate) fn vector(temp: &Temp<'_>, rand: &Rand, sqn: &Sqn, amf: &Amf) -> AuthenticationVector {
    let input_1 = temp.input_1(sqn.as_octets(), amf.as_octets());
    let out = temp.outputs([input_1, temp.input(2), temp.input(3), temp.input(4)]);
    vector_of(rand, sqn, amf, out[0], [out[1], out[2], out[3]])
}

pub(crate) fn vector_of(
    rand: &Rand,
    sqn: &Sqn,
    amf: &Amf,
    out1: u128,
    [out2, out3, out4]: [u128; 3],
) -> AuthenticationVector {
    let mut autn = [0u8; 16];
    autn[..6].copy_from_slice(&xor_48(sqn.as_octets(), out2));
    autn[6..8].copy_from_slice(amf.as_octets());
    autn[8..].copy_from_slice(&high_64(out1));
    AuthenticationVector {
        rand: rand.clone(),
        xres: Xres::new(&low_64(out2)),
        ck: Ck::new(&out3.to_be_bytes()),
        ik: Ik::new(&out4.to_be_bytes()),
        autn: Autn::new(&autn),
    }
}

// OUT2 to OUT4 side by side, then OUT1 of the SQN that AK gives.
pub(crate) fn response(
    temp: &Temp<'_>,
    rand: &Rand,
    autn: &Autn,
) -> Result<UsimResponse, SecurityError> {
    let out = temp.outputs([temp.input(2), temp.input(3), temp.input(4)]);
    let (sqn, amf) = sqn_and_amf_of(autn, out[0]);
    let out1 = temp.outputs([temp.input_1(&sqn, &amf)]);
    response_of(rand, autn, out1[0], *out)
}

// The input of OUT1 in the USIM. AK is in OUT2.
pub(crate) fn sqn_and_amf_of(autn: &Autn, out2: u128) -> ([u8; 6], [u8; 2]) {
    let amf = [autn.as_octets()[6], autn.as_octets()[7]];
    (xor_48(autn.sqn_xor_ak(), out2), amf)
}

pub(crate) fn response_of(
    rand: &Rand,
    autn: &Autn,
    out1: u128,
    [out2, out3, out4]: [u128; 3],
) -> Result<UsimResponse, SecurityError> {
    if !bool::from(high_64(out1)[..].ct_eq(&autn.as_octets()[8..])) {
        return Err(SecurityError::MacFailure);
    }
    let (sqn, amf) = sqn_and_amf_of(autn, out2);
    Ok(UsimResponse {
        rand: rand.clone(),
        sqn: Sqn::new(&sqn),
        amf: Amf::new(&amf),
        res: Res::new(&low_64(out2)),
        ck: Ck::new(&out3.to_be_bytes()),
        ik: Ik::new(&out4.to_be_bytes()),
    })
}

pub(crate) fn auts(temp: &Temp<'_>, sqn_ms: &Sqn) -> Auts {
    let out = temp.outputs([temp.input_1(sqn_ms.as_octets(), &AUTS_AMF), temp.input(5)]);
    let mut auts = [0u8; 14];
    auts[..6].copy_from_slice(&xor_48(sqn_ms.as_octets(), out[1]));
    auts[6..].copy_from_slice(&low_64(out[0]));
    Auts::new(&auts)
}

// OUT5, then OUT1 of the SQN that AK\* gives.
pub(crate) fn sqn_ms_of(temp: &Temp<'_>, auts: &Auts) -> Result<Sqn, SecurityError> {
    let out5 = temp.outputs([temp.input(5)]);
    let (concealed, mac_s) = auts.as_octets().split_at(6);
    let concealed: &[u8; 6] = concealed.try_into().expect("six octets");
    let sqn_ms = xor_48(concealed, out5[0]);
    let out1 = temp.outputs([temp.input_1(&sqn_ms, &AUTS_AMF)]);
    if !bool::from(low_64(out1[0])[..].ct_eq(mac_s)) {
        return Err(SecurityError::MacFailure);
    }
    Ok(Sqn::new(&sqn_ms))
}
