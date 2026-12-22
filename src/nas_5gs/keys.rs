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

//! The keys of 5GS and the values of 5G AKA, each with its own type.

use crate::common::keys::{algorithm_keys, key};

key! {
    /// KAUSF, the key that the home network keeps for a UE.
    KAusf, 32
}
key! {
    /// KSEAF, the anchor key of a serving network.
    KSeaf, 32
}
key! {
    /// KAMF, the key of the AMF.
    KAmf, 32
}
key! {
    /// KNASint, the NAS integrity key.
    KNasInt, 16
}
key! {
    /// KNASenc, the NAS ciphering key.
    KNasEnc, 16
}
key! {
    /// KgNB or Kng-eNB, the key of a RAN node.
    ///
    /// Convert a Kng-eNB into a [`nas_eps::KEnb`](crate::nas_eps::KEnb) for the
    /// RRC and user plane keys: see [`derive_krrc_enc`](super::derive_krrc_enc).
    KGnb, 32
}
key! {
    /// NH, the Next Hop key of a handover.
    Nh, 32
}
key! {
    /// KN3IWF, KWAGF, KTNGF or KTWIF, the key of a non-3GPP access.
    KN3iwf, 32
}
key! {
    /// KSN, the key of a secondary node.
    KSn, 32
}
key! {
    /// KRRCint, the RRC integrity key.
    KRrcInt, 16
}
key! {
    /// KRRCenc, the RRC ciphering key.
    KRrcEnc, 16
}
key! {
    /// KUPint, the user plane integrity key.
    KUpInt, 16
}
key! {
    /// KUPenc, the user plane ciphering key.
    KUpEnc, 16
}
key! {
    /// KTIPSec, KTNAP or KFT, as [`TnapKeyUsage`](super::TnapKeyUsage) says.
    KTnap, 32
}
key! {
    /// KIAB, the key between an IAB node and its donor.
    KIab, 32
}
key! {
    /// RES\*, the response of the UE in 5G AKA.
    ResStar, 16
}
key! {
    /// XRES\*, the response that the home network expects.
    XresStar, 16
}
key! {
    /// HRES\*, which the SEAF computes from the RES\* of the UE.
    HresStar, 16
}
key! {
    /// HXRES\*, which the AUSF computes from XRES\* and sends to the SEAF.
    HxresStar, 16
}

algorithm_keys!(IntegrityKey: KNasInt, KRrcInt, KUpInt);
algorithm_keys!(CipheringKey: KNasEnc, KRrcEnc, KUpEnc);

impl XresStar {
    /// Returns `true` if `res_star` is the expected response.
    ///
    /// The comparison takes constant time.
    pub fn accepts(&self, res_star: &ResStar) -> bool {
        crate::common::ct::constant_time_eq(self.as_octets(), res_star.as_octets())
    }
}

impl HxresStar {
    /// Returns `true` if `hres_star` is the expected value.
    ///
    /// The comparison takes constant time.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_security::Rand;
    /// use oxirush_security::nas_5gs::{ResStar, XresStar, compute_hres_star, compute_hxres_star};
    ///
    /// // The AUSF gives the SEAF the RAND and HXRES*, from the XRES* of the vector
    /// let rand = Rand::new(&[0x23; 16]);
    /// let hxres_star = compute_hxres_star(&rand, &XresStar::new(&[0x5c; 16]));
    ///
    /// // The SEAF computes HRES* from the RES* of the UE, and compares
    /// let hres_star = compute_hres_star(&rand, &ResStar::new(&[0x5c; 16]));
    /// assert!(hxres_star.accepts(&hres_star));
    /// let wrong = compute_hres_star(&rand, &ResStar::new(&[0x5d; 16]));
    /// assert!(!hxres_star.accepts(&wrong));
    /// ```
    pub fn accepts(&self, hres_star: &HresStar) -> bool {
        crate::common::ct::constant_time_eq(self.as_octets(), hres_star.as_octets())
    }
}

/// A key from which a handover derives the next one: [`KGnb`] or [`Nh`].
pub trait AccessKey: crate::common::keys::sealed::Key256 {}

macro_rules! access_keys {
    ($($name:ident),+) => {$(
        impl crate::common::keys::sealed::Key256 for $name {
            fn key_octets(&self) -> &[u8; 32] {
                self.as_octets()
            }
        }
    )+};
}
access_keys!(KGnb, Nh, KSn);

impl AccessKey for KGnb {}
impl AccessKey for Nh {}

/// A key from which the RRC and user plane keys are derived: [`KGnb`] or
/// [`KSn`].
pub trait NodeKey: crate::common::keys::sealed::Key256 {}

impl NodeKey for KGnb {}
impl NodeKey for KSn {}
