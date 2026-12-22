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

//! The keys of EPS, each with its own type.

use crate::common::keys::{algorithm_keys, key};
use crate::common::wipe;
use crate::nas_5gs::{KGnb, KSn};

key! {
    /// KASME, the key of the MME.
    KAsme, 32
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
    /// KeNB, the key of an eNB. S-KeNB has this type too.
    KEnb, 32
}
key! {
    /// NH, the Next Hop key of a handover.
    Nh, 32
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
    /// CK', the ciphering key for UTRAN or GERAN.
    CkPrime, 16
}
key! {
    /// IK', the integrity key for UTRAN or GERAN.
    IkPrime, 16
}
key! {
    /// CKSRVCC, the ciphering key of SRVCC.
    CkSrvcc, 16
}
key! {
    /// IKSRVCC, the integrity key of SRVCC.
    IkSrvcc, 16
}
key! {
    /// The NAS token of a move to UTRAN or GERAN.
    NasToken, 32
}
key! {
    /// LWIP-PSK, the key of LTE/WLAN integration with IPsec.
    LwipPsk, 32
}
key! {
    /// S-KWT, the key of LTE/WLAN aggregation.
    SKwt, 32
}
key! {
    /// K_n, a subscriber key of an IOPS network.
    Kn, 32
}

algorithm_keys!(IntegrityKey: KNasInt, KRrcInt, KUpInt);
algorithm_keys!(CipheringKey: KNasEnc, KRrcEnc, KUpEnc);

// An ng-eNB derives its RRC and user plane keys as an eNB does.
impl From<&KGnb> for KEnb {
    fn from(key: &KGnb) -> Self {
        wipe::words(|| Self::new(key.as_octets()))
    }
}

impl From<&KSn> for KEnb {
    fn from(key: &KSn) -> Self {
        wipe::words(|| Self::new(key.as_octets()))
    }
}

impl NasToken {
    /// Returns the two octets that a message carries.
    pub fn transmitted(&self) -> [u8; 2] {
        let [.., high, low] = *self.as_octets();
        [high, low]
    }
}

/// A key from which a handover derives the next one: [`KEnb`] or [`Nh`].
pub trait AccessKey: crate::common::keys::sealed::Key256 {}

macro_rules! access_keys {
    ($($name:ident),+) => {$(
        impl crate::common::keys::sealed::Key256 for $name {
            fn key_octets(&self) -> &[u8; 32] {
                self.as_octets()
            }
        }

        impl AccessKey for $name {}
    )+};
}
access_keys!(KEnb, Nh);
