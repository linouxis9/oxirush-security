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

//! 5GS: key derivation (TS 33.501), NAS protection, SUCI and identities.
//!
//! What 5GS shares with EPS is at the [crate root](crate). Keys that differ
//! between the two systems have different types here and in
//! [`nas_eps`](crate::nas_eps), so the compiler stops a mix-up.

mod kdf;
mod keys;
mod security;
#[cfg(feature = "suci")]
mod suci;

#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub use kdf::serving_network_name;
pub use kdf::{
    IabIpAddress, KamfMobilityDirection, TnapKeyUsage, compute_hres_star, compute_hxres_star,
    compute_res_star, compute_xres_star, derive_kamf, derive_kamf_prime,
    derive_kamf_prime_handover, derive_kamf_prime_idle, derive_kasme_srvcc, derive_kausf,
    derive_kgnb, derive_kiab, derive_kn3iwf, derive_knas_enc, derive_knas_int, derive_kng_ran_star,
    derive_kng_ran_star_ng_enb, derive_krrc_enc, derive_krrc_int, derive_kseaf, derive_ksn,
    derive_kup_enc, derive_kup_int, derive_mapped_kamf_handover, derive_mapped_kamf_idle,
    derive_mapped_kasme_handover, derive_mapped_kasme_idle, derive_nh, derive_sor_mac_ausf,
    derive_sor_mac_ue, derive_tnap_usage_key, derive_upu_mac_ausf, derive_upu_mac_ue,
};
pub use keys::{
    AccessKey, HresStar, HxresStar, KAmf, KAusf, KGnb, KIab, KN3iwf, KNasEnc, KNasInt, KRrcEnc,
    KRrcInt, KSeaf, KSn, KTnap, KUpEnc, KUpInt, Nh, NodeKey, ResStar, XresStar,
};
pub use security::{NasConnection, nas_cipher, nas_container_mac, nas_mac};
#[cfg(feature = "suci")]
#[cfg_attr(docsrs, doc(cfg(feature = "suci")))]
pub use suci::{
    EphemeralPrivateKey, HomeNetworkPrivateKey, HomeNetworkPublicKey, Protection, SharedSecret,
    SuciError, conceal_imsi, conceal_nai, deconceal,
};
