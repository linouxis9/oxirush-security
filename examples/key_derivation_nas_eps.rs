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

//! Derives the keys of 4G: CK and IK, KASME, then the NAS keys, KeNB and NH.

use oxirush_security::identity::Algorithm;
use oxirush_security::identity::Plmn;
use oxirush_security::nas_eps::{
    derive_kasme, derive_kenb, derive_knas_enc, derive_knas_int, derive_nh,
};
use oxirush_security::{Autn, Ck, Ik, NasCount, SecurityError};

fn main() -> Result<(), SecurityError> {
    // Example values. A real CK, IK and AUTN come from EPS AKA.
    let ck = Ck::new(&[0x11; 16]);
    let ik = Ik::new(&[0x22; 16]);
    let autn = Autn::new(&[0; 16]);
    let serving_network = Plmn::new("208", "93")?;

    // CK, IK -> KASME.
    let k_asme = derive_kasme(&ck, &ik, serving_network, &autn);
    println!("KASME: {}", hex::encode(k_asme.as_octets()));

    // KASME -> KNASint.
    let k_nas_int = derive_knas_int(&k_asme, Algorithm::Aes);
    println!("KNASint (EIA2): {}", hex::encode(k_nas_int.as_octets()));

    // KASME -> KNASenc.
    let k_nas_enc = derive_knas_enc(&k_asme, Algorithm::Aes);
    println!("KNASenc (EEA2): {}", hex::encode(k_nas_enc.as_octets()));

    // KASME -> KeNB.
    let k_enb = derive_kenb(&k_asme, NasCount::ZERO);
    println!("KeNB: {}", hex::encode(k_enb.as_octets()));

    // KeNB -> NH, for a handover.
    let nh = derive_nh(&k_asme, &k_enb);
    println!("NH (NCC=1): {}", hex::encode(nh.as_octets()));

    Ok(())
}
