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

//! Derives the keys of 5G: CK and IK, KAUSF, KSEAF, KAMF, then the NAS keys and
//! KgNB.

use oxirush_security::identity::{Algorithm, Plmn, Supi};
use oxirush_security::nas_5gs::{
    derive_kamf, derive_kamf_prime_idle, derive_kausf, derive_kgnb, derive_knas_enc,
    derive_knas_int, derive_kseaf, derive_nh, serving_network_name,
};
use oxirush_security::{Autn, Ck, Ik, NasCount, SecurityError};

fn main() -> Result<(), SecurityError> {
    // Example values. A real CK, IK and AUTN come from 5G AKA.
    let ck = Ck::new(&[0x11; 16]);
    let ik = Ik::new(&[0x22; 16]);
    let mut autn = [0x33; 16];
    autn[6..].copy_from_slice(&[0x80, 0x00, 1, 2, 3, 4, 5, 6, 7, 8]);
    let autn = Autn::new(&autn);
    let sn_name = serving_network_name(Plmn::new("208", "93")?);
    let abba = [0x00, 0x00]; // 5G standalone

    // CK, IK -> KAUSF.
    let k_ausf = derive_kausf(&ck, &ik, sn_name.as_bytes(), &autn)?;
    println!("KAUSF: {}", hex::encode(k_ausf.as_octets()));

    // KAUSF -> KSEAF.
    let k_seaf = derive_kseaf(&k_ausf, sn_name.as_bytes())?;
    println!("KSEAF: {}", hex::encode(k_seaf.as_octets()));

    // KSEAF -> KAMF, with the digits of the IMSI.
    let supi = Supi::imsi("208930000000001")?;
    let k_amf = derive_kamf(&k_seaf, supi.identity(), &abba)?;
    println!("KAMF:  {}", hex::encode(k_amf.as_octets()));

    // KAMF -> KNASint.
    let k_nas_int = derive_knas_int(&k_amf, Algorithm::Aes);
    println!("KNASint (NIA2): {}", hex::encode(k_nas_int.as_octets()));

    // KAMF -> KNASenc.
    let k_nas_enc = derive_knas_enc(&k_amf, Algorithm::Aes);
    println!("KNASenc (NEA2): {}", hex::encode(k_nas_enc.as_octets()));

    // KAMF -> KAMF', for idle mobility.
    let uplink_nas_count = NasCount::ZERO;
    let k_amf_prime = derive_kamf_prime_idle(&k_amf, uplink_nas_count);
    println!("KAMF': {}", hex::encode(k_amf_prime.as_octets()));

    // KAMF -> KgNB.
    let k_gnb = derive_kgnb(&k_amf, uplink_nas_count);
    println!("K_gNB: {}", hex::encode(k_gnb.as_octets()));

    // KgNB -> NH, for a handover.
    let nh = derive_nh(&k_amf, &k_gnb);
    println!("NH (NCC=1): {}", hex::encode(nh.as_octets()));

    // The keys are wiped here.
    Ok(())
}
