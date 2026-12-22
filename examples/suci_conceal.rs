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

//! Conceals a SUPI and reads it back, with the null scheme, Profile A and
//! Profile B.

use oxirush_security::identity::{NaiSuci, Plmn, RoutingIndicator, Suci, Supi};
use oxirush_security::nas_5gs::{
    HomeNetworkPrivateKey, Protection, SuciError, conceal_imsi, conceal_nai, deconceal,
};

fn main() -> Result<(), SuciError> {
    println!("=== SUCI concealment (TS 33.501 Annex C) ===\n");
    let plmn = Plmn::new("208", "93").expect("an MCC and an MNC");
    let msin = "0000000001";
    println!("IMSI: {} {} {msin}", plmn.mcc(), plmn.mnc());
    // For a USIM without a routing indicator.
    let routing = RoutingIndicator::default();

    // The null scheme conceals nothing.
    let suci = conceal_imsi(plmn, msin, routing, Protection::Null)?;
    println!("\n--- Null scheme ---\n{suci}");
    println!("mobile identity: {}", hex::encode(suci.to_nas_octets()?));
    println!("(the MSIN is in clear)");

    // Profile A, for an IMSI in a NAS message.
    println!("\n--- Profile A (X25519 ECIES) ---");

    // The home network keeps the private key. The UEs have the public key and
    // its identifier.
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("the system random number generator");
    let private_a = HomeNetworkPrivateKey::profile_a(&seed);
    let public_a = private_a.public_key();
    println!(
        "home network public key: {}",
        hex::encode(public_a.to_octets())
    );

    // UE: conceal the IMSI.
    let protection = Protection::Ecies {
        key_id: 1,
        key: &public_a,
    };
    let suci = conceal_imsi(plmn, msin, routing, protection)?;
    if let Suci::Imsi(concealed) = &suci {
        // The ephemeral public key, the ciphered MSIN and the MAC tag.
        let output = concealed.concealed_output().unwrap_or_default();
        println!("scheme output: {}", hex::encode(output));
    }
    let identity = suci.to_nas_octets()?;

    // Home network: read the SUCI and get the SUPI back. The second value lists
    // what was wrong and accepted, such as a spare bit that is set.
    let (received, _) = Suci::from_nas_octets_tolerant(&identity)?;
    println!(
        "received: {:?}, key {}, routing indicator {}",
        received.protection_scheme(),
        received.home_network_public_key_identifier(),
        received.routing_indicator(),
    );
    let supi = deconceal(&received, Some(&private_a))?;
    println!("SUPI: {supi}");
    assert_eq!(supi.identity(), "208930000000001");

    // Profile B, for a username and a realm.
    println!("\n--- Profile B (secp256r1 ECIES), NAI format ---");
    getrandom::fill(&mut seed).expect("the system random number generator");
    let private_b = HomeNetworkPrivateKey::profile_b(&seed)?;
    let public_b = private_b.public_key();

    // UE: only the username is concealed.
    let supi = Supi::network_specific("sensor-17@example.net").expect("a NAI");
    let protection = Protection::Ecies {
        key_id: 2,
        key: &public_b,
    };
    let nai = conceal_nai(&supi, routing, protection)?
        .to_nai()?
        .to_string();
    println!("{nai}");

    // Home network: a key of the other profile is refused.
    let received = Suci::Nai(nai.parse::<NaiSuci>()?);
    println!(
        "with the key of Profile A: {:?}",
        deconceal(&received, Some(&private_a))
    );
    let recovered = deconceal(&received, Some(&private_b))?;
    println!("SUPI: {recovered}");
    assert_eq!(recovered, supi);

    Ok(())
}
