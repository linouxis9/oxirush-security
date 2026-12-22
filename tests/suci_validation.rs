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

//! The SUCI through the public API, as a SIDF and a UE use it.

use oxirush_security::identity::{
    NaiSuci, Plmn, ProtectionScheme, RoutingIndicator, Suci, Supi, SupiType,
};
use oxirush_security::nas_5gs::{
    HomeNetworkPrivateKey, HomeNetworkPublicKey, KSeaf, Protection, SuciError, conceal_imsi,
    conceal_nai, deconceal, derive_kamf,
};

/// The SUCI of a mobile identity, as a SIDF reads it: with the tolerant readers of
/// oxirush-utils.
fn read(octets: &[u8]) -> Result<Suci, SuciError> {
    Ok(Suci::from_nas_octets_tolerant(octets)?.0)
}

/// A SUCI in the NAI format.
fn from_nai(text: &str) -> Result<Suci, SuciError> {
    Ok(Suci::Nai(text.parse::<NaiSuci>()?))
}

/// The de-concealment of a SUCI as a method, for the chains of these tests.
trait Deconceal {
    fn deconceal(&self, key: Option<&HomeNetworkPrivateKey>) -> Result<Supi, SuciError>;
}

impl Deconceal for Suci {
    fn deconceal(&self, key: Option<&HomeNetworkPrivateKey>) -> Result<Supi, SuciError> {
        deconceal(self, key)
    }
}

// Home network keys of TS 33.501 Annex C.4.
const PROFILE_A_PRIVATE: &str = "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d";
const PROFILE_A_PUBLIC: &str = "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650";
const PROFILE_B_PRIVATE: &str = "F1AB1074477EBCC7F554EA1C5FC368B1616730155E0041AC447D6301975FECDA";
const PROFILE_B_PUBLIC_X: &str = "72DA71976234CE833A6907425867B82E074D44EF907DFB4B3E21C1C2256EBCD1";
const PROFILE_B_PUBLIC_Y: &str = "5A7DED52FCBB097A4ED250E036C7B9C8C7004C4EEDC4F068CD7BF8D3F900E3B4";

fn octets<const N: usize>(hexadecimal: &str) -> [u8; N] {
    hex::decode(hexadecimal).unwrap().try_into().unwrap()
}

fn private_a() -> HomeNetworkPrivateKey {
    HomeNetworkPrivateKey::profile_a(&octets(PROFILE_A_PRIVATE))
}

fn private_b() -> HomeNetworkPrivateKey {
    HomeNetworkPrivateKey::profile_b(&octets(PROFILE_B_PRIVATE)).unwrap()
}

/// The mobile identity of a SUCI of an IMSI of 274 012 with the routing
/// indicator 0, as TS 33.501 Annex C.4 has it.
fn identity(scheme: u8, key_id: u8, scheme_output: &[u8]) -> Vec<u8> {
    let mut identity = vec![0x01, 0x72, 0x24, 0x10, 0xf0, 0xff, scheme, key_id];
    identity.extend_from_slice(scheme_output);
    identity
}

/// The scheme output of Annex C.4.3.1: Profile A, MSIN 001002086.
fn annex_c4_profile_a() -> Vec<u8> {
    hex::decode(concat!(
        "b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457d",
        "cb02352410",
        "cddd9e730ef3fa87",
    ))
    .unwrap()
}

/// A SIDF reads the parts of the SUCI, chooses the private key that the
/// scheme and the key identifier name, and gives the SUPI to the
/// derivation of KAMF.
///
/// KSEAF and KAMF are those that Open5GS and Python's `hmac` give for the
/// IMSI of Annex C.4, computed apart from this crate.
/// The SUPI goes from the de-concealment to the derivation as it is: the
/// `imsi-` of its text is not part of what is hashed (TS 33.501
/// Annex A.7.0).
#[test]
fn a_sidf_chooses_its_key_and_the_supi_gives_kamf() {
    let keys = [
        (ProtectionScheme::PROFILE_A, 27, private_a()),
        (ProtectionScheme::PROFILE_B, 27, private_b()),
        (
            ProtectionScheme::PROFILE_A,
            28,
            HomeNetworkPrivateKey::profile_a(&[0x42; 32]),
        ),
    ];
    let suci = read(&identity(1, 27, &annex_c4_profile_a())).unwrap();
    assert_eq!(suci.supi_type(), SupiType::Imsi);
    let Suci::Imsi(imsi) = &suci else {
        panic!("the SUCI of an IMSI");
    };
    assert_eq!(imsi.plmn(), Plmn::new("274", "012").unwrap());
    assert_eq!(suci.routing_indicator().as_str(), "0");
    assert_eq!(suci.protection_scheme(), ProtectionScheme::PROFILE_A);
    assert_eq!(suci.home_network_public_key_identifier(), 27);
    // The ephemeral public key, the ciphertext and the MAC tag
    let output = imsi.concealed_output().unwrap();
    let (ephemeral_public_key, rest) = output.split_at(32);
    let (ciphertext, mac_tag) = rest.split_at(rest.len() - 8);
    assert_eq!(ephemeral_public_key.len(), 32);
    assert_eq!(hex::encode(ciphertext), "cb02352410");
    assert_eq!(hex::encode(mac_tag), "cddd9e730ef3fa87");
    assert_eq!(
        suci.to_string(),
        format!(
            "suci-0-274-012-0-1-27-{}",
            hex::encode(annex_c4_profile_a())
        )
    );

    let key = keys
        .iter()
        .find(|(scheme, key_id, _)| {
            (*scheme, *key_id)
                == (
                    suci.protection_scheme(),
                    suci.home_network_public_key_identifier(),
                )
        })
        .map(|(_, _, key)| key);
    let supi = suci.deconceal(key).unwrap();
    assert_eq!(supi.to_string(), "imsi-274012001002086");
    assert_eq!(supi.identity(), "274012001002086");

    let kseaf = KSeaf::new(&octets(
        "e51039fe94eee5044488cde4ffd610ece389153baf7f6736ef41d998df11a149",
    ));
    let kamf = derive_kamf(&kseaf, supi.identity(), &[0x00, 0x00]).unwrap();
    assert_eq!(
        hex::encode(kamf.as_octets()),
        "1df794e8213a60c9a9c80e4eb0d6132f86275620f455b323832d859dda7d7dfb"
    );
}

/// A tag that was changed, no key, a SUCI that was cut and a scheme that
/// is not known gave the same `None` in 0.2.0. Each has its error.
#[test]
fn each_failure_of_a_sidf_has_its_error() {
    let nas = identity(1, 27, &annex_c4_profile_a());
    let suci = read(&nas).unwrap();

    let mut tampered = nas.clone();
    *tampered.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        read(&tampered).unwrap().deconceal(Some(&private_a())),
        Err(SuciError::MacMismatch)
    );
    assert_eq!(suci.deconceal(None), Err(SuciError::MissingKey));
    assert_eq!(
        suci.deconceal(Some(&private_b())),
        Err(SuciError::WrongKeyType {
            suci: ProtectionScheme::PROFILE_A,
            key: ProtectionScheme::PROFILE_B,
        })
    );
    // Fewer octets than a SUCI has, and a scheme output shorter than its profile:
    // that SUCI is read, as a receiver passes it on, and not de-concealed
    for length in [0, 1, 7, 8] {
        assert_eq!(
            read(&nas[..length]),
            Err(SuciError::Truncated),
            "{length} octets"
        );
    }
    for length in [20, nas.len() - 5] {
        assert_eq!(
            read(&nas[..length]).unwrap().deconceal(Some(&private_a())),
            Err(SuciError::Truncated),
            "{length} octets"
        );
    }
    let mut unknown = nas.clone();
    unknown[6] = 3;
    assert_eq!(read(&unknown), Err(SuciError::UnknownScheme(3)));
    // A SUCI of a scheme of the operator is read, for the SIDF that
    // knows the scheme
    let mut proprietary = nas.clone();
    proprietary[6] = 13;
    assert_eq!(
        read(&proprietary).unwrap().deconceal(Some(&private_a())),
        Err(SuciError::ProprietaryScheme(13))
    );
}

/// TS 33.514 v19.1.0 §4.2.1.3 requires rejection even when the
/// uncompressed point is curve-valid and the ciphertext MAC is correct.
#[test]
fn profile_b_rejects_uncompressed_ephemeral_public_key() {
    let uncompressed = hex::decode(concat!(
        "049AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D1",
        "D1F44EA1C87AA7478B954537BDE79951E748A43294A4F4CF86EAFF1789C9C81F",
        "46A33FC2716AC7DAE96AA30A4D",
    ))
    .unwrap();
    let suci = read(&identity(2, 2, &uncompressed)).unwrap();
    assert_eq!(
        suci.deconceal(Some(&private_b())),
        Err(SuciError::MalformedPoint)
    );

    // The same authenticated output with its standardized compressed point
    // is accepted.
    let compressed = hex::decode(concat!(
        "039AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D1",
        "46A33FC2716AC7DAE96AA30A4D",
    ))
    .unwrap();
    let suci = read(&identity(2, 2, &compressed)).unwrap();
    assert_eq!(
        suci.deconceal(Some(&private_b())).unwrap().to_string(),
        "imsi-274012001002086"
    );
}

/// The points of order 1 and of order 2... of Curve25519 whose shared
/// secret does not depend on the private key: zero and one.
#[test]
fn profile_a_rejects_non_contributory_public_keys() {
    let plmn = Plmn::new("274", "012").unwrap();
    for first_octet in [0, 1] {
        let mut point = [0; 32];
        point[0] = first_octet;
        let key = HomeNetworkPublicKey::profile_a(&point);
        let protection = Protection::Ecies {
            key_id: 1,
            key: &key,
        };
        assert_eq!(
            conceal_imsi(plmn, "001002086", RoutingIndicator::default(), protection),
            Err(SuciError::InvalidKey)
        );
        let mut output = point.to_vec();
        output.extend_from_slice(&[0; 9]);
        assert_eq!(
            read(&identity(1, 1, &output))
                .unwrap()
                .deconceal(Some(&HomeNetworkPrivateKey::profile_a(&[0x55; 32]))),
            Err(SuciError::MalformedPoint)
        );
    }
}

/// TS 33.501 Annex C.4.4 gives the home network public key of Profile B as a
/// compressed and as an uncompressed point. SEC1 has other encodings, which
/// are not keys of the profile.
#[test]
fn profile_b_takes_a_compressed_or_an_uncompressed_home_network_key_only() {
    let plmn = Plmn::new("274", "012").unwrap();
    let (x, y) = (PROFILE_B_PUBLIC_X, PROFILE_B_PUBLIC_Y);
    for accepted in [format!("02{x}"), format!("04{x}{y}")] {
        let key = HomeNetworkPublicKey::profile_b(&hex::decode(&accepted).unwrap()).unwrap();
        assert_eq!(key, private_b().public_key(), "{accepted}");
        assert_eq!(key.scheme(), ProtectionScheme::PROFILE_B);
        let protection = Protection::Ecies {
            key_id: 2,
            key: &key,
        };
        let suci =
            conceal_imsi(plmn, "001002086", RoutingIndicator::default(), protection).unwrap();
        assert_eq!(
            suci.deconceal(Some(&private_b())).unwrap().identity(),
            "274012001002086",
            "{accepted}"
        );
    }
    for refused in [
        // The x-only encoding, which leaves the choice of Y to the reader.
        format!("05{x}"),
        // The point at infinity.
        "00".to_owned(),
        // x and y without a tag, and the key of Profile A.
        format!("{x}{y}"),
        PROFILE_A_PUBLIC.to_owned(),
        // No key.
        String::new(),
    ] {
        assert_eq!(
            HomeNetworkPublicKey::profile_b(&hex::decode(&refused).unwrap()),
            Err(SuciError::InvalidKey),
            "{refused}"
        );
    }
    // A tag that does not go with the length.
    for (refused, expected, got) in [(format!("04{x}"), 65, 33), (format!("02{x}{y}"), 33, 65)] {
        assert_eq!(
            HomeNetworkPublicKey::profile_b(&hex::decode(&refused).unwrap()),
            Err(SuciError::InvalidKeyLength { expected, got }),
            "{refused}"
        );
    }
}

/// De-concealment refuses a scheme output without ciphertext, and
/// concealment an identity without a digit.
#[test]
fn ecies_profiles_refuse_an_empty_identity_and_its_output() {
    let plmn = Plmn::new("274", "012").unwrap();
    let public_a = HomeNetworkPublicKey::profile_a(&octets(PROFILE_A_PUBLIC));
    let public_b = private_b().public_key();
    for (public, private, scheme, key_len) in [
        (&public_a, private_a(), 1, 32),
        (&public_b, private_b(), 2, 33),
    ] {
        let protection = Protection::Ecies {
            key_id: 1,
            key: public,
        };
        let error = conceal_imsi(plmn, "", RoutingIndicator::default(), protection).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid msin: expected 1 to 9 digits, found 0"
        );
        // The ephemeral key and the MAC tag of a real output, with its one
        // octet of ciphertext taken out.
        let suci = conceal_imsi(plmn, "1", RoutingIndicator::default(), protection).unwrap();
        assert_eq!(
            suci.deconceal(Some(&private)).unwrap().identity(),
            "2740121"
        );
        let mut nas = suci.to_nas_octets().unwrap();
        assert_eq!(nas[6], scheme);
        nas.remove(8 + key_len);
        assert_eq!(
            read(&nas).unwrap().deconceal(Some(&private)),
            Err(SuciError::Truncated)
        );
    }
}

/// A SUCI in the NAI format of each SUPI type (TS 23.003 §28.7.3): the SUPI of the
/// null scheme, and the mobile identity, which an IMSI has not from its realm.
#[test]
fn a_suci_in_the_nai_format_gives_its_supi_and_its_mobile_identity() {
    let imsi = "type0.rid678.schid0.userid0123456789@5gc.mnc093.mcc208.3gppnetwork.org";
    let imsi = from_nai(imsi).unwrap();
    assert_eq!(imsi.to_nas_octets().unwrap_err().member, "supi-type");
    assert_eq!(imsi.deconceal(None), Err(SuciError::MncLengthUnknown));
    for (nai, supi) in [
        (
            "type1.rid678.schid0.useriduser17@example.com",
            "nai-user17@example.com",
        ),
        (
            "type2.rid0.schid0.useridQUJDRA==@operator.com",
            "gli-QUJDRA==@operator.com",
        ),
        (
            "type3.rid0.schid0.useriduser17@operator.com",
            "gci-user17@operator.com",
        ),
    ] {
        let suci = from_nai(nai).unwrap();
        assert_eq!(
            suci.deconceal(None),
            Ok(supi.parse::<Supi>().unwrap()),
            "{nai}"
        );
        // The mobile identity carries the NAI after the octet of its SUPI format
        let octets = suci.to_nas_octets().unwrap();
        assert_eq!(&octets[1..], nai.as_bytes(), "{nai}");
        assert_eq!(
            read(&octets).unwrap().to_nai().map(|nai| nai.to_string()),
            Ok(nai.to_string())
        );
    }
}

/// What is wrong in a SUCI that oxirush-utils refuses is said as a `SuciError`.
#[test]
fn a_suci_that_is_not_one_says_what_is_wrong() {
    // Another mobile identity: a 5G-GUTI
    let guti = [
        0xf2, 0x02, 0xf8, 0x39, 0xca, 0xfe, 0x01, 0xde, 0xad, 0xbe, 0xef,
    ];
    assert_eq!(read(&guti).map(|_| ()), Err(SuciError::NotASuci));
    // What oxirush-utils refuses of a SUCI, which is no SUCI: a text that is not
    // its form, and a NAI of a SUPI format that a NAI has not
    use oxirush_utils::identity::ImsiSuci;
    let text = "suci".parse::<ImsiSuci>().unwrap_err();
    assert_eq!(SuciError::from(text), SuciError::NotASuci);
    let mut octets = vec![0x41];
    octets.extend_from_slice(b"type1.rid678.schid0.useriduser17@example.com");
    let format = NaiSuci::from_nas_octets(&octets).unwrap_err();
    assert_eq!(SuciError::from(format), SuciError::NotASuci);
    // A SUPI type of the NAI format that is not defined
    let undefined = "type5.rid0.schid0.useriduser@operator.com";
    assert_eq!(from_nai(undefined).map(|_| ()), Err(SuciError::SupiType(5)));
    // A GLI under the scheme of profile A, or of the operator: a GLI and a GCI have
    // the null scheme alone
    let key = "a".repeat(64);
    for concealed in [
        format!("type2.rid0.schid1.hnkey1.ecckey{key}.cip00.mac0011223344556677@operator.com"),
        "type2.rid0.schid12.hnkey1.out0011@operator.com".to_string(),
    ] {
        let refused = from_nai(&concealed).map(|_| ());
        assert_eq!(refused, Err(SuciError::NullSchemeRequired), "{concealed}");
    }
    // A GLI whose SUPI format says GCI (011 is a GLI, 010 a GCI)
    let mut octets = vec![0x21];
    octets.extend_from_slice(b"type2.rid0.schid0.useridQUJDRA==@operator.com");
    assert_eq!(read(&octets).map(|_| ()), Err(SuciError::SupiTypeMismatch));
}

/// The SUCI of a GLI or a GCI has the routing indicator 0 alone.
#[test]
fn a_gli_or_a_gci_is_concealed_with_the_routing_indicator_0() {
    for supi in ["gli-QUJDRA==@operator.com", "gci-user17@operator.com"] {
        let supi = supi.parse::<Supi>().unwrap();
        let routing = RoutingIndicator::new("12").unwrap();
        let refused = conceal_nai(&supi, routing, Protection::Null);
        assert_eq!(
            refused.map(|_| ()),
            Err(SuciError::RoutingIndicator),
            "{supi}"
        );
        let zero = RoutingIndicator::new("0").unwrap();
        assert!(conceal_nai(&supi, zero, Protection::Null).is_ok(), "{supi}");
    }
}

/// A GLI or a GCI under a scheme that conceals is refused for its scheme, before
/// its key identifier is looked at.
#[test]
fn a_gli_or_a_gci_is_concealed_with_the_null_scheme_alone() {
    let public = HomeNetworkPublicKey::profile_a(&octets(PROFILE_A_PUBLIC));
    let zero = RoutingIndicator::new("0").unwrap();
    for supi in ["gli-QUJDRA==@operator.com", "gci-user17@operator.com"] {
        let supi = supi.parse::<Supi>().unwrap();
        for key_id in [0, 1] {
            let protection = Protection::Ecies {
                key_id,
                key: &public,
            };
            assert_eq!(
                conceal_nai(&supi, zero, protection).map(|_| ()),
                Err(SuciError::NullSchemeRequired),
                "{supi}, key identifier {key_id}"
            );
        }
    }
}

/// The anonymous identifier of a NAI has no username, and so no SUCI that conceals
/// it: the identity is refused, before a key is drawn, and the null scheme writes it.
#[test]
fn an_anonymous_nai_is_concealed_with_the_null_scheme_alone() {
    let anonymous = "nai-@example.com".parse::<Supi>().unwrap();
    let public = HomeNetworkPublicKey::profile_a(&octets(PROFILE_A_PUBLIC));
    let protection = Protection::Ecies {
        key_id: 1,
        key: &public,
    };
    let routing = RoutingIndicator::default();
    let error = conceal_nai(&anonymous, routing, protection).unwrap_err();
    assert!(matches!(error, SuciError::Identity(_)));
    assert_eq!(
        error.to_string(),
        "invalid username: expected 1 to 253 octets, found 0"
    );
    assert!(conceal_nai(&anonymous, routing, Protection::Null).is_ok());

    // An IMSI has no realm
    let imsi = Supi::imsi("274012001002086").unwrap();
    let error = conceal_nai(&imsi, routing, protection).unwrap_err();
    assert!(matches!(error, SuciError::Identity(_)));
    assert!(
        error.to_string().starts_with("invalid nai: expected "),
        "{error}"
    );
}
