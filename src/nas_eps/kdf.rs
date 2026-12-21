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

//! The key derivations of TS 33.401 Annex A.

use super::keys::{
    AccessKey, CkPrime, CkSrvcc, IkPrime, IkSrvcc, KAsme, KEnb, KNasEnc, KNasInt, KRrcEnc, KRrcInt,
    KUpEnc, KUpInt, Kn, LwipPsk, NasToken, Nh, SKwt,
};
use crate::SecurityError;
use crate::common::input::{AccessKeyCount, NasCount};
use crate::common::kdf::{algorithm_key, checked_parameter, derive};
use crate::common::keys::{Autn, Ck, Ik};
use crate::common::sha256::hmac_sha256;
use crate::common::wipe;
use crate::nas_5gs::KGnb;
use oxirush_utils::identity::Algorithm;
use oxirush_utils::identity::Plmn;
use zeroize::Zeroizing;

// TS 33.401 Annex A.7.
const FC_ALGORITHM_KEY: u8 = 0x15;

fn ck_ik(ck: &Ck, ik: &Ik) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    key[..16].copy_from_slice(ck.as_octets());
    key[16..].copy_from_slice(ik.as_octets());
    key
}

// The most significant half first.
fn halves(full: Zeroizing<[u8; 32]>) -> ([u8; 16], [u8; 16]) {
    let (first, second) = full.split_at(16);
    (
        first.try_into().expect("sixteen octets"),
        second.try_into().expect("sixteen octets"),
    )
}

/// Derives KASME from CK and IK, in the home network and the UE (TS 33.401
/// Annex A.2).
///
/// `autn` is the AUTN of the authentication.
///
/// # Examples
///
/// ```
/// use oxirush_security::milenage::{Amf, K, Milenage, Opc, Sqn};
/// use oxirush_security::nas_eps::derive_kasme;
/// use oxirush_security::Rand;
/// use oxirush_security::identity::Plmn;
///
/// // The vector of the subscriber of TS 35.208 test set 1, in the network 208-93
/// # let octets = |s: &str| hex::decode(s).unwrap();
/// # let k = K::from_slice(&octets("465b5ce8b199b49faa5f0a2ee238a6bc")).unwrap();
/// # let opc = Opc::from_slice(&octets("cd63cb71954a9f4e48a5994e37a02baf")).unwrap();
/// # let rand = Rand::from_slice(&octets("23553cbe9637a89d218ae64dae47bf35")).unwrap();
/// # let (sqn, amf) = (Sqn::try_from(0xff9b_b4d0_b607).unwrap(), Amf::new(&[0xb9, 0xb9]));
/// let vector = Milenage::new(&k, &opc).authentication_vector(&rand, &sqn, &amf);
/// let serving_network = Plmn::new("208", "93").unwrap();
/// let kasme = derive_kasme(vector.ck(), vector.ik(), serving_network, vector.autn());
/// let expected = "ba595c5419be71add1212bc8e1bd843afd26e58c0ad8d54f144686b5f55cda77";
/// assert_eq!(hex::encode(kasme.as_octets()), expected);
/// ```
pub fn derive_kasme(ck: &Ck, ik: &Ik, serving_network: Plmn, autn: &Autn) -> KAsme {
    wipe::derivation(|| {
        let sn_id = serving_network.to_nas_octets();
        let parameters: [&[u8]; 2] = [&sn_id, autn.sqn_xor_ak()];
        KAsme::new(&derive(ck_ik(ck, ik).as_ref(), 0x10, &parameters))
    })
}

/// Derives KeNB from KASME (TS 33.401 Annex A.3).
///
/// `ul_nas_count` is the uplink [`NasCount`] of the last SECURITY MODE COMPLETE,
/// if one came since the UE left idle mode. Otherwise it is that of the ATTACH
/// REQUEST, SERVICE REQUEST or TRACKING AREA UPDATE REQUEST (TS 33.401
/// §7.2.6.2, §7.2.7). For a handover from 5GS, UTRAN or GERAN, use
/// [`AccessKeyCount::HandoverWithNewKey`].
///
/// # Examples
///
/// ```
/// use oxirush_security::NasCount;
/// use oxirush_security::nas_eps::{KAsme, derive_kenb};
///
/// // The KASME of the example of `derive_kasme`, and the uplink NAS COUNT of the
/// // SECURITY MODE COMPLETE that took the context into use
/// let kasme = "ba595c5419be71add1212bc8e1bd843afd26e58c0ad8d54f144686b5f55cda77";
/// let kasme = KAsme::from_slice(&hex::decode(kasme).unwrap()).unwrap();
/// let kenb = derive_kenb(&kasme, NasCount::ZERO);
/// let expected = "1221d2b558e3f2403b6115b5e103535f72c300cede7b330b7975d0da633eaa0e";
/// assert_eq!(hex::encode(kenb.as_octets()), expected);
/// ```
pub fn derive_kenb(kasme: &KAsme, ul_nas_count: impl Into<AccessKeyCount>) -> KEnb {
    wipe::derivation(|| {
        let count = ul_nas_count.into().get().to_be_bytes();
        KEnb::new(&derive(kasme.as_octets(), 0x11, &[&count]))
    })
}

/// Derives the next NH, the Next Hop key of a handover (TS 33.401 Annex A.4).
///
/// `sync_input` is KeNB for the first NH, then the previous NH.
pub fn derive_nh(kasme: &KAsme, sync_input: &impl AccessKey) -> Nh {
    wipe::derivation(|| Nh::new(&derive(kasme.as_octets(), 0x12, &[sync_input.key_octets()])))
}

/// Derives KeNB\*, which becomes the KeNB of a target eNB (TS 33.401 Annex
/// A.5).
///
/// - `base_key` is NH if the NCC increases, and the current KeNB otherwise.
/// - `pci` is the physical cell identity of the target, 0 to 503.
/// - `earfcn_dl` is the downlink EARFCN of the target, 0 to 262143.
///
/// # Errors
///
/// [`OutOfRange`](SecurityError::OutOfRange) if `pci` or `earfcn_dl` is too
/// large.
pub fn derive_kenb_star(
    base_key: &impl AccessKey,
    pci: u16,
    earfcn_dl: u32,
) -> Result<KEnb, SecurityError> {
    wipe::derivation(|| {
        if pci > 503 {
            return Err(SecurityError::OutOfRange {
                field: "E-UTRA PCI",
                maximum: 503,
                got: pci.into(),
            });
        }
        if earfcn_dl > 262_143 {
            return Err(SecurityError::OutOfRange {
                field: "EARFCN-DL",
                maximum: 262_143,
                got: earfcn_dl.into(),
            });
        }
        let earfcn = earfcn_dl.to_be_bytes();
        let encoded_earfcn = if earfcn_dl <= 0xffff {
            &earfcn[2..]
        } else {
            &earfcn[1..]
        };
        let parameters: [&[u8]; 2] = [&pci.to_be_bytes(), encoded_earfcn];
        Ok(KEnb::new(&derive(base_key.key_octets(), 0x13, &parameters)))
    })
}

/// Derives KNASenc, the NAS ciphering key of `algorithm` (TS 33.401 Annex A.7).
pub fn derive_knas_enc(kasme: &KAsme, algorithm: Algorithm) -> KNasEnc {
    wipe::derivation(|| {
        let key = algorithm_key(kasme.as_octets(), FC_ALGORITHM_KEY, 0x01, algorithm.into());
        KNasEnc::new(&key)
    })
}

/// Derives KNASint, the NAS integrity key of `algorithm` (TS 33.401 Annex A.7).
pub fn derive_knas_int(kasme: &KAsme, algorithm: Algorithm) -> KNasInt {
    wipe::derivation(|| {
        let key = algorithm_key(kasme.as_octets(), FC_ALGORITHM_KEY, 0x02, algorithm.into());
        KNasInt::new(&key)
    })
}

/// Derives KRRCenc, the RRC ciphering key of `algorithm` (TS 33.401 Annex A.7).
///
/// For an SgNB, use
/// [`nas_5gs::derive_krrc_enc`](crate::nas_5gs::derive_krrc_enc) with the key
/// of [`derive_skgnb`]. The other three keys work in the same way.
pub fn derive_krrc_enc(kenb: &KEnb, algorithm: Algorithm) -> KRrcEnc {
    wipe::derivation(|| {
        let key = algorithm_key(kenb.as_octets(), FC_ALGORITHM_KEY, 0x03, algorithm.into());
        KRrcEnc::new(&key)
    })
}

/// Derives KRRCint, the RRC integrity key of `algorithm` (TS 33.401 Annex A.7).
pub fn derive_krrc_int(kenb: &KEnb, algorithm: Algorithm) -> KRrcInt {
    wipe::derivation(|| {
        let key = algorithm_key(kenb.as_octets(), FC_ALGORITHM_KEY, 0x04, algorithm.into());
        KRrcInt::new(&key)
    })
}

/// Derives KUPenc, the user plane ciphering key of `algorithm` (TS 33.401 Annex
/// A.7).
pub fn derive_kup_enc(kenb: &KEnb, algorithm: Algorithm) -> KUpEnc {
    wipe::derivation(|| {
        let key = algorithm_key(kenb.as_octets(), FC_ALGORITHM_KEY, 0x05, algorithm.into());
        KUpEnc::new(&key)
    })
}

/// Derives KUPint, the user plane integrity key of `algorithm` (TS 33.401 Annex
/// A.7).
pub fn derive_kup_int(kenb: &KEnb, algorithm: Algorithm) -> KUpInt {
    wipe::derivation(|| {
        let key = algorithm_key(kenb.as_octets(), FC_ALGORITHM_KEY, 0x06, algorithm.into());
        KUpInt::new(&key)
    })
}

/// Derives CK' and IK' from KASME, for a handover to UTRAN or GERAN (TS 33.401
/// Annex A.8).
///
/// `dl_nas_count` is the downlink NAS COUNT that the MME would use next. The MME
/// must then increment it, and sends its 4 low bits to the UE (§9.2.1). The UE
/// reads the COUNT with [`NasCount::estimate_from_low_bits`].
pub fn derive_ck_ik_handover(kasme: &KAsme, dl_nas_count: NasCount) -> (CkPrime, IkPrime) {
    wipe::derivation(|| {
        let count = dl_nas_count.get().to_be_bytes();
        let (ck, ik) = halves(Zeroizing::new(derive(kasme.as_octets(), 0x16, &[&count])));
        (CkPrime::new(&ck), IkPrime::new(&ik))
    })
}

/// Derives the NAS token of a move to UTRAN or GERAN (TS 33.401 Annex A.9).
///
/// `ul_nas_count` is the uplink NAS COUNT that the UE would use for its next
/// message. The UE must then increment it (§9.1.1).
///
/// Send the octets of [`NasToken::transmitted`].
pub fn derive_nas_token(kasme: &KAsme, ul_nas_count: NasCount) -> NasToken {
    wipe::derivation(|| {
        let count = ul_nas_count.get().to_be_bytes();
        NasToken::new(&derive(kasme.as_octets(), 0x17, &[&count]))
    })
}

/// Derives K'ASME from CK and IK, for a handover from UTRAN or GERAN (TS 33.401
/// Annex A.10).
///
/// `nonce_mme` is the nonce of the MME, its first octet in the high 8 bits.
/// Derive KeNB from the result with [`AccessKeyCount::HandoverWithNewKey`].
pub fn derive_kasme_handover(ck: &Ck, ik: &Ik, nonce_mme: u32) -> KAsme {
    wipe::derivation(|| {
        let nonce = nonce_mme.to_be_bytes();
        KAsme::new(&derive(ck_ik(ck, ik).as_ref(), 0x18, &[&nonce]))
    })
}

/// Derives K'ASME from CK and IK, for idle mobility from UTRAN or GERAN (TS
/// 33.401 Annex A.11).
///
/// The first octet of each nonce is in its high 8 bits.
pub fn derive_kasme_idle_mobility(ck: &Ck, ik: &Ik, nonce_ue: u32, nonce_mme: u32) -> KAsme {
    wipe::derivation(|| {
        let parameters: [&[u8]; 2] = [&nonce_ue.to_be_bytes(), &nonce_mme.to_be_bytes()];
        KAsme::new(&derive(ck_ik(ck, ik).as_ref(), 0x19, &parameters))
    })
}

/// Derives CKSRVCC and IKSRVCC from KASME (TS 33.401 Annex A.12).
///
/// - From EPS, `dl_nas_count` is as in [`derive_ck_ik_handover`] (§14.1).
/// - From 5GS, `kasme` is the key of
///   [`nas_5gs::derive_kasme_srvcc`](crate::nas_5gs::derive_kasme_srvcc), and
///   `dl_nas_count` is [`NasCount::ZERO`] (TS 33.501 §J.1.2).
pub fn derive_ck_ik_srvcc(kasme: &KAsme, dl_nas_count: NasCount) -> (CkSrvcc, IkSrvcc) {
    wipe::derivation(|| {
        let count = dl_nas_count.get().to_be_bytes();
        let (ck, ik) = halves(Zeroizing::new(derive(kasme.as_octets(), 0x1a, &[&count])));
        (CkSrvcc::new(&ck), IkSrvcc::new(&ik))
    })
}

/// Derives CK' and IK' from KASME, for idle mobility to UTRAN or GERAN (TS
/// 33.401 Annex A.13).
///
/// `ul_nas_count` is that of the NAS token of the UE (§9.1.1). See
/// [`derive_nas_token`].
pub fn derive_ck_ik_idle_mobility(kasme: &KAsme, ul_nas_count: NasCount) -> (CkPrime, IkPrime) {
    wipe::derivation(|| {
        let count = ul_nas_count.get().to_be_bytes();
        let (ck, ik) = halves(Zeroizing::new(derive(kasme.as_octets(), 0x1b, &[&count])));
        (CkPrime::new(&ck), IkPrime::new(&ik))
    })
}

/// Derives S-KeNB, which becomes the KeNB of a secondary eNB (TS 33.401 Annex
/// A.15).
///
/// `scg_counter` is 0 for the first key of a KeNB. Increment it for each new
/// one, and replace KeNB before it wraps around: the same counter gives the same
/// key (§E.2.4). [`derive_skgnb`] uses the same counter.
pub fn derive_skenb(kenb: &KEnb, scg_counter: u16) -> KEnb {
    wipe::derivation(|| {
        KEnb::new(&derive(
            kenb.as_octets(),
            0x1c,
            &[&scg_counter.to_be_bytes()],
        ))
    })
}

/// Derives S-KgNB, which becomes the KgNB of a secondary gNB (TS 33.401 Annex
/// A.15).
///
/// `scg_counter` is as in [`derive_skenb`], which uses the same counter.
pub fn derive_skgnb(kenb: &KEnb, scg_counter: u16) -> KGnb {
    wipe::derivation(|| {
        KGnb::new(&derive(
            kenb.as_octets(),
            0x1c,
            &[&scg_counter.to_be_bytes()],
        ))
    })
}

/// Derives LWIP-PSK, for LTE/WLAN integration (TS 33.401 Annex A.16).
///
/// `lwip_counter` is 0 for the first key of a KeNB. Increment it for each new
/// one, and replace KeNB before it wraps around: the same counter gives the same
/// key.
pub fn derive_lwip_psk(kenb: &KEnb, lwip_counter: u16) -> LwipPsk {
    wipe::derivation(|| {
        LwipPsk::new(&derive(
            kenb.as_octets(),
            0x1e,
            &[&lwip_counter.to_be_bytes()],
        ))
    })
}

/// Derives K_n, which separates the subscriber keys of an IOPS network (TS
/// 33.401 Annex A.17).
///
/// - `mk` is the master key.
/// - `f_n` is the value of f(n), which the operator defines.
/// - `imsi` is the encoded IMSI. The specification does not say how to encode
///   it.
///
/// # Errors
///
/// [`InputTooLong`](SecurityError::InputTooLong) if `f_n` or `imsi` is longer
/// than 65,535 octets.
pub fn derive_kn(mk: &[u8], f_n: &[u8], imsi: &[u8]) -> Result<Kn, SecurityError> {
    wipe::derivation(|| {
        let (f_n, imsi) = (checked_parameter(f_n)?, checked_parameter(imsi)?);
        Ok(Kn::new(&derive(mk, 0x1d, &[f_n, imsi])))
    })
}

/// Derives S-KWT, for LTE/WLAN aggregation (TS 33.401 Annex A.18).
///
/// `wt_counter` is 0 for the first key of a KeNB. Increment it for each new one,
/// and replace KeNB before it wraps around: the same counter gives the same key
/// (§G.2.4).
pub fn derive_skwt(kenb: &KEnb, wt_counter: u16) -> SKwt {
    wipe::derivation(|| {
        SKwt::new(&derive(
            kenb.as_octets(),
            0x1f,
            &[&wt_counter.to_be_bytes()],
        ))
    })
}

/// Computes HASH_MME or HASH_UE of an ATTACH REQUEST or a TRACKING AREA UPDATE
/// REQUEST (TS 33.401 Annex I.2).
///
/// `plain_request` is the message without NAS protection, as the UE sent it.
pub fn compute_hash_mme(plain_request: &[u8]) -> [u8; 8] {
    let full = hmac_sha256(&[0; 32], plain_request);
    let mut hash = [0; 8];
    hash.copy_from_slice(&full[24..]);
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::kdf::extract_128;

    fn count(value: u32) -> NasCount {
        NasCount::new(value).unwrap()
    }

    /// The octets 0, 1, 2 and so on.
    fn counting() -> [u8; 32] {
        core::array::from_fn(|index| index as u8)
    }

    /// TS 33.401 Annex A.7: the algorithm type distinguishers 0x01 to 0x06,
    /// each with the identity of its algorithm, and the 128 least
    /// significant bits of the output.
    #[test]
    fn algorithm_keys_use_the_distinguishers_of_annex_a_7() {
        let key = [0x5a; 32];
        let (kasme, kenb) = (KAsme::new(&key), KEnb::new(&key));
        let expected =
            |kind: u8, id: u8| *extract_128(&hmac_sha256(&key, &[0x15, kind, 0, 1, id, 0, 1]));
        for (identity, ciphering, integrity) in [
            (0, Algorithm::Null, Algorithm::Null),
            (1, Algorithm::Snow3g, Algorithm::Snow3g),
            (2, Algorithm::Aes, Algorithm::Aes),
            (3, Algorithm::Zuc, Algorithm::Zuc),
        ] {
            assert_eq!(derive_knas_enc(&kasme, ciphering), expected(0x01, identity));
            assert_eq!(derive_knas_int(&kasme, integrity), expected(0x02, identity));
            assert_eq!(derive_krrc_enc(&kenb, ciphering), expected(0x03, identity));
            assert_eq!(derive_krrc_int(&kenb, integrity), expected(0x04, identity));
            assert_eq!(derive_kup_enc(&kenb, ciphering), expected(0x05, identity));
            assert_eq!(derive_kup_int(&kenb, integrity), expected(0x06, identity));
        }
    }

    /// PCI up to 503 and EARFCN up to 262143 (TS 36.331 PhysCellId and
    /// ARFCN-ValueEUTRA-r9), and a parameter that fits the two-octet L.
    #[test]
    fn inputs_out_of_range_are_errors() {
        let key = KEnb::new(&[0x5a; 32]);
        assert!(derive_kenb_star(&key, 503, 262_143).is_ok());
        assert_eq!(
            derive_kenb_star(&key, 504, 0),
            Err(SecurityError::OutOfRange {
                field: "E-UTRA PCI",
                maximum: 503,
                got: 504
            })
        );
        assert_eq!(
            derive_kenb_star(&key, 0, 262_144),
            Err(SecurityError::OutOfRange {
                field: "EARFCN-DL",
                maximum: 262_143,
                got: 262_144
            })
        );
        let too_long = vec![0; 65536];
        assert!(derive_kn(&[0x5a; 32], &too_long, b"1").is_err());
        assert!(derive_kn(&[0x5a; 32], b"1", &too_long).is_err());
    }

    #[test]
    fn hash_mme_matches_network_values_in_capture() {
        // Embedded ATTACH REQUEST vectors and the HASHMME values returned by
        // the corresponding network SECURITY MODE COMMANDs.
        for (request, hash) in [
            (
                "07410108991007000020160605e0e000000000250243d011d1271d8080211001000010810600000000830600000000000a00000d00001000c0d0c1",
                "b1e1115a6c47a750",
            ),
            (
                "07410108991007000020160605e0e000000000250244d011d1271d8080211001000010810600000000830600000000000a00000d00001000c0d0c1",
                "6b9a4755adf9bf7e",
            ),
        ] {
            let request = hex::decode(request).unwrap();
            assert_eq!(hex::encode(compute_hash_mme(&request)), hash);
        }
    }

    #[test]
    fn eps_kdf_annex_a_inputs() {
        let ck = Ck::new(&core::array::from_fn(|i| i as u8));
        let ik = Ik::new(&core::array::from_fn(|i| (i + 16) as u8));
        // SQN xor AK, then the AMF field and the MAC, which are not taken
        let autn = Autn::new(&[1, 2, 3, 4, 5, 6, 0x80, 0, 9, 9, 9, 9, 9, 9, 9, 9]);
        // The SN id is the PLMN identity of the NAS messages, 02 f8 39
        let serving_network = Plmn::new("208", "93").unwrap();
        let kasme = derive_kasme(&ck, &ik, serving_network, &autn);
        assert_eq!(
            hex::encode(kasme.as_octets()),
            "8a58509be1c244dc519dd5fbd4305f4192c782fe6ff79438d1fa7ff9740bbb30"
        );
        let (kasme, kenb) = (KAsme::new(&counting()), KEnb::new(&counting()));
        assert_eq!(
            hex::encode(derive_knas_enc(&kasme, Algorithm::Aes).as_octets()),
            "4eb6379f81a769c754e9dc2534ff77b9"
        );
        assert_eq!(
            hex::encode(derive_kenb(&kasme, count(258)).as_octets()),
            "5df775f16633b7e14575d47423c64d2062b6c8a5f10f3db6c234cbbf4dbe3237"
        );
        assert_eq!(
            hex::encode(derive_nh(&kasme, &kenb).as_octets()),
            "7bf9464bc8eeb207517c813f7dbc0ab8e69a410bbfc42c44c98cc7ea8ae30c7b"
        );
        // The next NH comes from the one before it
        assert_eq!(
            derive_nh(&kasme, &Nh::new(&counting())),
            derive_nh(&kasme, &kenb)
        );
        assert_eq!(
            hex::encode(derive_kenb_star(&kenb, 42, 6300).unwrap().as_octets()),
            "f93166c8f78f1df39674bae749e42483fb6c7310aba47a0250b58a7fc1b50c20"
        );
        assert_eq!(
            hex::encode(derive_kenb_star(&kenb, 42, 70000).unwrap().as_octets()),
            "3618729a2dc241123c1e08bc76aa2828bd3a1c67c6317116c53148c470bd33b2"
        );
    }

    /// The two keys of a pair, one after the other.
    fn pair<const N: usize>(first: &[u8; N], second: &[u8; N]) -> String {
        hex::encode(first) + &hex::encode(second)
    }

    #[test]
    fn eps_kdf_interworking_and_dual_connectivity_vectors() {
        let key = counting();
        let (kasme, kenb) = (KAsme::new(&key), KEnb::new(&key));
        let ck = Ck::from_slice(&key[..16]).unwrap();
        let ik = Ik::from_slice(&key[16..]).unwrap();
        let count = count(0x0012_3456);
        let (ck_prime, ik_prime) = derive_ck_ik_handover(&kasme, count);
        assert_eq!(
            pair(ck_prime.as_octets(), ik_prime.as_octets()),
            "242509d73fcf33220a4641e6a07cf18f02f948a95ee84355e0b9439b1d0dd700"
        );
        let token = derive_nas_token(&kasme, count);
        assert_eq!(
            hex::encode(token.as_octets()),
            "b3f915c1428ce3d0f49e8e89e84460bf6eb68f0a72859583864c2e8df79a0668"
        );
        assert_eq!(token.transmitted(), [0x06, 0x68]);
        assert_eq!(
            hex::encode(derive_kasme_handover(&ck, &ik, 0x1234_5678).as_octets()),
            "f0fdd0678c200d0bc94fe7073e9e5abc252b11be183d0274f29ee895457b6c56"
        );
        assert_eq!(
            hex::encode(derive_kasme_idle_mobility(&ck, &ik, 0x0102_0304, 0x1234_5678).as_octets()),
            "28ada05dd47868ca359dda734d5169415cf262ee0ebba98a0b92227f7ed10c7b"
        );
        let (ck_srvcc, ik_srvcc) = derive_ck_ik_srvcc(&kasme, count);
        assert_eq!(
            pair(ck_srvcc.as_octets(), ik_srvcc.as_octets()),
            "24535f189286e0669aba6fa001563ddba8fd203c24edc6fd4357202e648ce48b"
        );
        let (ck_prime, ik_prime) = derive_ck_ik_idle_mobility(&kasme, count);
        assert_eq!(
            pair(ck_prime.as_octets(), ik_prime.as_octets()),
            "3f9fdf623b9b3a1dc45ca30206773a7a591d351f831f4b0abb60cea5493de3b8"
        );
        assert_eq!(
            hex::encode(derive_skenb(&kenb, 0x0123).as_octets()),
            "33a14244121c11ee70d1ff64fecb9d25a92791587712f47d85e277e0260b9686"
        );
        assert_eq!(
            hex::encode(derive_lwip_psk(&kenb, 0x0123).as_octets()),
            "b870389602b0611f4c63b886f434ef0b4fa53866b894e5fe3d2f1507d31d77bf"
        );
        assert_eq!(
            hex::encode(
                derive_kn(&key, &[0x01, 0x23], b"208930000000001")
                    .unwrap()
                    .as_octets()
            ),
            "7e1c7c360af6f9c207fb595915b6ba3a2b682cd93ee988e1edf8ca64dd62b7c6"
        );
        assert_eq!(
            hex::encode(derive_skwt(&kenb, 0x0123).as_octets()),
            "8f008e0d6d0e9fd9b179cb6bc1f2059e903c9d514818dcebd2b6027ff16f6944"
        );
        // S-KgNB is derived as S-KeNB is, and is a key of an NR node: its
        // algorithm keys come from the function of TS 33.501 Annex A.8
        let skgnb = derive_skgnb(&kenb, 0x0123);
        assert_eq!(skgnb.as_octets(), derive_skenb(&kenb, 0x0123).as_octets());
        assert_eq!(
            hex::encode(
                crate::nas_5gs::derive_krrc_enc(&crate::nas_5gs::KGnb::new(&key), Algorithm::Aes)
                    .as_octets()
            ),
            "62e9c027277cfbcea25a0af641e7accf"
        );
        assert_eq!(
            hex::encode(derive_kenb(&kasme, AccessKeyCount::HandoverWithNewKey).as_octets()),
            "fe3156f5d68e325cb928061beace8637b064ce155ae1507fb5a44c4a08f19d69"
        );
    }
}
