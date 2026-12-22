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

//! The key derivations of TS 33.501 Annex A.

use super::keys::{
    AccessKey, HresStar, HxresStar, KAmf, KAusf, KGnb, KIab, KN3iwf, KNasEnc, KNasInt, KRrcEnc,
    KRrcInt, KSeaf, KSn, KTnap, KUpEnc, KUpInt, Nh, NodeKey, ResStar, XresStar,
};
use crate::SecurityError;
use crate::common::input::{AccessKeyCount, NasCount};
use crate::common::kdf::{algorithm_key, checked_parameter, checked_supi, ck_ik, derive, low_128};
use crate::common::keys::{Autn, Ck, Ik, Rand};
use crate::common::wipe;
use crate::nas_eps::KAsme;
use core::net::IpAddr;
use oxirush_utils::identity::Algorithm;
#[cfg(feature = "alloc")]
use oxirush_utils::identity::Plmn;
use zeroize::Zeroizing;

// TS 33.501 Annex A.8.
const FC_ALGORITHM_KEY: u8 = 0x69;

/// Returns the serving network name of a PLMN (TS 24.501 §9.12.1).
///
/// The functions that take an `sn_name` need its octets. The MNC in it always
/// has three digits: a wrong name gives another key, not an error.
///
/// For an SNPN, add `:` and the 11 hexadecimal digits of the NID, in upper
/// case.
///
/// # Examples
///
/// ```
/// use oxirush_security::identity::Plmn;
/// use oxirush_security::nas_5gs::serving_network_name;
///
/// let name = serving_network_name(Plmn::new("208", "93")?);
/// assert_eq!(name, "5G:mnc093.mcc208.3gppnetwork.org");
/// # Ok::<(), oxirush_security::identity::Error>(())
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn serving_network_name(plmn: Plmn) -> alloc::string::String {
    let (mcc, mnc) = (plmn.mcc(), plmn.mnc());
    alloc::format!("5G:mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org")
}

/// Derives the KAUSF of 5G AKA from CK and IK, in the home network and the UE
/// (TS 33.501 Annex A.2).
///
/// For EAP-AKA', use [`Keys::kausf`](crate::eap_aka_prime::Keys::kausf).
///
/// - `sn_name` is the serving network name: see [`serving_network_name`].
/// - `autn` is the AUTN of the authentication.
///
/// # Errors
///
/// [`InputTooLong`](SecurityError::InputTooLong) if `sn_name` is longer than
/// 65,535 octets.
///
/// # Examples
///
#[cfg_attr(feature = "alloc", doc = "```")]
#[cfg_attr(not(feature = "alloc"), doc = "```ignore")]
/// use oxirush_security::identity::Plmn;
/// use oxirush_security::nas_5gs::{derive_kausf, serving_network_name};
///
/// // The vector of the subscriber of TS 35.208 test set 1
/// # use oxirush_security::milenage::{Amf, K, Milenage, Opc, Sqn};
/// # use oxirush_security::Rand;
/// # let octets = |s: &str| hex::decode(s).unwrap();
/// # let k = K::from_slice(&octets("465b5ce8b199b49faa5f0a2ee238a6bc")).unwrap();
/// # let opc = Opc::from_slice(&octets("cd63cb71954a9f4e48a5994e37a02baf")).unwrap();
/// # let rand = Rand::from_slice(&octets("23553cbe9637a89d218ae64dae47bf35")).unwrap();
/// # let (sqn, amf) = (Sqn::try_from(0xff9b_b4d0_b607).unwrap(), Amf::new(&[0xb9, 0xb9]));
/// let vector = Milenage::new(&k, &opc).authentication_vector(&rand, &sqn, &amf);
/// let sn_name = serving_network_name(Plmn::new("208", "93").unwrap());
/// let (ck, ik, autn) = (vector.ck(), vector.ik(), vector.autn());
/// let k_ausf = derive_kausf(ck, ik, sn_name.as_bytes(), autn).unwrap();
/// let expected = "f2e35260f85194d4f891504d02111e56689ac23dd393bee3abbcc5bfbc013ef9";
/// assert_eq!(hex::encode(k_ausf.as_octets()), expected);
/// ```
pub fn derive_kausf(ck: &Ck, ik: &Ik, sn_name: &[u8], autn: &Autn) -> Result<KAusf, SecurityError> {
    wipe::derivation(|| {
        let sn_name = checked_parameter(sn_name)?;
        let parameters: [&[u8]; 2] = [sn_name, autn.sqn_xor_ak()];
        Ok(KAusf::new(&derive(
            ck_ik(ck, ik).as_ref(),
            0x6a,
            &parameters,
        )))
    })
}

/// Derives KSEAF from KAUSF (TS 33.501 Annex A.6).
///
/// `sn_name` is the serving network name: see [`serving_network_name`].
///
/// # Errors
///
/// [`InputTooLong`](SecurityError::InputTooLong) if `sn_name` is longer than
/// 65,535 octets.
///
/// # Examples
///
#[cfg_attr(feature = "alloc", doc = "```")]
#[cfg_attr(not(feature = "alloc"), doc = "```ignore")]
/// use oxirush_security::identity::Plmn;
/// use oxirush_security::nas_5gs::{KAusf, derive_kseaf, serving_network_name};
///
/// // The KAUSF of the example of `derive_kausf`
/// let k_ausf = "f2e35260f85194d4f891504d02111e56689ac23dd393bee3abbcc5bfbc013ef9";
/// let k_ausf = KAusf::from_slice(&hex::decode(k_ausf).unwrap()).unwrap();
/// let sn_name = serving_network_name(Plmn::new("208", "93").unwrap());
/// let k_seaf = derive_kseaf(&k_ausf, sn_name.as_bytes()).unwrap();
/// let expected = "cfddde483bd1318a412e98870f556410905be4fb7500abed93ee16af71bbb3fa";
/// assert_eq!(hex::encode(k_seaf.as_octets()), expected);
/// ```
pub fn derive_kseaf(kausf: &KAusf, sn_name: &[u8]) -> Result<KSeaf, SecurityError> {
    wipe::derivation(|| {
        let sn_name = checked_parameter(sn_name)?;
        Ok(KSeaf::new(&derive(kausf.as_octets(), 0x6C, &[sn_name])))
    })
}

/// Derives KAMF from KSEAF (TS 33.501 Annex A.7).
///
/// - `supi` is the identity without `imsi-` or `nai-` in front: the digits of
///   an IMSI, for example. [`Supi::identity`](crate::identity::Supi::identity)
///   returns it.
/// - `abba` is the ABBA that the network sent, `[0x00, 0x00]` in general.
///
/// # Errors
///
/// - [`InputTooLong`](SecurityError::InputTooLong): `supi` is longer than
///   65,535 octets.
/// - [`InvalidParameter`](SecurityError::InvalidParameter): `abba` is not 2 to
///   255 octets long, or `supi` is an IMSI with `imsi-` in front.
///
/// # Examples
///
/// ```
/// use oxirush_security::nas_5gs::{KSeaf, derive_kamf};
///
/// // The KSEAF of the example of `derive_kseaf`, and the SUPI imsi-208930000000001 by
/// // its identity, as `Supi::identity` gives it
/// let k_seaf = "cfddde483bd1318a412e98870f556410905be4fb7500abed93ee16af71bbb3fa";
/// let k_seaf = KSeaf::from_slice(&hex::decode(k_seaf).unwrap()).unwrap();
/// let k_amf = derive_kamf(&k_seaf, "208930000000001", &[0x00, 0x00]).unwrap();
/// let expected = "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4";
/// assert_eq!(hex::encode(k_amf.as_octets()), expected);
/// ```
pub fn derive_kamf(kseaf: &KSeaf, supi: &str, abba: &[u8]) -> Result<KAmf, SecurityError> {
    wipe::derivation(|| {
        if !(2..=255).contains(&abba.len()) {
            return Err(SecurityError::InvalidParameter(
                "ABBA: expected 2 to 255 octets",
            ));
        }
        let parameters = [checked_supi(supi.as_bytes())?, abba];
        Ok(KAmf::new(&derive(kseaf.as_octets(), 0x6D, &parameters)))
    })
}

/// Derives KNASenc, the NAS ciphering key of `algorithm` (TS 33.501 Annex A.8).
///
/// # Examples
///
/// ```
/// use oxirush_security::identity::Algorithm;
/// use oxirush_security::nas_5gs::{KAmf, derive_knas_enc};
///
/// let k_amf = "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4";
/// let k_amf = KAmf::from_slice(&hex::decode(k_amf).unwrap()).unwrap();
/// let k_nas_enc = derive_knas_enc(&k_amf, Algorithm::Aes);
/// assert_eq!(hex::encode(k_nas_enc.as_octets()), "f47ae570afde775373d1b313d2176f54");
/// ```
pub fn derive_knas_enc(kamf: &KAmf, algorithm: Algorithm) -> KNasEnc {
    wipe::derivation(|| {
        let key = algorithm_key(kamf.as_octets(), FC_ALGORITHM_KEY, 0x01, algorithm.into());
        KNasEnc::new(&key)
    })
}

/// Derives KNASint, the NAS integrity key of `algorithm` (TS 33.501 Annex A.8).
///
/// # Examples
///
/// ```
/// use oxirush_security::identity::Algorithm;
/// use oxirush_security::nas_5gs::{KAmf, derive_knas_int};
///
/// let k_amf = "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4";
/// let k_amf = KAmf::from_slice(&hex::decode(k_amf).unwrap()).unwrap();
/// let k_nas_int = derive_knas_int(&k_amf, Algorithm::Aes);
/// assert_eq!(hex::encode(k_nas_int.as_octets()), "28ddb5356880149b9fee22f2367522a4");
/// ```
pub fn derive_knas_int(kamf: &KAmf, algorithm: Algorithm) -> KNasInt {
    wipe::derivation(|| {
        let key = algorithm_key(kamf.as_octets(), FC_ALGORITHM_KEY, 0x02, algorithm.into());
        KNasInt::new(&key)
    })
}

// For RES\* and XRES\*: the last 128 bits of the KDF.
fn response_star(
    ck: &Ck,
    ik: &Ik,
    sn_name: &[u8],
    rand: &Rand,
    response: &[u8],
) -> Result<[u8; 16], SecurityError> {
    if !(4..=16).contains(&response.len()) {
        return Err(SecurityError::InvalidParameter(
            "RES or XRES: expected 4 to 16 octets",
        ));
    }
    let sn_name = checked_parameter(sn_name)?;
    let parameters = [sn_name, rand.as_octets(), response];
    let full = Zeroizing::new(derive(ck_ik(ck, ik).as_ref(), 0x6B, &parameters));
    Ok(low_128(&full))
}

/// Computes RES\* in the UE, from the RES of the USIM (TS 33.501 Annex A.4).
///
/// `sn_name` is the serving network name: see [`serving_network_name`].
///
/// # Errors
///
/// - [`InvalidParameter`](SecurityError::InvalidParameter): `res` is not 4 to
///   16 octets long.
/// - [`InputTooLong`](SecurityError::InputTooLong): `sn_name` is longer than
///   65,535 octets.
pub fn compute_res_star(
    ck: &Ck,
    ik: &Ik,
    sn_name: &[u8],
    rand: &Rand,
    res: &[u8],
) -> Result<ResStar, SecurityError> {
    wipe::derivation(|| {
        response_star(ck, ik, sn_name, rand, res).map(|octets| ResStar::new(&octets))
    })
}

/// Computes XRES\* in the home network, from XRES (TS 33.501 Annex A.4).
///
/// `sn_name` is the serving network name: see [`serving_network_name`].
///
/// Compare the RES\* of the UE with it with [`XresStar::accepts`].
///
/// # Errors
///
/// - [`InvalidParameter`](SecurityError::InvalidParameter): `xres` is not 4 to
///   16 octets long.
/// - [`InputTooLong`](SecurityError::InputTooLong): `sn_name` is longer than
///   65,535 octets.
pub fn compute_xres_star(
    ck: &Ck,
    ik: &Ik,
    sn_name: &[u8],
    rand: &Rand,
    xres: &[u8],
) -> Result<XresStar, SecurityError> {
    wipe::derivation(|| {
        response_star(ck, ik, sn_name, rand, xres).map(|octets| XresStar::new(&octets))
    })
}

/// Computes HRES\* in the SEAF, from the RES\* of the UE (TS 33.501 Annex A.5).
///
/// Compare it with the HXRES\* of the AUSF with [`HxresStar::accepts`].
pub fn compute_hres_star(rand: &Rand, res_star: &ResStar) -> HresStar {
    wipe::derivation(|| {
        let parts: [&[u8]; 2] = [rand.as_octets(), res_star.as_octets()];
        HresStar::new(&low_128(&crate::common::sha256::sha256(&parts)))
    })
}

/// Computes HXRES\* in the AUSF, from XRES\* (TS 33.501 Annex A.5).
///
/// # Examples
///
/// ```
/// use oxirush_security::Rand;
/// use oxirush_security::nas_5gs::{XresStar, compute_hxres_star};
///
/// // The RAND of TS 35.208 test set 1, and its XRES* in the network 208-93
/// let octets = |s: &str| hex::decode(s).unwrap();
/// let rand = Rand::from_slice(&octets("23553cbe9637a89d218ae64dae47bf35")).unwrap();
/// let xres_star = XresStar::from_slice(&octets("5cc9527f4d21c43bee83a15443acf1c4")).unwrap();
/// let hxres_star = compute_hxres_star(&rand, &xres_star);
/// assert_eq!(hex::encode(hxres_star.as_octets()), "6970075e3c8245fdc2073003cf166279");
/// ```
pub fn compute_hxres_star(rand: &Rand, xres_star: &XresStar) -> HxresStar {
    wipe::derivation(|| {
        let parts: [&[u8]; 2] = [rand.as_octets(), xres_star.as_octets()];
        HxresStar::new(&low_128(&crate::common::sha256::sha256(&parts)))
    })
}

/// Derives KgNB from KAMF, for 3GPP access (TS 33.501 Annex A.9).
///
/// `ul_nas_count` is the uplink [`NasCount`] of the message that led to the
/// derivation, such as a SECURITY MODE COMPLETE or a SERVICE REQUEST. Use
/// [`AccessKeyCount::HandoverWithNewKey`] for an N2 handover with a KAMF of
/// [`derive_kamf_prime_handover`], and for a handover from EPS.
///
/// # Examples
///
/// ```
/// use oxirush_security::NasCount;
/// use oxirush_security::nas_5gs::{KAmf, derive_kgnb};
///
/// // The KAMF of the 5G AKA of the README, and a SECURITY MODE COMPLETE of NAS COUNT 0
/// let k_amf = "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4";
/// let k_amf = KAmf::from_slice(&hex::decode(k_amf).unwrap()).unwrap();
/// let k_gnb = derive_kgnb(&k_amf, NasCount::ZERO);
/// let expected = "c18166e13cfde1dea842c708f6e0b3372b6896664df4e865c0c78bd270852005";
/// assert_eq!(hex::encode(k_gnb.as_octets()), expected);
/// ```
pub fn derive_kgnb(kamf: &KAmf, ul_nas_count: impl Into<AccessKeyCount>) -> KGnb {
    wipe::derivation(|| {
        let count = ul_nas_count.into().get().to_be_bytes();
        KGnb::new(&derive(kamf.as_octets(), 0x6E, &[&count, &[0x01]]))
    })
}

/// Derives KN3IWF from KAMF, for non-3GPP access (TS 33.501 Annex A.9).
///
/// KWAGF, KTNGF and KTWIF are derived in the same way.
///
/// `ul_nas_count` is the uplink [`NasCount`] of the last SECURITY MODE COMPLETE
/// on the non-3GPP access. Without one, it is the COUNT of the REGISTRATION
/// REQUEST on that access. For KTWIF, and for the KWAGF of an AUN3 device, it is
/// [`NasCount::ZERO`].
pub fn derive_kn3iwf(kamf: &KAmf, ul_nas_count: NasCount) -> KN3iwf {
    wipe::derivation(|| {
        let count = ul_nas_count.get().to_be_bytes();
        KN3iwf::new(&derive(kamf.as_octets(), 0x6E, &[&count, &[0x02]]))
    })
}

/// Derives KRRCenc, the RRC ciphering key of `algorithm` (TS 33.501 Annex A.8).
///
/// `key` is KgNB, or KSN in a secondary node. For an SgNB in EPS, use the
/// [`KGnb`] of [`nas_eps::derive_skgnb`](crate::nas_eps::derive_skgnb).
///
/// An ng-eNB derives its RRC and user plane keys as an eNB does (§6.6.4.3,
/// §6.10.3.2): use [`nas_eps::derive_krrc_enc`](crate::nas_eps::derive_krrc_enc)
/// with `&KEnb::from(&key)`, and in the same way the other three.
pub fn derive_krrc_enc(key: &impl NodeKey, algorithm: Algorithm) -> KRrcEnc {
    wipe::derivation(|| {
        let key = algorithm_key(key.key_octets(), FC_ALGORITHM_KEY, 0x03, algorithm.into());
        KRrcEnc::new(&key)
    })
}

/// Derives KRRCint, the RRC integrity key of `algorithm` (TS 33.501 Annex A.8).
///
/// `key` is as in [`derive_krrc_enc`].
pub fn derive_krrc_int(key: &impl NodeKey, algorithm: Algorithm) -> KRrcInt {
    wipe::derivation(|| {
        let key = algorithm_key(key.key_octets(), FC_ALGORITHM_KEY, 0x04, algorithm.into());
        KRrcInt::new(&key)
    })
}

/// Derives KUPenc, the user plane ciphering key of `algorithm` (TS 33.501 Annex
/// A.8).
///
/// `key` is as in [`derive_krrc_enc`].
pub fn derive_kup_enc(key: &impl NodeKey, algorithm: Algorithm) -> KUpEnc {
    wipe::derivation(|| {
        let key = algorithm_key(key.key_octets(), FC_ALGORITHM_KEY, 0x05, algorithm.into());
        KUpEnc::new(&key)
    })
}

/// Derives KUPint, the user plane integrity key of `algorithm` (TS 33.501 Annex
/// A.8).
///
/// `key` is as in [`derive_krrc_enc`].
pub fn derive_kup_int(key: &impl NodeKey, algorithm: Algorithm) -> KUpInt {
    wipe::derivation(|| {
        let key = algorithm_key(key.key_octets(), FC_ALGORITHM_KEY, 0x06, algorithm.into());
        KUpInt::new(&key)
    })
}

fn out_of_range(field: &'static str, maximum: u32, got: u32) -> SecurityError {
    SecurityError::OutOfRange {
        field,
        maximum: maximum.into(),
        got: got.into(),
    }
}

/// Derives KNG-RAN\*, which becomes the KgNB of a target gNB (TS 33.501 Annex
/// A.11).
///
/// - `base_key` is NH if the NCC increases, and the current KgNB or Kng-eNB
///   otherwise.
/// - `pci` is the physical cell identity of the target, 0 to 1007.
/// - `arfcn_dl` is the NR-ARFCN of the SSB of the target, 0 to 3279165.
///
/// # Errors
///
/// [`OutOfRange`](SecurityError::OutOfRange) if `pci` or `arfcn_dl` is too
/// large.
pub fn derive_kng_ran_star(
    base_key: &impl AccessKey,
    pci: u16,
    arfcn_dl: u32,
) -> Result<KGnb, SecurityError> {
    wipe::derivation(|| {
        if pci > 1007 {
            return Err(out_of_range("NR PCI", 1007, pci.into()));
        }
        if arfcn_dl > 3_279_165 {
            return Err(out_of_range("NR-ARFCN", 3_279_165, arfcn_dl));
        }
        let parameters: [&[u8]; 2] = [&pci.to_be_bytes(), &arfcn_dl.to_be_bytes()[1..]];
        Ok(KGnb::new(&derive(base_key.key_octets(), 0x70, &parameters)))
    })
}

/// Derives KNG-RAN\*, which becomes the Kng-eNB of a target ng-eNB (TS 33.501
/// Annex A.12).
///
/// - `base_key` is NH if the NCC increases, and the current KgNB or Kng-eNB
///   otherwise.
/// - `pci` is the physical cell identity of the target, 0 to 503.
/// - `earfcn_dl` is the downlink EARFCN of the target, 0 to 262143.
///
/// # Errors
///
/// [`OutOfRange`](SecurityError::OutOfRange) if `pci` or `earfcn_dl` is too
/// large.
pub fn derive_kng_ran_star_ng_enb(
    base_key: &impl AccessKey,
    pci: u16,
    earfcn_dl: u32,
) -> Result<KGnb, SecurityError> {
    wipe::derivation(|| {
        if pci > 503 {
            return Err(out_of_range("E-UTRA PCI", 503, pci.into()));
        }
        if earfcn_dl > 262_143 {
            return Err(out_of_range("EARFCN-DL", 262_143, earfcn_dl));
        }
        let parameters: [&[u8]; 2] = [&pci.to_be_bytes(), &earfcn_dl.to_be_bytes()[1..]];
        Ok(KGnb::new(&derive(base_key.key_octets(), 0x71, &parameters)))
    })
}

/// Derives the next NH, the Next Hop key of a handover (TS 33.501 Annex A.10).
///
/// `sync_input` is KgNB for the first NH, then the previous NH.
///
/// # Examples
///
/// ```
/// use oxirush_security::NasCount;
/// use oxirush_security::nas_5gs::{KAmf, derive_kgnb, derive_nh};
///
/// let k_amf = "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4";
/// let k_amf = KAmf::from_slice(&hex::decode(k_amf).unwrap()).unwrap();
/// let k_gnb = derive_kgnb(&k_amf, NasCount::ZERO);
/// let nh_1 = derive_nh(&k_amf, &k_gnb);
/// let nh_2 = derive_nh(&k_amf, &nh_1);
/// let expected = "383c6b76bf2a99aa2ca4c5136d4122a2b942301f0b9e07439786939cd30c4a4b";
/// assert_eq!(hex::encode(nh_1.as_octets()), expected);
/// assert_ne!(nh_2.as_octets(), nh_1.as_octets());
/// ```
pub fn derive_nh(kamf: &KAmf, sync_input: &impl AccessKey) -> Nh {
    wipe::derivation(|| Nh::new(&derive(kamf.as_octets(), 0x6F, &[sync_input.key_octets()])))
}

/// Derives KASME' from KAMF, for idle mobility to EPS (TS 33.501 Annex A.14.1).
///
/// `ul_nas_count` is the uplink 5GS NAS COUNT of the TRACKING AREA UPDATE REQUEST
/// or ATTACH REQUEST, which the UE protects with its 5GS context (§8.6.1). The
/// EPS NAS COUNTs continue those of 5GS.
pub fn derive_mapped_kasme_idle(kamf: &KAmf, ul_nas_count: NasCount) -> KAsme {
    wipe::derivation(|| {
        let count = ul_nas_count.get().to_be_bytes();
        KAsme::new(&derive(kamf.as_octets(), 0x73, &[&count]))
    })
}

/// Derives KASME' from KAMF, for a handover to EPS (TS 33.501 Annex A.14.2).
///
/// `dl_nas_count` is the downlink 5GS NAS COUNT that the AMF would use next. The
/// AMF must then increment it, and sends its 8 low bits to the UE (§8.3.2). The
/// UE reads the COUNT with [`NasCount::estimate_from_low_bits`]. The EPS NAS
/// COUNTs continue those of 5GS (§8.6.1).
pub fn derive_mapped_kasme_handover(kamf: &KAmf, dl_nas_count: NasCount) -> KAsme {
    wipe::derivation(|| {
        let count = dl_nas_count.get().to_be_bytes();
        KAsme::new(&derive(kamf.as_octets(), 0x74, &[&count]))
    })
}

/// Derives KAMF' from KASME, for idle mobility from EPS (TS 33.501 Annex
/// A.15.1).
///
/// `tau_ul_nas_count` is the uplink NAS COUNT of the TRACKING AREA UPDATE
/// REQUEST inside the REGISTRATION REQUEST. The NAS COUNTs of the new 5GS
/// context start at 0.
pub fn derive_mapped_kamf_idle(kasme: &KAsme, tau_ul_nas_count: NasCount) -> KAmf {
    wipe::derivation(|| {
        let count = tau_ul_nas_count.get().to_be_bytes();
        KAmf::new(&derive(kasme.as_octets(), 0x75, &[&count]))
    })
}

/// Derives KAMF' from KASME, for a handover from EPS (TS 33.501 Annex A.15.2).
///
/// `nh` is the [`nas_eps::Nh`](crate::nas_eps::Nh) of the source MME.
pub fn derive_mapped_kamf_handover(kasme: &KAsme, nh: &crate::nas_eps::Nh) -> KAmf {
    wipe::derivation(|| KAmf::new(&derive(kasme.as_octets(), 0x76, &[nh.as_octets()])))
}

// 0x00 for idle mobility, 0x01 for a handover.
fn kamf_prime(kamf: &KAmf, direction: u8, nas_count: NasCount) -> KAmf {
    wipe::derivation(|| {
        let count = nas_count.get().to_be_bytes();
        KAmf::new(&derive(kamf.as_octets(), 0x72, &[&[direction], &count]))
    })
}

/// Derives KAMF', the new KAMF of a move to another AMF in idle mode (TS 33.501
/// Annex A.13).
///
/// `ul_nas_count` is the uplink NAS COUNT of the REGISTRATION REQUEST, on the
/// 3GPP access. The NAS COUNTs of the new context start at 0.
pub fn derive_kamf_prime_idle(kamf: &KAmf, ul_nas_count: NasCount) -> KAmf {
    kamf_prime(kamf, 0x00, ul_nas_count)
}

/// Derives KAMF', the new KAMF of an N2 handover to another AMF (TS 33.501 Annex
/// A.13).
///
/// `dl_nas_count` is the downlink NAS COUNT that the source AMF would use next,
/// on the 3GPP access. The source AMF must then increment it (§6.9.2.3.3). The
/// NAS COUNTs of the new context start at 0.
pub fn derive_kamf_prime_handover(kamf: &KAmf, dl_nas_count: NasCount) -> KAmf {
    kamf_prime(kamf, 0x01, dl_nas_count)
}

/// Derives KSN, the key of a secondary node (TS 33.501 Annex A.16).
///
/// `kgnb` is the KgNB or Kng-eNB of the master node.
///
/// `sn_counter` is 0 for the first KSN of a KgNB. Increment it for each new KSN,
/// and replace KgNB before it wraps around: the same counter gives the same key
/// (§6.10.3.1).
pub fn derive_ksn(kgnb: &KGnb, sn_counter: u16) -> KSn {
    wipe::derivation(|| {
        KSn::new(&derive(
            kgnb.as_octets(),
            0x79,
            &[&sn_counter.to_be_bytes()],
        ))
    })
}

fn checked_procedure_counter(counter: u16) -> Result<[u8; 2], SecurityError> {
    if counter == 0 {
        Err(SecurityError::InvalidParameter(
            "SoR or UPU counter: expected at least 1, found 0",
        ))
    } else {
        Ok(counter.to_be_bytes())
    }
}

/// Computes SoR-MAC-IAUSF, which protects a steering of roaming (TS 33.501
/// Annex A.17).
///
/// - `header` is the SoR header (TS 24.501 §9.11.3.51).
/// - `counter` is 1 for the first MAC of a KAUSF. The AUSF increments it for each
///   new one (§6.14.2.3).
/// - `p2` is what follows octet 22 of the SoR transparent container: the list or
///   the secured packet. `None` leaves this parameter out. `Some(&[])` is
///   different: it includes an empty one.
///
/// The UE accepts only a counter above the last one that it accepted. Compare
/// the MAC with [`constant_time_eq`](crate::constant_time_eq).
///
/// # Errors
///
/// - [`InvalidParameter`](SecurityError::InvalidParameter): the counter is 0.
/// - [`InputTooLong`](SecurityError::InputTooLong): a parameter is longer than
///   65,535 octets.
pub fn derive_sor_mac_ausf(
    kausf: &KAusf,
    header: &[u8],
    counter: u16,
    p2: Option<&[u8]>,
) -> Result<[u8; 16], SecurityError> {
    wipe::derivation(|| {
        let header = checked_parameter(header)?;
        let counter = checked_procedure_counter(counter)?;
        let kausf = kausf.as_octets();
        let full = Zeroizing::new(match p2 {
            Some(p2) => {
                let p2 = checked_parameter(p2)?;
                derive(kausf, 0x77, &[header, &counter, p2])
            }
            None => derive(kausf, 0x77, &[header, &counter]),
        });
        Ok(low_128(&full))
    })
}

/// Computes SoR-MAC-IUE, the acknowledgement of the UE (TS 33.501 Annex A.18).
///
/// `counter` is the one that came with the SoR-MAC-IAUSF. In the home network,
/// the same value is SoR-XMAC-IUE.
///
/// # Errors
///
/// [`InvalidParameter`](SecurityError::InvalidParameter) if the counter is 0.
pub fn derive_sor_mac_ue(kausf: &KAusf, counter: u16) -> Result<[u8; 16], SecurityError> {
    wipe::derivation(|| {
        let counter = checked_procedure_counter(counter)?;
        let full = Zeroizing::new(derive(kausf.as_octets(), 0x78, &[&[0x01], &counter]));
        Ok(low_128(&full))
    })
}

/// Computes UPU-MAC-IAUSF, which protects a UE parameters update (TS 33.501
/// Annex A.19).
///
/// - `upu_data` is the UE parameters update list, from octet 23 of the UPU
///   transparent container (TS 24.501 §9.11.3.53A).
/// - `counter` is 1 for the first MAC of a KAUSF. The AUSF increments it for each
///   new one (§6.15.2.2).
///
/// The UE accepts only a counter above the last one that it accepted. Compare
/// the MAC with [`constant_time_eq`](crate::constant_time_eq).
///
/// # Errors
///
/// - [`InvalidParameter`](SecurityError::InvalidParameter): the counter is 0.
/// - [`InputTooLong`](SecurityError::InputTooLong): a parameter is longer than
///   65,535 octets.
pub fn derive_upu_mac_ausf(
    kausf: &KAusf,
    upu_data: &[u8],
    counter: u16,
) -> Result<[u8; 16], SecurityError> {
    wipe::derivation(|| {
        let upu_data = checked_parameter(upu_data)?;
        let counter = checked_procedure_counter(counter)?;
        let full = Zeroizing::new(derive(kausf.as_octets(), 0x7b, &[upu_data, &counter]));
        Ok(low_128(&full))
    })
}

/// Computes UPU-MAC-IUE, the acknowledgement of the UE (TS 33.501 Annex A.20).
///
/// `counter` is the one that came with the UPU-MAC-IAUSF. In the home network,
/// the same value is UPU-XMAC-IUE.
///
/// # Errors
///
/// [`InvalidParameter`](SecurityError::InvalidParameter) if the counter is 0.
pub fn derive_upu_mac_ue(kausf: &KAusf, counter: u16) -> Result<[u8; 16], SecurityError> {
    wipe::derivation(|| {
        let counter = checked_procedure_counter(counter)?;
        let full = Zeroizing::new(derive(kausf.as_octets(), 0x7c, &[&[0x01], &counter]));
        Ok(low_128(&full))
    })
}

/// The key that [`derive_tnap_usage_key`] derives.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TnapKeyUsage {
    /// KTIPSec, for IPsec.
    Ipsec = 0x01,
    /// KTNAP, for the access point.
    Tnap = 0x02,
    /// KFT, for a fast transition.
    FastTransition = 0x03,
}

/// Derives KTIPSec, KTNAP or KFT from KTNGF (TS 33.501 Annex A.22).
///
/// `ktngf` can also be KTWIF, for KTNAP and KFT. [`derive_kn3iwf`] gives both.
pub fn derive_tnap_usage_key(ktngf: &KN3iwf, usage: TnapKeyUsage) -> KTnap {
    wipe::derivation(|| KTnap::new(&derive(ktngf.as_octets(), 0x84, &[&[usage as u8]])))
}

// The octets of an address, and how many they are.
fn ip_octets(address: IpAddr) -> ([u8; 16], usize) {
    match address {
        IpAddr::V4(address) => {
            let mut octets = [0; 16];
            octets[..4].copy_from_slice(&address.octets());
            (octets, 4)
        }
        IpAddr::V6(address) => (address.octets(), 16),
    }
}

/// Derives KIAB, the key between an IAB donor and an IAB node (TS 33.501 Annex
/// A.23).
///
/// `key` is the KgNB or the S-KgNB of the IAB node. If the donor is a secondary
/// node in 5GS, it is KSN.
pub fn derive_kiab(key: &impl NodeKey, donor: IpAddr, node: IpAddr) -> KIab {
    wipe::derivation(|| {
        let ((donor, donor_len), (node, node_len)) = (ip_octets(donor), ip_octets(node));
        let parameters = [&donor[..donor_len], &node[..node_len]];
        KIab::new(&derive(key.key_octets(), 0x83, &parameters))
    })
}

/// Derives KASME_SRVCC from KAMF, for SRVCC to UTRAN (TS 33.501 Annex A.21).
///
/// `dl_nas_count` is the downlink 5GS NAS COUNT that the AMF would use next. The
/// AMF must then increment it, and sends its 4 low bits to the UE (§J.1.2).
///
/// Pass the result to
/// [`nas_eps::derive_ck_ik_srvcc`](crate::nas_eps::derive_ck_ik_srvcc), with
/// [`NasCount::ZERO`].
pub fn derive_kasme_srvcc(kamf: &KAmf, dl_nas_count: NasCount) -> KAsme {
    wipe::derivation(|| {
        let count = dl_nas_count.get().to_be_bytes();
        KAsme::new(&derive(kamf.as_octets(), 0x7D, &[&count]))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::kdf::extract_128;
    use crate::common::sha256::hmac_sha256;

    fn count(value: u32) -> NasCount {
        NasCount::new(value).unwrap()
    }

    fn octets<const N: usize>(hexadecimal: &str) -> [u8; N] {
        hex::decode(hexadecimal).unwrap().try_into().unwrap()
    }

    /// The octets 0, 1, 2 and so on.
    fn counting() -> [u8; 32] {
        core::array::from_fn(|index| index as u8)
    }

    /// The two examples of an MNC: TS 24.501 §9.12.1, example 1, and one of
    /// three digits.
    #[cfg(feature = "alloc")]
    #[test]
    fn a_serving_network_name_has_three_digits_of_mnc() {
        for (mcc, mnc, name) in [
            ("234", "15", "5G:mnc015.mcc234.3gppnetwork.org"),
            ("310", "260", "5G:mnc260.mcc310.3gppnetwork.org"),
            ("001", "01", "5G:mnc001.mcc001.3gppnetwork.org"),
        ] {
            assert_eq!(serving_network_name(Plmn::new(mcc, mnc).unwrap()), name);
        }
    }

    #[test]
    fn access_and_handover_keys_follow_annex_a() {
        // Expected values computed independently with HMAC-SHA-256 over the
        // S strings of TS 33.501 Annex A.8, A.9, A.11, and A.12.
        let (kamf, kgnb) = (KAmf::new(&[0x5a; 32]), KGnb::new(&[0x5a; 32]));
        assert_eq!(
            hex::encode(derive_kgnb(&kamf, count(0x0102)).as_octets()),
            "4780bc81acc4eadb7cccf496e3981b7dd44840f8c99dcb09944d07fa19d4094f"
        );
        assert_eq!(
            hex::encode(derive_kn3iwf(&kamf, count(0x0102)).as_octets()),
            "ca3c93d0e70afc503dd7e7661a6b4bdb56f80ebab8358ee1b4c86d952a494fcb"
        );
        assert_eq!(
            hex::encode(derive_krrc_int(&kgnb, Algorithm::Aes).as_octets()),
            "fe7a7f2bf63c9a96fcf854c507e52227"
        );
        assert_eq!(
            hex::encode(
                derive_kng_ran_star(&kgnb, 1007, 632_628)
                    .unwrap()
                    .as_octets()
            ),
            "055073f4af9d56dedbf4a277be30de51d4c074a11c58847394e3a9af800d9b8e"
        );
        assert_eq!(
            hex::encode(
                derive_kng_ran_star_ng_enb(&kgnb, 503, 6_300)
                    .unwrap()
                    .as_octets()
            ),
            "b22d48526024fd5b8988d58b19d7bf5466e013da35c25003dd11906f926440fc"
        );
        // NH is the other key that a node derives its next key from
        let nh = Nh::new(&[0x5a; 32]);
        assert_eq!(
            derive_kng_ran_star(&nh, 1007, 632_628),
            derive_kng_ran_star(&kgnb, 1007, 632_628)
        );
    }

    /// The largest values: PCI 1007 and NR-ARFCN 3279165 (TS 38.331
    /// PhysCellId and ARFCN-ValueNR), PCI 503 and EARFCN 262143 (TS 36.331
    /// PhysCellId and ARFCN-ValueEUTRA-r9).
    #[test]
    fn a_cell_identity_or_a_frequency_out_of_range_is_an_error() {
        let key = KGnb::new(&[0x5a; 32]);
        assert!(derive_kng_ran_star(&key, 1007, 3_279_165).is_ok());
        assert_eq!(
            derive_kng_ran_star(&key, 1008, 0),
            Err(SecurityError::OutOfRange {
                field: "NR PCI",
                maximum: 1007,
                got: 1008
            })
        );
        assert_eq!(
            derive_kng_ran_star(&key, 0, 3_279_166),
            Err(SecurityError::OutOfRange {
                field: "NR-ARFCN",
                maximum: 3_279_165,
                got: 3_279_166
            })
        );
        assert!(derive_kng_ran_star_ng_enb(&key, 503, 262_143).is_ok());
        assert!(derive_kng_ran_star_ng_enb(&key, 504, 0).is_err());
        assert!(derive_kng_ran_star_ng_enb(&key, 0, 262_144).is_err());
    }

    /// TS 33.501 Table A.8-1: the algorithm type distinguishers 0x01 to
    /// 0x06, each with the identity of its algorithm, and the 128 least
    /// significant bits of the output.
    #[test]
    fn algorithm_keys_use_the_distinguishers_of_table_a_8_1() {
        let key = [0x5a; 32];
        let (kamf, kgnb, ksn) = (KAmf::new(&key), KGnb::new(&key), KSn::new(&key));
        let expected =
            |kind: u8, id: u8| *extract_128(&hmac_sha256(&key, &[0x69, kind, 0, 1, id, 0, 1]));
        for (identity, ciphering, integrity) in [
            (0, Algorithm::Null, Algorithm::Null),
            (1, Algorithm::Snow3g, Algorithm::Snow3g),
            (2, Algorithm::Aes, Algorithm::Aes),
            (3, Algorithm::Zuc, Algorithm::Zuc),
        ] {
            assert_eq!(derive_knas_enc(&kamf, ciphering), expected(0x01, identity));
            assert_eq!(derive_knas_int(&kamf, integrity), expected(0x02, identity));
            assert_eq!(derive_krrc_enc(&kgnb, ciphering), expected(0x03, identity));
            assert_eq!(derive_krrc_int(&kgnb, integrity), expected(0x04, identity));
            assert_eq!(derive_kup_enc(&kgnb, ciphering), expected(0x05, identity));
            assert_eq!(derive_kup_int(&kgnb, integrity), expected(0x06, identity));
            // A secondary node derives its keys from KSN in the same way
            assert_eq!(derive_krrc_enc(&ksn, ciphering), expected(0x03, identity));
            assert_eq!(derive_kup_int(&ksn, integrity), expected(0x06, identity));
        }
    }

    #[test]
    fn kasme_srvcc_uses_fc_0x7d_and_the_downlink_count() {
        let kamf = KAmf::new(&[0x5a; 32]);
        assert_eq!(
            derive_kasme_srvcc(&kamf, count(0x0102)),
            hmac_sha256(
                kamf.as_octets(),
                &[0x7d, 0x00, 0x00, 0x01, 0x02, 0x00, 0x04]
            )
        );
    }

    /// TS 33.501 Annex A.14 and A.15: FC 0x73 to 0x76, then a NAS COUNT of four
    /// octets, or an NH of 32, and its length.
    #[test]
    fn interworking_keys_take_the_s_of_annex_a_14_and_a_15() {
        let key = counting();
        let (kamf, kasme) = (KAmf::new(&key), KAsme::new(&key));
        let count = count(0x0012_3456);
        let s = |fc: u8| [fc, 0x00, 0x12, 0x34, 0x56, 0x00, 0x04];
        assert_eq!(
            derive_mapped_kasme_idle(&kamf, count),
            hmac_sha256(&key, &s(0x73))
        );
        assert_eq!(
            derive_mapped_kasme_handover(&kamf, count),
            hmac_sha256(&key, &s(0x74))
        );
        assert_eq!(
            derive_mapped_kamf_idle(&kasme, count),
            hmac_sha256(&key, &s(0x75))
        );
        let nh = crate::nas_eps::Nh::new(&[0x5a; 32]);
        let mut s = [0x5a; 35];
        (s[0], s[33], s[34]) = (0x76, 0x00, 0x20);
        assert_eq!(
            derive_mapped_kamf_handover(&kasme, &nh),
            hmac_sha256(&key, &s)
        );
    }

    #[test]
    fn interworking_keys_match_another_implementation() {
        // KAMF is the one of the 5G AKA chain below. TS 33.501 Annex A has no
        // test data for A.14 and A.15: the expected values are those that
        // `tests/interworking_keys.py` derives with the HMAC-SHA-256 of
        // Python's standard library, over S strings written octet by octet.
        use crate::nas_eps::{derive_kenb, derive_nh as derive_eps_nh};
        let kamf = "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4";
        let kamf = KAmf::new(&octets(kamf));

        // Idle mobility to EPS (§8.5.2, §8.6.1): KASME' of the uplink 5G NAS
        // COUNT that protects the TAU REQUEST
        let kasme_idle = derive_mapped_kasme_idle(&kamf, count(0x00a1_b2c3));
        assert_eq!(
            hex::encode(kasme_idle.as_octets()),
            "a1bea5f001417abdc05e3fc6bc85f1618f91668373365354700e2ea543b68441"
        );

        // Handover to EPS (§8.3.2): KASME' of the downlink 5G NAS COUNT, KeNB
        // at the uplink NAS COUNT 2^32 - 1, then NH twice for NCC 2
        let kasme_ho = derive_mapped_kasme_handover(&kamf, count(0x0003_0201));
        assert_eq!(
            hex::encode(kasme_ho.as_octets()),
            "c722847e47f812639563a633db6dead66f91771ee496f91aa9b229a2257a18b8"
        );
        let kenb = derive_kenb(&kasme_ho, AccessKeyCount::HandoverWithNewKey);
        assert_eq!(
            hex::encode(kenb.as_octets()),
            "240e9bb04bf57fed420f6da4be255e6e142766cce260596b33b85c7a7f973aee"
        );
        let nh_1 = derive_eps_nh(&kasme_ho, &kenb);
        assert_eq!(
            hex::encode(nh_1.as_octets()),
            "248ae0c19a0c57b634c2722ca1927fe725e812cdcf558e8b5c7916a74b7eef8b"
        );
        let nh_2 = derive_eps_nh(&kasme_ho, &nh_1);
        assert_eq!(
            hex::encode(nh_2.as_octets()),
            "b25a19bf07ea3c4358bfcd1a2e547aeaa5baa87f63b13ffe77115c5b6e196cce"
        );

        // Idle mobility back to 5GS (§8.2, §8.6.2): KAMF' of the uplink EPS NAS
        // COUNT of the TAU REQUEST that the REGISTRATION REQUEST has
        let kamf_idle = derive_mapped_kamf_idle(&kasme_idle, count(0x0102));
        assert_eq!(
            hex::encode(kamf_idle.as_octets()),
            "e6d9310ca42b930137bda3784d61c16fd1753d5d342af02998df9dd59cd37261"
        );

        // Handover back to 5GS (§8.4.2): KAMF' of the next NH of the source
        // MME (NCC 3), the temporary KgNB at the uplink NAS COUNT 2^32 - 1,
        // and the NH that the AMF keeps for NCC 1
        let nh_3 = derive_eps_nh(&kasme_ho, &nh_2);
        assert_eq!(
            hex::encode(nh_3.as_octets()),
            "ded8ae70ee0547222d73008bc3665f007d627e63f38f372bd48e233e7a155951"
        );
        let kamf_ho = derive_mapped_kamf_handover(&kasme_ho, &nh_3);
        assert_eq!(
            hex::encode(kamf_ho.as_octets()),
            "b8ef6f8a87d2ef16b0b40a9e3f71bdfd224b5f1e0e5a515e260132606767b357"
        );
        let kgnb = derive_kgnb(&kamf_ho, AccessKeyCount::HandoverWithNewKey);
        assert_eq!(
            hex::encode(kgnb.as_octets()),
            "3ddf3673cdefc1fbe6befe4a0ee371efd0b22c9d7d93ed0467b85946584e011c"
        );
        assert_eq!(
            hex::encode(derive_nh(&kamf_ho, &kgnb).as_octets()),
            "387f2654a85f4a599ea9366f20e405dcf34e6f04f88b1892d90d42d5c769d531"
        );
    }

    #[test]
    fn four_handovers_chain_the_mapped_keys() {
        // Handovers to EPS, to 5GS, to EPS and to 5GS again with no
        // authentication, each mapping the context that the one before
        // mapped (§8.3.1, §8.4.1), so that a key of each hop is a function of
        // the whole chain. The expected values are those that
        // `tests/interworking_keys.py` derives apart from the crate.
        use crate::nas_eps::{derive_kenb, derive_nh as derive_eps_nh};
        let kamf = "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4";
        let kamf = KAmf::new(&octets(kamf));
        // Hop 1, to EPS: KASME' of the downlink 5G NAS COUNT, and the NH of
        // its NCC 2.
        let kasme = derive_mapped_kasme_handover(&kamf, count(0x0003_0201));
        let kenb = derive_kenb(&kasme, AccessKeyCount::HandoverWithNewKey);
        let nh_2 = derive_eps_nh(&kasme, &derive_eps_nh(&kasme, &kenb));
        // Hop 2, to 5GS: KAMF' of the next NH of the MME (NCC 3).
        let kamf_2 = derive_mapped_kamf_handover(&kasme, &derive_eps_nh(&kasme, &nh_2));
        // Hop 3, to EPS: KASME'' of KAMF' and the downlink NAS COUNT of its
        // NAS container, KeNB at 2^32 - 1, then NH for NCC 2 and 3.
        let kasme_3 = derive_mapped_kasme_handover(&kamf_2, count(1));
        assert_eq!(
            hex::encode(kasme_3.as_octets()),
            "b258829e7dfdc27e3e7a59c536679d8d0912a1e9862a7d8bc63f75fb6a25f2c6"
        );
        let kenb_3 = derive_kenb(&kasme_3, AccessKeyCount::HandoverWithNewKey);
        assert_eq!(
            hex::encode(kenb_3.as_octets()),
            "632b8dba3c48ea24ec1adb2ba52e7c13600057b9ab4de210d2991b537c180aa3"
        );
        let nh_3_2 = derive_eps_nh(&kasme_3, &derive_eps_nh(&kasme_3, &kenb_3));
        assert_eq!(
            hex::encode(nh_3_2.as_octets()),
            "eb11c04439da416fa52f03c5c22dd9a86fe56d428aab7ac57e36708a5f574bb5"
        );
        let nh_3_3 = derive_eps_nh(&kasme_3, &nh_3_2);
        assert_eq!(
            hex::encode(nh_3_3.as_octets()),
            "eeeb2558422a477fbdd8a5750db2c91ded7fe774d7b1dcc764eed5552d0e7149"
        );
        // Hop 4, to 5GS: the KAMF of that NH, and its temporary KgNB at the
        // uplink NAS COUNT 2^32 - 1.
        let kamf_4 = derive_mapped_kamf_handover(&kasme_3, &nh_3_3);
        assert_eq!(
            hex::encode(kamf_4.as_octets()),
            "2c0a600bbd57d8e01edd0b49c560c27729cea202ceb78a1ef88e90e44616d757"
        );
        assert_eq!(
            hex::encode(derive_kgnb(&kamf_4, AccessKeyCount::HandoverWithNewKey).as_octets()),
            "666955f12d7b4c8d10f15183a1e3a39e45e2c0f5d9e40a9925a31b001ed248f3"
        );
    }

    #[test]
    fn release_19_annex_a_missing_entry_vectors() {
        let key = counting();
        let (kamf, kgnb, kausf) = (KAmf::new(&key), KGnb::new(&key), KAusf::new(&key));
        assert_eq!(
            hex::encode(derive_kamf_prime_handover(&kamf, count(0x0012_3456)).as_octets()),
            "efe7440adf3f3ee4182cb1d78c0b9a7fcc20451a9cd572fa3b1a0ebc195b3f61"
        );
        assert_eq!(
            derive_kamf_prime_idle(&kamf, count(0x0012_3456)),
            hmac_sha256(&key, &[0x72, 0x00, 0, 1, 0x00, 0x12, 0x34, 0x56, 0, 4])
        );
        assert_eq!(
            hex::encode(derive_ksn(&kgnb, 0x1234).as_octets()),
            "2411a7d723a135f48666c2bfe081713f9e2de6fa3f29830ae470ebe1dacdfb60"
        );
        assert_eq!(
            hex::encode(derive_sor_mac_ausf(&kausf, &[1, 2], 1, Some(&[0xaa, 0xbb])).unwrap()),
            "6fcf7ef205010336dcc5d7877fe3a68b"
        );
        // Without a list, there is no third parameter
        assert_eq!(
            hex::encode(derive_sor_mac_ausf(&kausf, &[1, 2], 1, None).unwrap()),
            "701f0080ff65e71455a73bd44f4af2f4"
        );
        assert_eq!(
            hex::encode(derive_sor_mac_ue(&kausf, 1).unwrap()),
            "4a67dd7f904e7c8f668238aa702c4a9f"
        );
        assert_eq!(
            hex::encode(derive_upu_mac_ausf(&kausf, &[0xaa, 0xbb, 0xcc], 1).unwrap()),
            "7c7d2cb5d4ca23c2f41ab3bb5d56f01a"
        );
        assert_eq!(
            hex::encode(derive_upu_mac_ue(&kausf, 1).unwrap()),
            "c954bbe60cbf81b3be14051c2b21116c"
        );
        assert!(derive_sor_mac_ue(&kausf, 0).is_err());
        assert!(derive_upu_mac_ue(&kausf, 0).is_err());
        let kn3iwf = KN3iwf::new(&key);
        for (usage, expected) in [
            (
                TnapKeyUsage::Ipsec,
                "c25821c31c7451e77c344846cde14d9fdc7bab10b9151415aa5f3461dad781a3",
            ),
            (
                TnapKeyUsage::Tnap,
                "e48d2dc6124f0e92b6555b56e2c6557ff0cd734c9297a15f41a92a15409713df",
            ),
            (
                TnapKeyUsage::FastTransition,
                "495d8c0b61d9f987497bc6b0f71f5f18fd7314a9601bbb9a051c780d77164757",
            ),
        ] {
            let key = derive_tnap_usage_key(&kn3iwf, usage);
            assert_eq!(hex::encode(key.as_octets()), expected);
        }
        for (donor, node, expected) in [
            (
                "192.0.2.1",
                "198.51.100.2",
                "57474ba433a9a48e72743db190442669bd5f48d0a45e209f774cb95532a10461",
            ),
            (
                "2001:db8::1",
                "2001:db8::2",
                "71d3d61a09c4b6cf2898820ce3ccff4c20923601b7da0b05e2dfb361b4259183",
            ),
        ] {
            let (donor, node) = (donor.parse().unwrap(), node.parse().unwrap());
            let kiab = derive_kiab(&kgnb, donor, node);
            assert_eq!(hex::encode(kiab.as_octets()), expected);
            // KSN, for a donor that is a secondary node
            assert_eq!(derive_kiab(&KSn::new(&key), donor, node), kiab);
        }
    }

    /// TS 33.501 §6.6.4.3 and §6.10.3.2: an ng-eNB uses Annex A.7 of TS 33.401,
    /// with Kng-eNB or KSN as KeNB. The expected values were computed with
    /// HMAC-SHA-256 over the S strings of that annex.
    #[test]
    fn an_ng_enb_derives_its_keys_as_an_enb() {
        use crate::nas_eps::{self, KEnb};
        let aes = Algorithm::Aes;
        let (kng_enb, ksn) = (KGnb::new(&counting()), KSn::new(&counting()));
        for key in [KEnb::from(&kng_enb), KEnb::from(&ksn)] {
            let keys = [
                *nas_eps::derive_krrc_enc(&key, aes).as_octets(),
                *nas_eps::derive_krrc_int(&key, aes).as_octets(),
                *nas_eps::derive_kup_enc(&key, aes).as_octets(),
                *nas_eps::derive_kup_int(&key, aes).as_octets(),
            ];
            assert_eq!(
                keys.map(hex::encode),
                [
                    "5ea1563fbcf3ac8c3da0faa0e393c679",
                    "36d056711374005dc6d5656b68093540",
                    "98143e59ac7de4633d6e2b8e9bed4e53",
                    "8c2eca777c60c96956909df22664d3b8",
                ]
            );
        }
        // Annex A.8 of TS 33.501, for a gNB, gives other keys
        assert_ne!(
            derive_krrc_int(&kng_enb, aes).as_octets(),
            nas_eps::derive_krrc_int(&KEnb::from(&kng_enb), aes).as_octets()
        );
    }

    #[test]
    fn kgnb_accepts_all_ones_mobility_sentinel() {
        let kamf = KAmf::new(&counting());
        assert_eq!(
            hex::encode(derive_kgnb(&kamf, AccessKeyCount::HandoverWithNewKey).as_octets()),
            "ad824bf330fd0ac91c5bcffe66ac497d549711f555849c1114b06d969191d2df"
        );
        // 2^32 - 1 in the COUNT parameter, and the access type of 3GPP
        assert_eq!(
            derive_kgnb(&kamf, AccessKeyCount::HandoverWithNewKey),
            hmac_sha256(
                kamf.as_octets(),
                &[0x6e, 0xff, 0xff, 0xff, 0xff, 0, 4, 0x01, 0, 1]
            )
        );
    }

    #[test]
    fn hres_star_matches_independent_sha256_probe() {
        let rand = Rand::new(&core::array::from_fn(|index| index as u8));
        let res_star = ResStar::new(&core::array::from_fn(|index| 0x20 + index as u8));
        assert_eq!(
            hex::encode(compute_hres_star(&rand, &res_star).as_octets()),
            "acc5770d8e61512db590e08855d7ad43"
        );
        // HXRES* is the same hash, of the value that the network expects
        let xres_star = XresStar::new(res_star.as_octets());
        assert_eq!(
            compute_hxres_star(&rand, &xres_star).as_octets(),
            compute_hres_star(&rand, &res_star).as_octets()
        );
    }

    fn autn(sqn_xor_ak: [u8; 6]) -> Autn {
        let mut autn = [0; 16];
        autn[..6].copy_from_slice(&sqn_xor_ak);
        // The AMF field and the MAC, which no derivation takes
        autn[6..].copy_from_slice(&[0x80, 0x00, 1, 2, 3, 4, 5, 6, 7, 8]);
        Autn::new(&autn)
    }

    #[test]
    fn kausf_uses_fc_6a() {
        let (ck, ik) = (Ck::new(&[0; 16]), Ik::new(&[0x11; 16]));
        let sn = b"5G:mnc093.mcc208.3gppnetwork.org";
        assert_eq!(
            hex::encode(
                derive_kausf(&ck, &ik, sn, &autn([1, 2, 3, 4, 5, 6]))
                    .unwrap()
                    .as_octets()
            ),
            "8e71503f94996eabee6ed9cec7ace8d6f31c1883f969330a9d72140cce5b5d16"
        );
    }

    /// - A parameter that is too long for the two octets of its length
    ///   (TS 33.220 Annex B.2).
    /// - A RES that does not have 4 to 16 octets (TS 33.102 §6.3.7).
    /// - An ABBA that does not have 2 to 255 octets (TS 24.501 §9.11.3.10).
    #[test]
    fn inputs_that_the_kdf_cannot_take_are_errors() {
        let (ck, ik, rand) = (Ck::new(&[0; 16]), Ik::new(&[0; 16]), Rand::new(&[0; 16]));
        let too_long = vec![b'a'; 65536];
        let refused = SecurityError::InputTooLong {
            maximum: 65535,
            got: 65536,
        };
        assert_eq!(
            derive_kausf(&ck, &ik, &too_long, &autn([0; 6])).unwrap_err(),
            refused
        );
        assert_eq!(
            derive_kseaf(&KAusf::new(&[0; 32]), &too_long).unwrap_err(),
            refused
        );
        assert_eq!(
            compute_xres_star(&ck, &ik, &too_long, &rand, &[0; 8]).unwrap_err(),
            refused
        );
        for length in [0, 3, 17] {
            assert_eq!(
                compute_xres_star(&ck, &ik, b"5G:x", &rand, &vec![0; length]).unwrap_err(),
                SecurityError::InvalidParameter("RES or XRES: expected 4 to 16 octets")
            );
            assert!(compute_res_star(&ck, &ik, b"5G:x", &rand, &vec![0; length]).is_err());
        }
        for length in [4, 16] {
            assert!(compute_xres_star(&ck, &ik, b"5G:x", &rand, &vec![0; length]).is_ok());
        }

        let (kseaf, supi) = (KSeaf::new(&[0; 32]), "208930000000001");
        for length in [0, 1, 256] {
            assert_eq!(
                derive_kamf(&kseaf, supi, &vec![0; length]).unwrap_err(),
                SecurityError::InvalidParameter("ABBA: expected 2 to 255 octets")
            );
        }
        assert!(derive_kamf(&kseaf, supi, &[0; 255]).is_ok());
    }

    #[test]
    fn five_g_aka_key_chain_matches_another_implementation() {
        // CK, IK, RES, RAND, and SQN XOR AK are the MILENAGE outputs of
        // TS 35.208 test set 1. TS 33.501 Annex A has no test data: the
        // expected values are those that `tests/five_g_aka_chain.py`
        // derives with the HMAC-SHA-256 of Python's standard library over
        // the S strings of Annex A.2 to A.10.
        let ck = Ck::new(&octets("b40ba9a3c58b2a05bbf0d987b21bf8cb"));
        let ik = Ik::new(&octets("f769bcd751044604127672711c6d3441"));
        let rand = Rand::new(&octets("23553cbe9637a89d218ae64dae47bf35"));
        let res = hex::decode("a54211d5e3ba50bf").unwrap();
        let autn = autn([0x55, 0xf3, 0x28, 0xb4, 0x35, 0x77]);
        let sn = b"5G:mnc093.mcc208.3gppnetwork.org";

        let kausf = derive_kausf(&ck, &ik, sn, &autn).unwrap();
        assert_eq!(
            hex::encode(kausf.as_octets()),
            "f2e35260f85194d4f891504d02111e56689ac23dd393bee3abbcc5bfbc013ef9"
        );
        let xres_star = compute_xres_star(&ck, &ik, sn, &rand, &res).unwrap();
        assert_eq!(
            hex::encode(xres_star.as_octets()),
            "5cc9527f4d21c43bee83a15443acf1c4"
        );
        let hxres_star = compute_hxres_star(&rand, &xres_star);
        assert_eq!(
            hex::encode(hxres_star.as_octets()),
            "6970075e3c8245fdc2073003cf166279"
        );
        // The UE computes the same RES*, and the two sides accept it
        let res_star = compute_res_star(&ck, &ik, sn, &rand, &res).unwrap();
        assert!(xres_star.accepts(&res_star));
        assert!(hxres_star.accepts(&compute_hres_star(&rand, &res_star)));
        assert!(!xres_star.accepts(&ResStar::new(&[0; 16])));
        assert!(!hxres_star.accepts(&HresStar::new(&[0; 16])));

        let kseaf = derive_kseaf(&kausf, sn).unwrap();
        assert_eq!(
            hex::encode(kseaf.as_octets()),
            "cfddde483bd1318a412e98870f556410905be4fb7500abed93ee16af71bbb3fa"
        );
        let kamf = derive_kamf(&kseaf, "208930000000001", &[0x00, 0x00]).unwrap();
        assert_eq!(
            hex::encode(kamf.as_octets()),
            "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4"
        );
        assert_eq!(
            hex::encode(derive_knas_enc(&kamf, Algorithm::Aes).as_octets()),
            "f47ae570afde775373d1b313d2176f54"
        );
        assert_eq!(
            hex::encode(derive_knas_int(&kamf, Algorithm::Aes).as_octets()),
            "28ddb5356880149b9fee22f2367522a4"
        );
        let kgnb = derive_kgnb(&kamf, NasCount::ZERO);
        assert_eq!(
            hex::encode(kgnb.as_octets()),
            "c18166e13cfde1dea842c708f6e0b3372b6896664df4e865c0c78bd270852005"
        );
        let nh = derive_nh(&kamf, &kgnb);
        assert_eq!(
            hex::encode(nh.as_octets()),
            "383c6b76bf2a99aa2ca4c5136d4122a2b942301f0b9e07439786939cd30c4a4b"
        );
        // The next NH comes from the one before it
        assert_ne!(derive_nh(&kamf, &nh), nh);
    }

    /// TS 33.501 Annex A.7.0: P0 of the derivation of KAMF is the SUPI. For
    /// an IMSI, it has the digits only (TS 23.003 §2.2). The service based
    /// interfaces write `imsi-` in front.
    ///
    /// The keys are those that Open5GS (`ogs_kdf_kausf_5gs`,
    /// `ogs_kdf_kseaf`, `ogs_kdf_kamf`, v2.7.6) and Python's `hmac` give
    /// for the IMSI 274012001002086 of TS 33.501 Annex C.4, computed apart
    /// from this crate. 0.2.0 took the SUPI as a string, and gave another
    /// KAMF for `imsi-274012001002086`.
    #[cfg(feature = "alloc")]
    #[test]
    fn kamf_takes_the_identity_of_a_supi_in_either_form() {
        use oxirush_utils::identity::Supi;
        let ck = Ck::new(&octets("5dbdbb2954e8f3cde665b046179a5098"));
        let ik = Ik::new(&octets("59a92d3b476a0443487055cf88b2307b"));
        let sn = b"5G:mnc012.mcc274.3gppnetwork.org";
        let autn = autn(octets("33484dc2136b"));
        let kausf = derive_kausf(&ck, &ik, sn, &autn).unwrap();
        assert_eq!(
            hex::encode(kausf.as_octets()),
            "f26e74228b5c31f23ee1cf0bc19ffbf9bffbb634f669735269d1ca078ee5b665"
        );
        let kseaf = derive_kseaf(&kausf, sn).unwrap();
        assert_eq!(
            hex::encode(kseaf.as_octets()),
            "e51039fe94eee5044488cde4ffd610ece389153baf7f6736ef41d998df11a149"
        );
        let kamf = "1df794e8213a60c9a9c80e4eb0d6132f86275620f455b323832d859dda7d7dfb";
        for supi in [
            Supi::imsi("274012001002086").unwrap(),
            "imsi-274012001002086".parse::<Supi>().unwrap(),
        ] {
            assert_eq!(
                hex::encode(
                    derive_kamf(&kseaf, supi.identity(), &[0, 0])
                        .unwrap()
                        .as_octets()
                ),
                kamf
            );
        }
        // With `imsi-`, it would be another KAMF
        let error = derive_kamf(&kseaf, "imsi-274012001002086", &[0, 0]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid SUPI: expected the digits of the IMSI, without imsi- in front"
        );
        // A username may start so
        assert!(derive_kamf(&kseaf, "imsi-1@example.com", &[0, 0]).is_ok());
        // A network specific identifier is its NAI, without `nai-`
        let nai = "nai-user17@example.com".parse::<Supi>().unwrap();
        assert_eq!(
            derive_kamf(&kseaf, nai.identity(), &[0, 0]).unwrap(),
            hmac_sha256(
                kseaf.as_octets(),
                b"\x6duser17@example.com\x00\x12\x00\x00\x00\x02"
            )
        );
    }
}
