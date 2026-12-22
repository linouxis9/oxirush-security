# oxirush-security

[![Crates.io](https://img.shields.io/crates/v/oxirush-security.svg)](https://crates.io/crates/oxirush-security)
[![Documentation](https://docs.rs/oxirush-security/badge.svg)](https://docs.rs/oxirush-security)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Security for 4G and 5G NAS in Rust: authentication, key derivation, integrity,
ciphering and SUCI.

```rust
use oxirush_security::identity::Algorithm;
use oxirush_security::nas_5gs::{
    KAmf, NasConnection, derive_knas_enc, derive_knas_int, nas_cipher, nas_mac,
};
use oxirush_security::{Direction, NasCount};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // KAMF, the key of the AMF, as the 5G AKA example below derives it
    let k_amf = "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4";
    let k_amf = KAmf::from_slice(&hex::decode(k_amf)?)?;

    // The NAS keys of the algorithms that the AMF selected
    let (nea2, nia2) = (Algorithm::Aes, Algorithm::Aes);
    let k_nas_enc = derive_knas_enc(&k_amf, nea2);
    let k_nas_int = derive_knas_int(&k_amf, nia2);
    assert_eq!(hex::encode(k_nas_enc.as_octets()), "f47ae570afde775373d1b313d2176f54");
    assert_eq!(hex::encode(k_nas_int.as_octets()), "28ddb5356880149b9fee22f2367522a4");

    // An uplink SECURITY MODE COMPLETE on 3GPP access with NAS COUNT 0: cipher
    // it, then compute the MAC over the sequence number and the ciphertext
    let (count, access, uplink) = (NasCount::ZERO, NasConnection::ThreeGpp, Direction::Uplink);
    let mut message = [0x7e, 0x00, 0x5e];
    nas_cipher(&k_nas_enc, count, access, uplink, &mut message, nea2);
    let protected = [&[count.sequence_number()][..], &message].concat();
    let mac = nas_mac(&k_nas_int, count, access, uplink, &protected, nia2);
    assert_eq!((hex::encode(message), mac), ("b57dc8".to_string(), 0x6d23_a0b3));
    Ok(())
}
```

- **NAS protection**: SNOW 3G, AES and ZUC, in 4G and 5G.
- **Authentication**: MILENAGE, 5G AKA, EPS AKA and the keys of EAP-AKA', on the
  network side and on the UE side.
- **Key derivation**: TS 33.501 Annex A and TS 33.401 Annex A, handovers and moves
  between 4G and 5G included.
- **SUCI**: null scheme, Profile A and Profile B.
- Keys are wiped when they are dropped, and each key has its own type.
- `no_std`, without an allocator unless a feature needs one.

## Terms

| Term | Meaning |
|------|---------|
| NAS | The protocol between a phone (UE) and the core network |
| AMF, MME | The function of the core network that talks NAS, in 5G and in 4G. `Amf` in the code is something else: a field of the authentication |
| UDM, AUSF, SEAF | The functions of a 5G authentication. The UDM makes the challenge, the AUSF checks the answer, and the SEAF, a part of the AMF, gets a key from the AUSF |
| K, OPc | The secrets of a subscriber, in its USIM and in its home network |
| AKA | The authentication. The network sends a challenge (RAND, AUTN), and the UE answers with RES or RES\* |
| SQN | The sequence number in a challenge, which stops replays |
| CK, IK | The first two keys that the authentication gives |
| KAMF, KASME | The key of the AMF or the MME. The NAS keys are derived from it |
| Security context | The keys, the algorithms and the NAS COUNTs that a UE and the network share |
| NAS COUNT | The counter of the messages in one direction. A message carries its low 8 bits, the sequence number. 5G has a pair for 3GPP access (its radio) and one for non-3GPP access, such as Wi-Fi |
| NH, NCC | A key for the next handover, and the counter that says which one it is |
| MAC | The octets that prove that a message was not changed: 32 bits for a NAS message, 64 in an AUTN or an AUTS |
| NEA, NIA; EEA, EIA | The ciphering and integrity algorithms, in 5G and in 4G. Number 1 is SNOW 3G, 2 is AES and 3 is ZUC |
| SUPI, SUCI | The permanent identity of a subscriber, and its concealed form |

## Installation

Version 0.6 is not released yet. Until then, take it from Git:

```toml
[dependencies]
oxirush-security = { git = "https://github.com/linouxis9/oxirush-security", features = ["suci", "batch"] }
hex = "0.4" # only for the examples of this page
```

| Feature | Adds | Needs |
|---------|------|-------|
| none | Everything that is not below | Nothing: `no_std`, no allocator |
| `std` (default) | CPU detection on AArch64 systems other than Linux, Android and Apple's; `alloc` | The standard library |
| `alloc` | Functions that return a `Vec` or a `String` | An allocator |
| `suci` | SUCI, concealed and read back | `alloc`, and random numbers from `getrandom` |
| `batch` | Many messages or subscribers in one call | Nothing |
| `idna` | Checks of internationalized realms and usernames in a SUPI | `suci` |

For `no_std`, add `default-features = false`.

The minimum supported Rust version is 1.88. With Rust 1.88 and Cargo's resolver 2, the
default before edition 2024, run `cargo update -p aes --precise 0.9.2`.

## Check and decipher a NAS message

This is the receiving side of the first example. A wrong key, NAS COUNT or direction, or a
changed message, gives another MAC and no error: always compare the MAC first.

```rust
use oxirush_security::identity::Algorithm;
use oxirush_security::nas_5gs::{KNasEnc, KNasInt, NasConnection, nas_cipher, nas_mac};
use oxirush_security::{Direction, NasCount, constant_time_eq};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let k_nas_enc = KNasEnc::from_slice(&hex::decode("f47ae570afde775373d1b313d2176f54")?)?;
    let k_nas_int = KNasInt::from_slice(&hex::decode("28ddb5356880149b9fee22f2367522a4")?)?;
    let (nea2, nia2) = (Algorithm::Aes, Algorithm::Aes);

    // From the received message: the MAC, the sequence number, the ciphered part
    let (received_mac, sequence_number) = (0x6d23_a0b3_u32, 0);
    let mut message = [0xb5, 0x7d, 0xc8];

    // A message carries only the low 8 bits of its NAS COUNT. `estimate` finds the
    // rest from the lowest that you still accept: 0 in a new security context
    let lowest = NasCount::ZERO;
    let count = lowest.estimate(sequence_number)?;
    let (access, uplink) = (NasConnection::ThreeGpp, Direction::Uplink);

    let protected = [&[sequence_number][..], &message].concat();
    let mac = nas_mac(&k_nas_int, count, access, uplink, &protected, nia2);
    let right = constant_time_eq(&mac.to_be_bytes(), &received_mac.to_be_bytes());
    assert!(right);

    // Decipher, and keep the next NAS COUNT as the new lowest. After 2^24 - 1, `next`
    // is an error: the security context is used up
    nas_cipher(&k_nas_enc, count, access, uplink, &mut message, nea2);
    assert_eq!(message, [0x7e, 0x00, 0x5e]);
    let lowest = count.next()?;
    assert_eq!(lowest.get(), 1);
    Ok(())
}
```

The whole message is `7e 02`, the MAC (high octet first), the sequence number and the
ciphered part. A SECURITY MODE COMPLETE has `7e 04` in front: `7e04 6d23a0b3 00 b57dc8`.
[oxirush-nas](https://github.com/linouxis9/oxirush-nas) does all this for you.

## Protect several messages of one UE

A context keeps the key and what AES computes from it. This saves time on a processor
with the AES instructions. A context serves both directions.

Never use a NAS COUNT twice with the same key, access and direction: the two messages would
reveal each other.

```rust
use oxirush_security::identity::Algorithm;
use oxirush_security::nas_5gs::{KNasEnc, KNasInt, NasConnection};
use oxirush_security::{CipheringContext, Direction, IntegrityContext, NasCount};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The contexts of a UE, made once, when its NAS keys are derived
    let ciphering = CipheringContext::new(&KNasEnc::new(&[0x11; 16]), Algorithm::Aes);
    let integrity = IntegrityContext::new(&KNasInt::new(&[0x44; 16]), Algorithm::Aes);
    let (access, downlink) = (NasConnection::ThreeGpp, Direction::Downlink);

    // A CONFIGURATION UPDATE COMMAND and an IDENTITY REQUEST. Each downlink message
    // takes the next NAS COUNT
    let mut count = NasCount::new(7)?;
    let mut sent = Vec::new();
    for plain in [[0x7e, 0x00, 0x54, 0xd1], [0x7e, 0x00, 0x5b, 0x01]] {
        let mut message = [&[count.sequence_number()][..], &plain].concat();
        ciphering.cipher(count, access, downlink, &mut message[1..]);
        let mac = integrity.mac(count, access, downlink, &message);
        sent.push((count.get(), mac, hex::encode(&message)));
        count = count.next()?;
    }
    assert_eq!(
        sent,
        [(7, 0xf919_ae24, "076b4a2c86".to_string()), (8, 0x8f58_64c9, "08cc23863f".to_string())],
    );
    Ok(())
}
```

## Protect messages in 4G

The functions are in `nas_eps`. They take no `NasConnection`, because 4G has only one.

```rust
use oxirush_security::identity::{Algorithm, Plmn};
use oxirush_security::nas_eps::{
    derive_kasme, derive_knas_enc, derive_knas_int, nas_cipher, nas_mac,
    service_request_short_mac,
};
use oxirush_security::{Autn, Ck, Direction, Ik, NasCount};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // KASME from CK, IK, the serving network and the AUTN, then the NAS keys
    let (ck, ik, autn) = (Ck::new(&[0x11; 16]), Ik::new(&[0x22; 16]), Autn::new(&[0; 16]));
    let kasme = derive_kasme(&ck, &ik, Plmn::new("208", "93")?, &autn);
    let (eea2, eia2) = (Algorithm::Aes, Algorithm::Aes);
    let (knas_enc, knas_int) = (derive_knas_enc(&kasme, eea2), derive_knas_int(&kasme, eia2));

    // An uplink SECURITY MODE COMPLETE with NAS COUNT 0
    let (count, uplink) = (NasCount::ZERO, Direction::Uplink);
    let mut message = [0x07, 0x5e];
    nas_cipher(&knas_enc, count, uplink, &mut message, eea2);
    let protected = [&[count.sequence_number()][..], &message].concat();
    let mac = nas_mac(&knas_int, count, uplink, &protected, eia2);
    assert_eq!((hex::encode(message), mac), ("b012".to_string(), 0x1d77_0428));

    // The short MAC of a SERVICE REQUEST with NAS COUNT 1. The first octet is 0xc7.
    // The second has KSI 0 and sequence number 1
    let next = count.next()?;
    let short_mac = service_request_short_mac(&knas_int, next, 0xc7, 0x01, eia2)?;
    assert_eq!(short_mac, 0x7e95);
    Ok(())
}
```

## Run 5G AKA

This runs both sides, from K to KAMF, with the subscriber of TS 35.208 test set 1.
`answer_challenge` checks the MAC, the separation bit and the SQN, as a UE must.

```rust
use oxirush_security::Rand;
use oxirush_security::identity::{Plmn, Supi};
use oxirush_security::milenage::{Amf, ChallengeAnswer, K, Milenage, Opc, Sqn};
use oxirush_security::nas_5gs::{
    compute_hxres_star, derive_kamf, derive_kausf, derive_kseaf, serving_network_name,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let k = K::from_slice(&hex::decode("465b5ce8b199b49faa5f0a2ee238a6bc")?)?;
    let opc = Opc::from_slice(&hex::decode("cd63cb71954a9f4e48a5994e37a02baf")?)?;
    let subscriber = Milenage::new(&k, &opc);
    let rand = Rand::from_slice(&hex::decode("23553cbe9637a89d218ae64dae47bf35")?)?;
    let (sqn, amf) = (Sqn::try_from(0xff9b_b4d0_b607)?, Amf::new(&[0xb9, 0xb9]));
    // 5G:mnc093.mcc208.3gppnetwork.org: another name gives other keys, not an error
    let sn_name = serving_network_name(Plmn::new("208", "93")?);
    let sn_name = sn_name.as_bytes();

    // UDM: the authentication vector of MILENAGE, then KAUSF and XRES*
    let vector = subscriber.authentication_vector(&rand, &sqn, &amf);
    let k_ausf = derive_kausf(vector.ck(), vector.ik(), sn_name, vector.autn())?;
    let xres_star = vector.xres_star(sn_name)?;
    assert_eq!(hex::encode(vector.autn().as_octets()), "55f328b43577b9b94a9ffac354dfafb3");
    assert_eq!(
        hex::encode(k_ausf.as_octets()),
        "f2e35260f85194d4f891504d02111e56689ac23dd393bee3abbcc5bfbc013ef9",
    );
    assert_eq!(hex::encode(xres_star.as_octets()), "5cc9527f4d21c43bee83a15443acf1c4");

    // AUSF: HXRES* and KSEAF
    let hxres_star = compute_hxres_star(vector.rand(), &xres_star);
    let k_seaf = derive_kseaf(&k_ausf, sn_name)?;
    assert_eq!(hex::encode(hxres_star.as_octets()), "6970075e3c8245fdc2073003cf166279");
    assert_eq!(
        hex::encode(k_seaf.as_octets()),
        "cfddde483bd1318a412e98870f556410905be4fb7500abed93ee16af71bbb3fa",
    );

    // SEAF: KAMF, from the SUPI without `imsi-`, and from the ABBA that the network
    // sends to the UE
    let supi: Supi = "imsi-208930000000001".parse()?;
    let k_amf = derive_kamf(&k_seaf, supi.identity(), &[0x00, 0x00])?;
    assert_eq!(
        hex::encode(k_amf.as_octets()),
        "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4",
    );

    // UE: accept the challenge, whose SQN is above the highest one so far, SQNMS.
    // Send RES*, which the AUSF compares with XRES* in constant time
    let sqn_ms = Sqn::try_from(sqn.get() - 1)?;
    let answer = subscriber.answer_challenge(&rand, vector.autn(), &sqn_ms);
    let ChallengeAnswer::Accepted(response) = &answer else {
        panic!("{answer:?}");
    };
    let res_star = response.res_star(sn_name)?;
    assert!(xres_star.accepts(&res_star));

    // UE: the same keys, from its own CK and IK
    let k_ausf = derive_kausf(response.ck(), response.ik(), sn_name, vector.autn())?;
    let k_seaf = derive_kseaf(&k_ausf, sn_name)?;
    assert_eq!(derive_kamf(&k_seaf, supi.identity(), &[0x00, 0x00])?, k_amf);
    Ok(())
}
```

If you have OP and not OPc, use `Opc::from_op`. For 4G, pass the CK, the IK and the AUTN
of the vector to `nas_eps::derive_kasme`.

## Re-synchronise a USIM

A USIM refuses a challenge whose SQN is too old. It answers with an AUTS, which gives its
own SQN to the home network.

```rust
use oxirush_security::milenage::{Amf, Auts, ChallengeAnswer, K, Milenage, Opc, Sqn};
use oxirush_security::Rand;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let subscriber = Milenage::new(&K::new(&[0x46; 16]), &Opc::new(&[0xcd; 16]));
    let rand = Rand::new(&[0x23; 16]);
    let (sqn, amf) = (Sqn::try_from(32)?, Amf::new(&[0x80, 0]));
    let vector = subscriber.authentication_vector(&rand, &sqn, &amf);

    // UE: its SQNMS is 64, so the SQN 32 of the AUTN is not fresh
    let sqn_ms = Sqn::try_from(64)?;
    let answer = subscriber.answer_challenge(&rand, vector.autn(), &sqn_ms);
    let ChallengeAnswer::SynchFailure { auts, .. } = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(hex::encode(auts.as_octets()), "5ef40417ef4cb9ac9e76640b820d");

    // Home network: check the AUTS against the RAND of the challenge, read SQNMS,
    // and take the next SQN. Its low 5 bits are an index (IND), and SEQ is above them
    let read = subscriber.verify_auts(&rand, &auts)?;
    assert_eq!(read.get(), 64);
    let next = Sqn::from_seq_ind(read.seq(5) + 1, 0, 5)?;
    assert_eq!(next.get(), 96);

    // An AUTS with one bit changed, or for another RAND, is refused
    let mut changed = *auts.as_octets();
    changed[13] ^= 1;
    let refused = subscriber.verify_auts(&rand, &Auts::new(&changed));
    assert_eq!(format!("{refused:?}"), "Err(MacFailure)");
    Ok(())
}
```

## Derive the keys of EAP-AKA'

EAP-AKA' is the other authentication method of 5G. The keys are those of RFC 9048
Appendix D. The crate gives the keys and the MAC, and does not encode EAP packets.

```rust
use oxirush_security::eap_aka_prime::{Keys, derive_ck_ik_prime};
use oxirush_security::{Autn, Ck, Ik, constant_time_eq};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ck = Ck::from_slice(&hex::decode("5349fbe098649f948f5d2e973a81c00f")?)?;
    let ik = Ik::from_slice(&hex::decode("9744871ad32bf9bbd1dd5ce54e3e2e5a")?)?;
    let autn = Autn::from_slice(&hex::decode("bb52e91c747ac3ab2a5c23d15ee351d5")?)?;
    let (ck_prime, ik_prime) = derive_ck_ik_prime(&ck, &ik, b"WLAN", &autn)?;
    let keys = Keys::derive(&ck_prime, &ik_prime, b"0555444333222111")?;
    assert_eq!(
        hex::encode(keys.k_aut().as_octets()),
        "0842ea722ff6835bfa2032499fc3ec23c2f0e388b4f07543ffc677f1696d71ea",
    );
    assert_eq!(
        hex::encode(keys.kausf().as_octets()),
        "f861703cd775590e16c7679ea3874ada866311de290764d760cf76df647ea01c",
    );

    // The server: an EAP-Request/AKA'-Challenge with its AT_MAC alone. The
    // MAC is computed over the packet with a zero AT_MAC value, then written there
    let mut packet = [0; 28];
    packet[..12].copy_from_slice(&[1, 7, 0, 28, 50, 1, 0, 0, 11, 5, 0, 0]);
    let mac = keys.k_aut().mac(&packet);
    assert_eq!(hex::encode(mac), "b97e71d83feb98764385f6fb57fed122");
    packet[12..].copy_from_slice(&mac);

    // The peer: it zeros the value that it received, and compares
    let received: [u8; 16] = packet[12..].try_into()?;
    packet[12..].fill(0);
    assert!(constant_time_eq(&keys.k_aut().mac(&packet), &received));
    Ok(())
}
```

## Derive the keys of a handover

```rust
use oxirush_security::NasCount;
use oxirush_security::nas_5gs::{
    KAmf, derive_kamf_prime_handover, derive_kgnb, derive_kng_ran_star, derive_nh,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let k_amf = "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4";
    let k_amf = KAmf::from_slice(&hex::decode(k_amf)?)?;

    // KgNB from the uplink NAS COUNT of the message that set the context up,
    // then the chain of NH: the first from KgNB, the next from the one before
    let k_gnb = derive_kgnb(&k_amf, NasCount::ZERO);
    let nh_1 = derive_nh(&k_amf, &k_gnb);
    let nh_2 = derive_nh(&k_amf, &nh_1);
    assert_eq!(
        hex::encode(k_gnb.as_octets()),
        "c18166e13cfde1dea842c708f6e0b3372b6896664df4e865c0c78bd270852005",
    );
    assert_eq!(
        hex::encode(nh_1.as_octets()),
        "383c6b76bf2a99aa2ca4c5136d4122a2b942301f0b9e07439786939cd30c4a4b",
    );
    assert_eq!(
        hex::encode(nh_2.as_octets()),
        "ab2e99ac759e44b2f31665b1593ac74dcf175b095956668d00a838a3f6505fb8",
    );

    // KNG-RAN* of a target cell, from its PCI and the ARFCN of its SSB: from the
    // current KgNB, or from the NH if the NCC increases
    let (pci, arfcn_dl) = (501, 632_628);
    let horizontal = derive_kng_ran_star(&k_gnb, pci, arfcn_dl)?;
    let vertical = derive_kng_ran_star(&nh_2, pci, arfcn_dl)?;
    assert_eq!(
        hex::encode(horizontal.as_octets()),
        "58c111d9277e1e1aeeba2f9893fde7b5e855f42759ca5e46647004852d59b744",
    );
    assert_eq!(
        hex::encode(vertical.as_octets()),
        "563d8aba7015f1ad77af632104b023d51c1cd410ef2ff46886aa2e02887e71d1",
    );

    // KAMF' for a target AMF, from the next downlink NAS COUNT
    let k_amf_prime = derive_kamf_prime_handover(&k_amf, NasCount::new(5)?);
    assert_eq!(
        hex::encode(k_amf_prime.as_octets()),
        "ae5e2cb9cda5b1687556e9c3d889d0edb0aa4e7317d409e0315dac5597ad438a",
    );
    Ok(())
}
```

For 4G, use `derive_kenb`, `derive_nh` and `derive_kenb_star` of `nas_eps`. For a move
between 4G and 5G, use the `derive_mapped_*` functions of `nas_5gs`.

## Conceal and read a SUCI

This needs the `suci` feature. For Profile B, use `HomeNetworkPrivateKey::profile_b`. For
a key and a profile number from a configuration file, use `from_slice`.

```rust
use oxirush_security::identity::{Plmn, RoutingIndicator, Suci, Supi};
use oxirush_security::nas_5gs::{
    HomeNetworkPrivateKey, Protection, SuciError, conceal_imsi, conceal_nai, deconceal,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Home network: a private key, and its public key with the identifier 27
    let private = HomeNetworkPrivateKey::profile_a(&[0x42; 32]);
    let public = private.public_key();

    // UE: conceal the IMSI 274012001002086
    let protection = Protection::Ecies { key_id: 27, key: &public };
    let routing = RoutingIndicator::default();
    let suci = conceal_imsi(Plmn::new("274", "012")?, "001002086", routing, protection)?;
    let octets = suci.to_nas_octets()?;

    // Home network: read the SUCI, and pick the private key by the scheme and the
    // key identifier. The second value lists what was wrong and accepted, such as a
    // spare bit that is set
    let (received, _) = Suci::from_nas_octets_tolerant(&octets)?;
    assert_eq!(received.home_network_public_key_identifier(), 27);
    let supi = deconceal(&received, Some(&private))?;
    assert_eq!(supi.to_string(), "imsi-274012001002086");

    // Without the private key, the IMSI stays hidden
    assert_eq!(deconceal(&received, None), Err(SuciError::MissingKey));

    // A SUPI with a username and a realm: only the username is concealed
    let supi = Supi::network_specific("sensor-17@example.net")?;
    let suci = conceal_nai(&supi, routing, protection)?;
    assert!(suci.to_nai()?.to_string().ends_with("@example.net"));
    assert_eq!(deconceal(&suci, Some(&private))?, supi);
    Ok(())
}
```

To read the text of a SUCI, such as `suci-0-274-012-0-0-0-001002086`, use
`Suci::Imsi(text.parse()?)`.

## Select the algorithms

```rust
use oxirush_security::identity::Algorithm;
use oxirush_security::{
    DEFAULT_CIPHERING_PREFERENCE, DEFAULT_INTEGRITY_PREFERENCE, select_ciphering_algorithm,
    select_integrity_algorithm,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The EA and IA octets of a UE security capability: EA0, EA1 and EA2, and
    // IA1 and IA2. 128-NEA2 and 128-NIA2 are AES, 128-NEA1 and 128-NIA1 SNOW 3G
    let ciphering = select_ciphering_algorithm(0xe0, DEFAULT_CIPHERING_PREFERENCE);
    assert_eq!(ciphering, Some(Algorithm::Aes));
    let integrity = select_integrity_algorithm(0x60, DEFAULT_INTEGRITY_PREFERENCE);
    assert_eq!(integrity, Some(Algorithm::Aes));

    // An operator's order in the place of NIA2, NIA1, NIA3
    let order = [Algorithm::Snow3g, Algorithm::Aes];
    assert_eq!(select_integrity_algorithm(0x60, &order), Some(Algorithm::Snow3g));

    // The number of an algorithm in a message. An unknown number is an error
    assert_eq!(Algorithm::try_from(2)?, Algorithm::Aes);
    assert!(Algorithm::try_from(5).is_err());
    Ok(())
}
```

## Protect the messages of many UEs in one call

This needs the `batch` feature. Each message has its own key, NAS COUNT and algorithm.

```rust
use oxirush_security::identity::Algorithm;
use oxirush_security::nas_5gs::{KNasEnc, KNasInt, NasConnection};
use oxirush_security::batch::{self, CipherJob, MacJob};
use oxirush_security::{Direction, NasCount};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Three UEs: the NAS keys, the downlink NAS COUNT and the algorithms of each
    let k_nas_enc = [[0x11; 16], [0x22; 16], [0x33; 16]].each_ref().map(KNasEnc::new);
    let k_nas_int = [[0x44; 16], [0x55; 16], [0x66; 16]].each_ref().map(KNasInt::new);
    let counts = [NasCount::new(7)?, NasCount::new(1)?, NasCount::new(41)?];
    let nea = [Algorithm::Aes, Algorithm::Snow3g, Algorithm::Aes];
    let nia = [Algorithm::Aes, Algorithm::Snow3g, Algorithm::Aes];
    let (access, downlink) = (NasConnection::ThreeGpp, Direction::Downlink);

    // The sequence number and the message of each: a CONFIGURATION UPDATE COMMAND, an
    // IDENTITY REQUEST and a 5GMM STATUS
    let mut messages = [
        [7, 0x7e, 0x00, 0x54, 0xd1],
        [1, 0x7e, 0x00, 0x5b, 0x01],
        [41, 0x7e, 0x00, 0x64, 0x6f],
    ];

    let mut jobs: Vec<_> = (messages.iter_mut().enumerate())
        .map(|(ue, message)| {
            let (key, count) = (&k_nas_enc[ue], counts[ue]);
            CipherJob::new(key, count, access.into(), downlink, &mut message[1..], nea[ue])
        })
        .collect();
    batch::cipher(&mut jobs);

    // The MAC is over the sequence number and the ciphered message
    let mut jobs: Vec<_> = (messages.iter().enumerate())
        .map(|(ue, message)| {
            let (key, count) = (&k_nas_int[ue], counts[ue]);
            MacJob::new(key, count, access.into(), downlink, message, nia[ue])
        })
        .collect();
    batch::mac(&mut jobs);
    let macs: Vec<_> = jobs.iter().map(|job| job.mac()).collect();
    assert_eq!(macs, [Some(0xf919_ae24), Some(0x28b3_5e42), Some(0xe13f_a4b0)]);
    assert_eq!(hex::encode(messages[0]), "076b4a2c86");
    assert_eq!(hex::encode(messages[1]), "019d1f6509");
    assert_eq!(hex::encode(messages[2]), "295c7b7988");
    Ok(())
}
```

`batch::authentication_vectors` and `batch::check_autn` do the same for MILENAGE.

## Secrets

Keys are wiped when they are dropped, and `{:?}` hides them. On x86-64 and AArch64, each
operation that computes with a key also clears the stack and the registers that it used.

A key that you move or clone can leave a copy on the stack or in freed heap. `?`, `unwrap`
and a `Vec` that grows also move it. Create a key where it stays and pass references, or
move it inside `wiped`.

The [documentation](https://docs.rs/oxirush-security) says what can remain in memory and
how to turn the clearing off.

## Limits

- The crate has not had a security audit.
- It keeps no state: the caller keeps the keys, the NAS COUNT and the SQN.
- It has MILENAGE, not TUAK.
- `answer_challenge` compares the SQN with one value. For the array of TS 33.102 Annex C,
  use `check_autn` and judge the SQN yourself.
- Without an operating system, the fast code runs only if the build enables the vector and
  AES instructions. `implementation()` returns what is in use.

## Performance

| Operation | This crate | Closest Rust crate | Open5GS v2.8.0 | free5GC (util v1.4.0, nas v1.3.1) |
|---|---|---|---|---|
| MILENAGE, an authentication vector | 253 ns | milenage 0.3.1: 2.0× slower | 2.9× slower | 5.2× slower |
| 128-NEA1 (SNOW 3G), 1,500 octets | 5.3 µs | cryptography-rs 0.9.1: 1.2× slower | about the same | 210× slower |
| 128-NEA2 (AES-CTR), 1,500 octets | 588 ns | aes 0.9.4 and ctr: about the same | 12× slower | 2.0× slower |
| 128-NEA3 (ZUC), 1,500 octets | 6.0 µs | zuc 0.4.1: about the same | 2.3× slower | 3.6× slower |
| 128-NIA1 (SNOW 3G), 1,500 octets | 819 ns | none | 1,300× slower | 1,000× slower |
| 128-NIA2 (AES-CMAC), 1,500 octets | 2.5 µs | aes 0.9.4 and cmac: about the same | 2.6× slower | 1.7× slower |
| 128-NIA3 (ZUC), 1,500 octets | 6.5 µs | zuc 0.4.1: 1.6× slower | 9.5× slower | 9.1× slower |

Measured with 0.6.0 on one core of an Intel Xeon E5-2680 v4 with Rust 1.100.
[benches/](benches/README.md) has all the figures and the commands.

- "About the same" means a difference within 10 %. Open5GS takes 9 % less time for 128-NEA1,
  zuc 7 % less for 128-NEA3, and aes with ctr 4 % less for 128-NEA2.
- For 128-NIA1, Open5GS and free5GC multiply bit by bit. This crate uses an instruction of the
  processor.

## Tests

```sh
cargo test --all-features
```

The algorithms, MILENAGE and SUCI pass the 3GPP test data, and the keys of EAP-AKA' that
of RFC 9048. MILENAGE also gives the same results as the `milenage` crate, Open5GS and
free5GC for a million random subscribers.

TS 33.501 and TS 33.401 have no test data for key derivation. The 5G AKA keys and the keys
of a move between 4G and 5G are checked against a second implementation. The other
derivations are only checked against the text of the specification.

[CONTRIBUTING.md](CONTRIBUTING.md) has the other test programs. To report a vulnerability,
see [SECURITY.md](SECURITY.md).

## The OxiRush family

- [oxirush-utils](https://github.com/linouxis9/oxirush-utils): 3GPP identities and JSON trees.
- [oxirush-aper](https://github.com/linouxis9/oxirush-aper): the aligned PER codec of NGAP and S1AP.
- [oxirush-nas](https://github.com/linouxis9/oxirush-nas): the NAS messages of 5G and 4G.
- [oxirush-security](https://github.com/linouxis9/oxirush-security): NAS security, AKA and key derivation.
- [oxirush-ngap](https://github.com/linouxis9/oxirush-ngap): NGAP, between a gNB and an AMF.
- [oxirush-s1ap](https://github.com/linouxis9/oxirush-s1ap): S1AP, between an eNB and an MME.
- [oxirush-gtp-u](https://github.com/linouxis9/oxirush-gtp-u): GTP-U tunnels and a test UPF.
- [oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp): PFCP, between an SMF and a UPF.
- [oxirush-sctp](https://github.com/linouxis9/oxirush-sctp): SCTP sockets for NGAP and S1AP.

## License

Copyright 2025-2026 Valentin D'Emmanuele. Licensed under the Apache License, Version 2.0:
see [LICENSE](LICENSE).
