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

    // An uplink REGISTRATION COMPLETE on 3GPP access with NAS COUNT 0: cipher
    // it, then compute the MAC over the sequence number and the ciphertext
    let (count, access, uplink) = (NasCount::ZERO, NasConnection::ThreeGpp, Direction::Uplink);
    let mut message = [0x7e, 0x00, 0x43];
    nas_cipher(&k_nas_enc, count, access, uplink, &mut message, nea2);
    let protected = [&[count.sequence_number()][..], &message].concat();
    let mac = nas_mac(&k_nas_int, count, access, uplink, &protected, nia2);
    assert_eq!((hex::encode(message), mac), ("b57dd5".to_string(), 0x83e4_d009));
    Ok(())
}
```

- **NAS protection**: SNOW 3G, AES and ZUC, in 4G and 5G.
- **Authentication**: MILENAGE, 5G AKA, EPS AKA and the keys of EAP-AKA', on the
  network side and on the UE side.
- **Key derivation**: TS 33.501 Annex A and TS 33.401 Annex A, handovers and moves
  between 4G and 5G included.
- **SUCI**: null scheme, Profile A and Profile B.
- Keys are wiped after use, and each key has its own type.
- `no_std`, without an allocator unless a feature needs one.

## Terms

| Term | Meaning |
|------|---------|
| NAS | The protocol between a phone (UE) and the core network |
| AMF, MME | The function of the core network that talks NAS, in 5G and in 4G. `Amf` in the code is something else: a field of the authentication |
| K, OPc | The secrets of a subscriber, in its USIM and in its home network |
| AKA | The authentication. The network sends a challenge (RAND, AUTN), and the UE answers with RES or RES\* |
| SQN | The sequence number in a challenge, which stops replays |
| CK, IK | The first two keys that the authentication gives |
| KAMF, KASME | The key of the AMF or the MME. The NAS keys are derived from it |
| NAS COUNT | The counter of the messages in one direction. A message carries its low 8 bits, the sequence number |
| MAC | The octets that prove that a message was not changed: 32 bits for a NAS message, 64 in an AUTN or an AUTS |
| NEA, NIA; EEA, EIA | The ciphering and integrity algorithms, in 5G and in 4G. Number 1 is SNOW 3G, 2 is AES and 3 is ZUC |
| SUPI, SUCI | The permanent identity of a subscriber, and its concealed form |

## Installation

```toml
[dependencies]
oxirush-security = { version = "0.5", features = ["suci", "batch"] }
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

For `no_std`, add `default-features = false`. The minimum supported Rust version is
1.88. If Cargo picks `aes` 0.9.3 or later, which needs Rust 1.89, run
`cargo update -p aes --precise 0.9.2`.

## Check and decipher a NAS message

This is the receiving side of the first example. A wrong key, a wrong NAS COUNT or a
changed message gives another MAC and no error, so always compare the MAC first.

```rust
use oxirush_security::identity::Algorithm;
use oxirush_security::nas_5gs::{KNasEnc, KNasInt, NasConnection, nas_cipher, nas_mac};
use oxirush_security::{Direction, NasCount, constant_time_eq};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let k_nas_enc = KNasEnc::from_slice(&hex::decode("f47ae570afde775373d1b313d2176f54")?)?;
    let k_nas_int = KNasInt::from_slice(&hex::decode("28ddb5356880149b9fee22f2367522a4")?)?;
    let (nea2, nia2) = (Algorithm::Aes, Algorithm::Aes);

    // From the received message: the MAC, the sequence number, the ciphered part
    let (received_mac, sequence_number) = (0x83e4_d009_u32, 0);
    let mut message = [0xb5, 0x7d, 0xd5];

    // A message carries only the low 8 bits of its NAS COUNT. Get the rest from
    // the lowest NAS COUNT that you still accept, 0 in a new security context
    let lowest = NasCount::ZERO;
    let count = lowest.estimate(sequence_number)?;
    let (access, uplink) = (NasConnection::ThreeGpp, Direction::Uplink);

    let protected = [&[sequence_number][..], &message].concat();
    let mac = nas_mac(&k_nas_int, count, access, uplink, &protected, nia2);
    let right = constant_time_eq(&mac.to_be_bytes(), &received_mac.to_be_bytes());
    assert!(right);

    // Decipher, and never accept this NAS COUNT again
    nas_cipher(&k_nas_enc, count, access, uplink, &mut message, nea2);
    let lowest = count.next()?;
    assert_eq!((message, lowest.get()), ([0x7e, 0x00, 0x43], 1));
    Ok(())
}
```

[oxirush-nas](https://github.com/linouxis9/oxirush-nas) does all this for you, with the
security header of the message.

## Protect several messages of one UE

A context keeps the key and what AES computes from it. This saves time on a processor
with the AES instructions. A context serves both directions.

```rust
use oxirush_security::identity::Algorithm;
use oxirush_security::nas_5gs::{KNasEnc, KNasInt, NasConnection};
use oxirush_security::{CipheringContext, Direction, IntegrityContext, NasCount};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The contexts of a UE, made once, when its NAS keys are derived
    let ciphering = CipheringContext::new(&KNasEnc::new(&[0x11; 16]), Algorithm::Aes);
    let integrity = IntegrityContext::new(&KNasInt::new(&[0x44; 16]), Algorithm::Aes);
    let (access, downlink) = (NasConnection::ThreeGpp, Direction::Downlink);

    // Each downlink message takes the next NAS COUNT
    let mut count = NasCount::new(7)?;
    let mut sent = Vec::new();
    for plain in [&[0x7e, 0x00, 0x54, 0x43, 0x90][..], &[0x7e, 0x00, 0x5d, 0x02]] {
        let mut message = [&[count.sequence_number()][..], plain].concat();
        ciphering.cipher(count, access, downlink, &mut message[1..]);
        let mac = integrity.mac(count, access, downlink, &message);
        sent.push((count.get(), mac, hex::encode(&message)));
        count = count.next()?;
    }
    assert_eq!(
        sent,
        [(7, 0xafc5_3a82, "076b4a2c14c2".to_string()), (8, 0x5a27_e0ff, "08cc23803c".to_string())],
    );
    Ok(())
}
```

## Protect messages in 4G

The functions are in `nas_eps`. They take no `NasConnection`, because 4G has only one.

```rust
use oxirush_security::identity::Algorithm;
use oxirush_security::nas_eps::{
    derive_kasme, derive_knas_enc, derive_knas_int, nas_cipher, nas_mac,
    service_request_short_mac,
};
use oxirush_security::{Autn, Ck, Direction, Ik, NasCount};
use oxirush_security::identity::Plmn;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // KASME from CK, IK, the serving network and the AUTN, then the NAS keys
    let (ck, ik, autn) = (Ck::new(&[0x11; 16]), Ik::new(&[0x22; 16]), Autn::new(&[0; 16]));
    let kasme = derive_kasme(&ck, &ik, Plmn::new("208", "93")?, &autn);
    let (eea2, eia2) = (Algorithm::Aes, Algorithm::Aes);
    let (knas_enc, knas_int) = (derive_knas_enc(&kasme, eea2), derive_knas_int(&kasme, eia2));

    // An uplink EMM STATUS with cause #3 and NAS COUNT 0
    let (count, uplink) = (NasCount::ZERO, Direction::Uplink);
    let mut message = [0x07, 0x60, 0x03];
    nas_cipher(&knas_enc, count, uplink, &mut message, eea2);
    let protected = [&[count.sequence_number()][..], &message].concat();
    let mac = nas_mac(&knas_int, count, uplink, &protected, eia2);
    assert_eq!((hex::encode(message), mac), ("b02c47".to_string(), 0x190a_f1e7));

    // The short MAC of a SERVICE REQUEST with NAS COUNT 1: its first octet,
    // then KSI 0 and sequence number 1 in its second
    let next = count.next()?;
    let short_mac = service_request_short_mac(&knas_int, next, uplink, 0xc7, 0x01, eia2)?;
    assert_eq!(short_mac, 0x7e95);
    Ok(())
}
```

## Run 5G AKA

This runs both sides, from K to KAMF, with the subscriber of TS 35.208 test set 1.

```rust
use oxirush_security::Rand;
use oxirush_security::identity::{Plmn, Supi};
use oxirush_security::milenage::{Amf, K, Milenage, Opc, Sqn};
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

    // SEAF: KAMF, from the SUPI and the ABBA. The SUPI is the one that a SUCI
    // de-conceals to, or the text of a service based interface
    let supi = Supi::parse("imsi-208930000000001")?;
    let k_amf = derive_kamf(&k_seaf, supi.identity(), &[0x00, 0x00])?;
    assert_eq!(
        hex::encode(k_amf.as_octets()),
        "9d63b519775a92ca861ca6a50d848fa8ebf160ea7b73735a85b33737e73c55b4",
    );

    // UE: check the MAC of AUTN. Then the USIM judges the SQN, and the ME checks
    // the separation bit of the AMF. The ME sends RES*, which the AUSF compares
    // with XRES* in constant time
    let response = subscriber.check_autn(&rand, vector.autn())?;
    assert_eq!(response.sqn().get(), 0xff9b_b4d0_b607);
    assert!(response.amf().separation_bit());
    let res_star = response.res_star(sn_name)?;
    assert!(xres_star.accepts(&res_star));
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

    // Home network: check the AUTS against the RAND of the challenge, read
    // SQNMS, and take the next SEQ (with 5 bits of IND)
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

EAP-AKA' is the other authentication method of 5G. The values are those of RFC 9048
Appendix D. The crate gives the keys and the MAC, and does not encode EAP packets.

```rust
use oxirush_security::eap_aka_prime::{Keys, derive_ck_ik_prime};
use oxirush_security::{Autn, Ck, Ik, constant_time_eq};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ck = Ck::from_slice(&hex::decode("5349fbe098649f948f5d2e973a81c00f")?)?;
    let ik = Ik::from_slice(&hex::decode("9744871ad32bf9bbd1dd5ce54e3e2e5a")?)?;
    let autn = Autn::from_slice(&hex::decode("bb52e91c747ac3ab2a5c23d15ee351d5")?)?;
    let (ck_prime, ik_prime) = derive_ck_ik_prime(&ck, &ik, b"WLAN", &autn)?;
    let keys = Keys::derive(&ck_prime, &ik_prime, b"0555444333222111");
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

    // KNG-RAN* of a target cell, from its PCI and its downlink ARFCN: from the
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

    // KAMF' for a target AMF, from the downlink NAS COUNT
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

This needs the `suci` feature. For Profile B, use `HomeNetworkPrivateKey::profile_b`.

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
    // key identifier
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

    // An identity from a message, which ciphering and integrity share: 4 to 7
    // are reserved, and given back
    assert_eq!(Algorithm::try_from(2), Ok(Algorithm::Aes));
    assert_eq!(Algorithm::try_from(5), Err(5));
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
    let counts = [NasCount::new(7)?, NasCount::new(0)?, NasCount::new(41)?];
    let nea = [Algorithm::Aes, Algorithm::Snow3g, Algorithm::Aes];
    let nia = [Algorithm::Aes, Algorithm::Snow3g, Algorithm::Aes];
    let (access, downlink) = (NasConnection::ThreeGpp, Direction::Downlink);

    // The sequence number and the message of each
    let mut messages = [
        vec![7, 0x7e, 0x00, 0x54, 0x43, 0x90],
        vec![0, 0x7e, 0x00, 0x5d, 0x02],
        vec![41, 0x7e, 0x00, 0x68, 0x01, 0x00, 0x2e],
    ];

    let mut jobs: Vec<_> = (messages.iter_mut().enumerate())
        .map(|(ue, message)| {
            let (key, count) = (&k_nas_enc[ue], counts[ue].get());
            CipherJob::new(key, count, access.into(), downlink, &mut message[1..], nea[ue])
        })
        .collect();
    batch::cipher(&mut jobs);

    // The MAC is over the sequence number and the ciphered message
    let mut jobs: Vec<_> = (messages.iter().enumerate())
        .map(|(ue, message)| {
            let (key, count) = (&k_nas_int[ue], counts[ue].get());
            MacJob::new(key, count, access.into(), downlink, message, nia[ue])
        })
        .collect();
    batch::mac(&mut jobs);
    let macs: Vec<_> = jobs.iter().map(|job| job.mac()).collect();
    assert_eq!(macs, [Some(0xafc5_3a82), Some(0x6a11_a04f), Some(0xc48d_481a)]);
    assert_eq!(hex::encode(&messages[0]), "076b4a2c14c2");
    assert_eq!(hex::encode(&messages[1]), "00e17ff3e0");
    assert_eq!(hex::encode(&messages[2]), "295c7b75e6ac69");
    Ok(())
}
```

## Authenticate many subscribers in one call

This needs the `batch` feature too.

```rust
use oxirush_security::Rand;
use oxirush_security::batch::{self, AutnJob, VectorJob};
use oxirush_security::milenage::{Amf, K, Milenage, Opc, Sqn};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A thousand subscribers, each with its K, its RAND and its next SQN
    let subscribers: Vec<Milenage> = (0..1000u16)
        .map(|n| {
            let mut k = [0x46; 16];
            k[..2].copy_from_slice(&n.to_be_bytes());
            Milenage::new(&K::new(&k), &Opc::new(&[0xcd; 16]))
        })
        .collect();
    let rands: Vec<Rand> = (0..1000u16).map(|n| Rand::new(&[n as u8; 16])).collect();
    let sqns = (0..1000u64).map(|n| Sqn::try_from(32 + n)).collect::<Result<Vec<_>, _>>()?;
    let amf = Amf::new(&[0x80, 0x00]);

    // Home network: the vectors, each in its job
    let mut jobs: Vec<_> = (0..1000)
        .map(|n| VectorJob::new(&subscribers[n], &rands[n], &sqns[n], &amf))
        .collect();
    batch::authentication_vectors(&mut jobs);
    let vectors: Vec<_> = jobs.into_iter().filter_map(VectorJob::into_vector).collect();
    assert_eq!(hex::encode(vectors[999].autn().as_octets()), "a8ea63cde1078000cad3a5b1943c2ec3");

    // The UEs: the check of each AUTN
    let mut jobs: Vec<_> = (0..1000)
        .map(|n| AutnJob::new(&subscribers[n], &rands[n], vectors[n].autn()))
        .collect();
    batch::check_autn(&mut jobs);
    let accepted = jobs.iter().filter(|job| matches!(job.response(), Some(Ok(_)))).count();
    assert_eq!(accepted, 1000);
    Ok(())
}
```

## Run an algorithm on 3GPP test data

A context also takes any 32-bit COUNT, any 5-bit BEARER and a length in bits.

```rust
use oxirush_security::identity::Algorithm;
use oxirush_security::nas_eps::{KNasEnc, KNasInt};
use oxirush_security::{Bearer, CipheringContext, Direction, IntegrityContext};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 128-EEA2 test set 1 of TS 33.401 Annex C.1.1: 253 bits. A key type
    // takes the octets of a test set with `from_slice`
    let k = KNasEnc::from_slice(&hex::decode("d3c5d592327fb11c4035c6680af8c6d1")?)?;
    let mut data = hex::decode("981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0")?;
    let (count, bearer, downlink) = (0x398a_59b4_u32, Bearer::new(0x15)?, Direction::Downlink);
    let context = CipheringContext::new(&k, Algorithm::Aes);
    context.cipher_bits(count, bearer, downlink, &mut data, 253)?;
    let ciphered = "e9fed8a63d155304d71df20bf3e82214b20ed7dad2f233dc3c22d7bdeeed8e78";
    assert_eq!(hex::encode(&data), ciphered);

    // 128-EIA2 test set 1 of Annex C.2.1: 58 bits
    let k = KNasInt::from_slice(&hex::decode("2bd6459f82c5b300952c49104881ff48")?)?;
    let message = hex::decode("3332346263393840")?;
    let (count, bearer, uplink) = (0x38a6_f056_u32, Bearer::new(0x18)?, Direction::Uplink);
    let context = IntegrityContext::new(&k, Algorithm::Aes);
    let mac = context.mac_bits(count, bearer, uplink, &message, 58)?;
    assert_eq!(mac, 0x118c_6eb8);
    Ok(())
}
```

## Secrets

Keys are wiped when they are dropped, and `{:?}` hides them. On x86-64 and AArch64, each
operation that computes with a key also clears the stack and the registers that it used.

A key that you move or clone can leave a copy on the stack. Create a key where it stays,
and pass references.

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

| Operation | This crate | Closest Rust crate | Open5GS v2.8.0 | free5GC (util v1.3.2, nas v1.2.3) |
|---|---|---|---|---|
| MILENAGE, an authentication vector | 294 ns | milenage 0.1.6: 2.0× slower | 2.5× slower | 4.5× slower |
| 128-NEA1 (SNOW 3G), 1,500 octets | 5.4 µs | cryptography-rs 0.8.0: 1.2× slower | about the same | 200× slower |
| 128-NEA2 (AES-CTR), 1,500 octets | 660 ns | aes 0.8.4 and ctr: about the same | 11× slower | 1.9× slower |
| 128-NEA3 (ZUC), 1,500 octets | 6.1 µs | zuc 0.4.1: about the same | 2.2× slower | 3.6× slower |
| 128-NIA1 (SNOW 3G), 1,500 octets | 876 ns | none | 1,200× slower | 1,100× slower |
| 128-NIA2 (AES-CMAC), 1,500 octets | 2.6 µs | aes 0.8.4 and cmac: about the same | 2.6× slower | 1.6× slower |
| 128-NIA3 (ZUC), 1,500 octets | 6.5 µs | zuc 0.4.1: 1.7× slower | 9.6× slower | 9.2× slower |

Measured on one core of an Intel Xeon E5-2680 v4 with Rust 1.100. "About the same" means a
difference within 10 % or within the noise. [benches/](benches/README.md) has all the
figures and the commands.

## Tests

```sh
cargo test --all-features
```

The algorithms, MILENAGE and SUCI pass the 3GPP test data. MILENAGE also gives the same
results as the `milenage` crate, Open5GS and free5GC for a million random subscribers.

TS 33.501 and TS 33.401 have no test data for key derivation. The 5G AKA keys and the keys
of a move between 4G and 5G are checked against a second implementation. The other
derivations are only checked against their description.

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
