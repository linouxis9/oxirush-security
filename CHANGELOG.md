# Changelog

All notable changes to `oxirush-security` are recorded here.

## Unreleased

### Added

- `nas_5gs::EphemeralPrivateKey` and `Protection::EciesWithEphemeral`: a SUCI
  concealed with the ephemeral key that the caller gives, in place of a
  fresh one, for a test that must know the SUCI, such as the data of
  TS 33.501 Annex C.4. The key gives its public key as the scheme output has
  it, and its shared secret with a home network public key
  (`EphemeralPrivateKey::shared_secret`, a `nas_5gs::SharedSecret`), which a
  test of a SIDF chooses the key by.

- `wiped(work)`: runs `work` in a frame of its own, then clears 8192 octets
  of the stack below the caller and, on x86-64 and on AArch64, the
  registers, as each operation of the crate does after itself: for a
  program that moves keys of the crate to the heap, whose copies on the way
  stay on the stack.

### Changed

- Built on oxirush-utils 0.6: `identity`, which the crate re-exports, is that of
  oxirush-utils 0.6.0, whose identities are those of 0.3, with the check of the octets
  of a SUCI.

### Fixed

- MILENAGE on the AES instructions, in a build where the `aes` crate runs
  without them (`--cfg aes_backend="soft"`), used up to 2488 octets of stack
  where 2304 are cleared after it. The function that encrypts with the `aes`
  crate has a frame of its own again, and MILENAGE goes 936 octets deep at
  most. From zeroize 1.9.2 the compiler put that frame, some 1500 octets of
  round keys, in the frame of the function that runs both codes.

## 0.5.0 - 2026-11-16

### Changed

- Built on oxirush-utils 0.3: `identity`, which the crate re-exports, is that of
  oxirush-utils 0.3.0.

### Added

- `eap_aka_prime`: the keys of EAP-AKA' (RFC 9048). `derive_ck_ik_prime`
  binds CK and IK to the network name, `Keys::derive` gives K_encr, K_aut,
  K_re, the MSK and the EMSK, and `Keys::kausf` takes KAUSF from the EMSK
  (TS 33.501 Annex F). Tested with the four cases of RFC 9048 Appendix D.
- `eap_aka_prime::KAut::mac`: the value of AT_MAC, HMAC-SHA-256-128 of K_aut
  (RFC 9048 §3.4.2).
- `milenage::Milenage::answer_challenge` and `milenage::ChallengeAnswer`: the
  answer of a UE whose USIM keeps one SQNMS. It checks MAC-A, then the
  separation bit of the AMF, then that SQN is above SQNMS, and gives RES or
  the AUTS of SQNMS (TS 33.102 §6.3.3).
- `milenage::Sqn::from_seq_ind`, `Sqn::seq` and `Sqn::ind`: SQN = SEQ || IND
  (TS 33.102 Annex C.1.1.1), with the number of IND bits that the home
  network chose.
- `kdf::derive_algorithm_key`: the key of an algorithm (TS 33.501 Annex A.8,
  TS 33.401 Annex A.7) from the FC, the algorithm type distinguisher and the
  algorithm identity as numbers, for an identity that names no algorithm.

### Removed

- `readme/`, the repository's package that compared the output of each
  README block with the text under it. The blocks check their results with
  `assert_eq!` and run as documentation tests.

## 0.4.0 - 2026-11-07

### Changed

- oxirush-utils 0.2. The algorithm is its `identity::Algorithm` (`Null`,
  `Snow3g`, `Aes`, `Zuc`), which ciphering and integrity share in 5GS and EPS.
  A SUCI is its `identity::Suci`, and `nas_5gs::conceal_imsi`,
  `nas_5gs::conceal_nai` and `nas_5gs::deconceal` conceal and de-conceal one;
  `deconceal` refuses a scheme output shorter than its profile as `Truncated`.
- The default features are `std` alone; `nai` is part of `suci`. The batches
  are the feature `batch`, in the module `batch`.
- The algorithms run through the keyed contexts, which take any COUNT and
  BEARER; a NAS message keeps `nas_cipher` and `nas_mac` of its system.
- `nas_5gs::derive_kamf` takes the identity of the SUPI, as the derivation
  takes it.
- `select_integrity_algorithm` and `select_ciphering_algorithm` take the
  preference; `DEFAULT_INTEGRITY_PREFERENCE` and `DEFAULT_CIPHERING_PREFERENCE`
  are the default one.
- `nas_eps::service_request_short_mac` takes the first octet of the message.
- `Snow3G::new` takes the octets of the key and the IV.
- The keys of a change between 5GS and EPS are tested against another
  implementation (`tests/interworking_keys.py`).

### Removed

- `IntegrityAlgorithm`, `CipheringAlgorithm` and their names; `nas_5gs::Suci`,
  `HomeNetwork`, `SchemeOutput`.
- `nea_cipher`, `nea_cipher_bits`, `nia_mac`, `nia_mac_bits`, and `cipher_job`
  and `mac_job` of `nas_5gs` and `nas_eps`.
- `select_*_algo` and `select_*_algo_with_preference`,
  `service_request_short_mac_with_header`, `Code`, `Snow3G::from_bytes`.
- The re-exports of identities beside `identity`: `Plmn` and `tbcd` at the
  root, `kdf::Zeroizing`, and `Guti`, `STmsi`, `MobileIdentityType`, `Supi`,
  `SupiType`, `ProtectionScheme` and `RoutingIndicator` of `nas_5gs`.

### Migration from 0.3

| 0.3 | 0.4 |
|-----|-----|
| default features | `features = ["suci"]` to conceal or read a SUCI; `["batch"]` for the batches; `nai` is `suci` |
| `IntegrityAlgorithm::NIA2`, `CipheringAlgorithm::NEA2`, `EIA2`, `EEA2` | `identity::Algorithm::Aes` (and `Null`, `Snow3g`, `Zuc`) |
| `IntegrityAlgorithm::try_from(x)?` | `Algorithm::try_from(x).map_err(SecurityError::UnsupportedAlgorithm)?` |
| `algorithm.name_5gs()` | `{algorithm:?}`, or a name of the program's own |
| `nea_cipher(&key, count, bearer, direction, data, algorithm)` | `CipheringContext::new(&key, algorithm).cipher(count, bearer, direction, data)` |
| `nia_mac(&key, count, bearer, direction, message, algorithm)` | `IntegrityContext::new(&key, algorithm).mac(count, bearer, direction, message)` |
| `nas_5gs::cipher_job(key, count, access, direction, data, algorithm)` | `batch::CipherJob::new(key, count.get(), access.into(), direction, data, algorithm)` |
| `nea_cipher_batch(&mut jobs)`, `nia_mac_batch` | `batch::cipher(&mut jobs)`, `batch::mac` |
| `milenage::authentication_vector_batch`, `check_autn_batch` | `batch::authentication_vectors`, `batch::check_autn` |
| `select_integrity_algo(capability)` | `select_integrity_algorithm(capability, DEFAULT_INTEGRITY_PREFERENCE)` |
| `select_integrity_algo_with_preference(capability, &order)` | `select_integrity_algorithm(capability, &order)` |
| `service_request_short_mac(key, count, direction, octet, algorithm)` | `service_request_short_mac(key, count, direction, 0xc7, octet, algorithm)?` |
| `Snow3G::from_bytes(&key, &iv)`, `Snow3G::new(&words, &iv_words)` | `Snow3G::new(&key, &iv)` |
| `derive_kamf(&kseaf, &supi, &abba)` | `derive_kamf(&kseaf, supi.identity(), &abba)` |
| `Suci::conceal_imsi(..)`, `Suci::conceal_nai(..)` | `nas_5gs::conceal_imsi(..)`, `nas_5gs::conceal_nai(..)` |
| `suci.deconceal(key)` | `nas_5gs::deconceal(&suci, key)` |
| `nas_5gs::Suci::from_nas_octets(octets)?` | `identity::Suci::from_nas_octets_tolerant(octets)?.0` |
| `Suci::from_nai(text)?`, `suci.to_nai()?` | `Suci::Nai(NaiSuci::parse(text)?)`, `suci.to_nai()?.to_string()` |
| `suci.scheme_output()`, `suci.home_network()` | the parts of `Suci::Imsi` and `Suci::Nai` (`concealed_output`, `msin`, `plmn`, `realm`) |
| `oxirush_security::Plmn`, `nas_5gs::Supi`, `nas_5gs::Guti` | `oxirush_security::identity::Plmn`, `identity::Supi`, `identity::Guti5g` |
| `oxirush_security::tbcd` | `oxirush_utils::identity::tbcd` |
| `Code`, `implementation().ciphering(algorithm)` | `implementation()` |

## 0.3.0 - 2026-10-24

Every call changed from 0.2.0: a key has a type, a value that a
specification bounds has a type that holds only the values in range, and
what a type cannot say is a `Result`; no public function panics on its
arguments. Each item has one path: what both systems share at the root, the
keys and derivations of each system in `nas_5gs` and `nas_eps`, MILENAGE and
AKA in `milenage`, the KDF in `kdf`. Keys are wiped when dropped, and each
operation clears the stack and the registers that it used. Added: keyed
contexts and batches, the vector code of SNOW 3G, ZUC and AES on x86-64 and
AArch64, SUCI concealment of profiles A and B and of the NAI format, the
5GS/EPS key mappings, HASHMME, and the other derivations of TS 33.501 and
TS 33.401 Annex A.

## 0.2.0 - 2026-09-27

The EPS key hierarchy and NAS security of TS 33.401 (`nas_eps`), the 5GS/EPS
key mappings, and the module layout by system; MSRV 1.88.
