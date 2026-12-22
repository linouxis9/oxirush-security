# Changelog

## 0.6.0 - unreleased

[Migration from 0.5](#migration-from-05) has each call that changes.

oxirush-nas 0.8 takes the keys of 0.5 only: update both crates together. Until you can, stay
at 0.5 and follow this list:

- With 0.3.0 to 0.5.0, run `cargo update -p zeroize`. With zeroize 1.9.0, `{:?}` of a key
  from `kdf()`, `extract_128()` or `derive_algorithm_key()` prints the key. Look for such keys
  in your logs.
- With 0.5.0, do not call `answer_challenge()`, which leaves CK, IK and RES in memory. Call
  `check_autn()` and read its result with `match &result`: a move, also by `?`, leaves a copy.
  Then check the separation bit and the SQN yourself, and call `auts()` if the SQN is not
  fresh.

### Added

- `nas_5gs::serving_network_name()`: the serving network name of a PLMN, with three digits
  of MNC.
- `from_slice()` for `HomeNetworkPrivateKey` and `HomeNetworkPublicKey`: a key from a slice
  and the number of its profile.
- `nas_5gs::EphemeralPrivateKey` and `Protection::EciesWithEphemeral`: conceal a SUCI with
  a key that you choose, for a test with a known result. `EphemeralPrivateKey::shared_secret()`
  gives the `SharedSecret` with a home network key.
- `Count`: the COUNT that a context and a job take.
- `nas_eps::KEnb` is created from a `nas_5gs::KGnb` or a `KSn`. An ng-eNB derives its RRC and
  user plane keys as an eNB does: `nas_eps::derive_krrc_int(&KEnb::from(&key), algorithm)`.
- `Rand`, `Autn`, `Amf`, `Auts` and `Sqn` are `Copy`, and `<` compares two `Sqn`.
- `wiped()`: clears the stack and the registers after code of your own that moves keys.

### Changed

- **Breaking:** `identity` is that of oxirush-utils 0.6. If you also depend on oxirush-utils,
  update it together.
- **Breaking:** `AccessKeyCount::HandoverWithNewKey` replaces `Handover`. The COUNT 2^32 - 1
  is only for a KAMF or a KASME that the handover itself brings.
- **Breaking:** `kdf()` takes FC and the parameters, and `build_s()` is gone. A parameter can
  be a key, which `build_s()` left in freed heap.
- **Breaking:** the contexts take a `NasCount` or a `u32` as the COUNT, no longer a `u8` or a
  `u16`. With a sequence number of 8 bits, the keystream was the same again after 256
  messages. `CipherJob` and `MacJob` take a `NasCount` too.
- **Breaking:** `eap_aka_prime::Keys::derive()` returns a `Result`. It and `derive_kamf()`
  refuse an IMSI with `imsi-` in front, which gave other keys.
- **Breaking:** `re_establishment_nas_mac()` returns its two MACs by name.
- **Breaking:** `service_request_short_mac()` takes no direction: a SERVICE REQUEST always goes
  from the UE to the network.
- **Breaking:** `SuciError::Identity` holds the error that says why. A key of a wrong length is
  `SuciError::InvalidKeyLength`.
- **Breaking:** `SuciError::Identity` also holds what is wrong in a SUCI, such as a spare bit
  that is set. This was `NotASuci`, `UnknownScheme(255)` or `SchemeOutput`, with a text that
  was not true.
- **Breaking:** `derive_kiab()` takes the addresses as `core::net::IpAddr`, and KSN as it is.
  `IabIpAddress` is gone.
- **Breaking:** `NasCount::estimate_from_low_bits()` returns `InvalidParameter`, not
  `OutOfRange`, for a number of bits that is not 1 to 8.
- Most error texts are shorter and have one form: `invalid K: expected 16 octets, found 15`.
- `source()` of `SecurityError::Identity` is `None`: its text is already that of the identity,
  and a chain of errors printed it twice.
- The clearing after each call takes less time on x86-64. On an Intel Xeon E5-2680 v4, an
  authentication vector takes 253 ns instead of 294. 128-NEA2 takes 118 ns instead of 184 for
  64 octets, and 588 ns instead of 660 for 1,500.

### Removed

- **Breaking:** `VectorJob::into_vector()` and `AutnJob::into_response()`, which left a copy
  of the keys in the job.
- **Breaking:** `SecurityError::UnsupportedAlgorithm`. `?` converts the error of
  `Algorithm::try_from()`.
- **Breaking:** `derive_kamf_prime()` and `KamfMobilityDirection`, which
  `derive_kamf_prime_idle()` and `derive_kamf_prime_handover()` replace.

### Fixed

- `Milenage::answer_challenge()` left CK, IK and RES on the stack and in registers.
- `{:?}` of a key from `kdf()`, `extract_128()` or `derive_algorithm_key()` printed the key with
  zeroize 1.9.0. The crate now needs 1.9.1.
- `Milenage::new()`, `Milenage::with_constants()` and `Keys::kausf()` now clear what they
  used.
- In a build with `--cfg aes_backend="soft"`, MILENAGE could leave up to 184 octets of its
  stack uncleared.

### Migration from 0.5

| 0.5 | 0.6 |
|-----|-----|
| `kdf(key, &build_s(fc, &[p0, p1])?)` | `kdf(key, fc, &[p0, p1])?` |
| `context.cipher(sequence_number, ..)` with a `u8` or a `u16` | `context.cipher(count, ..)` with the whole `NasCount` |
| `count: impl Into<u32>` in a function of yours that passes it to a context | `count: impl Into<Count>` |
| `AccessKeyCount::Handover` | `AccessKeyCount::HandoverWithNewKey` |
| `derive_kamf_prime(&kamf, KamfMobilityDirection::IdleMobility, count)` | `derive_kamf_prime_idle(&kamf, count)` |
| `derive_kamf_prime(&kamf, KamfMobilityDirection::Handover, count)` | `derive_kamf_prime_handover(&kamf, count)` |
| `derive_kamf(&kseaf, "imsi-208930000000001", &abba)?` | `derive_kamf(&kseaf, supi.identity(), &abba)?` |
| `Keys::derive(&ck_prime, &ik_prime, identity)` | `Keys::derive(&ck_prime, &ik_prime, identity)?` |
| `let (ul, dl) = re_establishment_nas_mac(..)?` | `let macs = re_establishment_nas_mac(..)?`, then `macs.ul_nas_mac` and `macs.dl_nas_mac` |
| `service_request_short_mac(key, count, Direction::Uplink, first_octet, ..)` | `service_request_short_mac(key, count, first_octet, ..)` |
| `derive_kiab(&kgnb, IabIpAddress::V4(donor.octets()), IabIpAddress::V4(node.octets()))` | `derive_kiab(&kgnb, donor.into(), node.into())` |
| `nas_5gs::derive_krrc_int(&k_ng_enb, algorithm)` for an ng-eNB, and its other three keys | `nas_eps::derive_krrc_int(&KEnb::from(&k_ng_enb), algorithm)`: the old call is for a gNB, and gives another key |
| `derive_kiab(&KGnb::new(k_sn.as_octets()), ..)` | `derive_kiab(&k_sn, ..)` |
| `jobs.into_iter().filter_map(VectorJob::into_vector)` | `jobs.iter().filter_map(VectorJob::vector)`, a reference: keep the jobs, or add `.cloned()` |
| `jobs.into_iter().filter_map(AutnJob::into_response)` | `jobs.iter().filter_map(AutnJob::response)`, a reference too |
| `Algorithm::try_from(n).map_err(SecurityError::UnsupportedAlgorithm)?` | `Algorithm::try_from(n)?` |
| `Err(n)` of `Algorithm::try_from(n)` | `Err(_)`, an `identity::Error`: use the `n` that you passed |
| `Err(SecurityError::UnsupportedAlgorithm(n))` | `Err(SecurityError::Identity(error))` |
| `Err(SecurityError::OutOfRange { .. })` of `estimate_from_low_bits` | `Err(SecurityError::InvalidParameter(_))` |
| `Err(SuciError::Identity)` | `Err(SuciError::Identity(error))` |
| `Err(SuciError::NotASuci)` or `Err(SuciError::UnknownScheme(255))` for a spare bit, a SUPI format of 4 to 7 or a text | `Err(SuciError::Identity(error))` |
| `Err(SuciError::SchemeOutput)` for a concealed output of a wrong length | `Err(SuciError::Truncated)` if it is too short, `Err(SuciError::Identity(error))` if it is too long |
| `Err(SuciError::InvalidKey)` of a key of a wrong length | `Err(SuciError::InvalidKeyLength { .. })` |
| `Supi::parse(text)?`, `NaiSuci::parse(text)?` | `text.parse::<Supi>()?`, `text.parse::<NaiSuci>()?` |
| `Imei::from_nas_octets_tolerant(3, octets)?.0` | `Imei::from_nas_octets(3, octets)?` |
| `format!("5G:mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org")` | `serving_network_name(plmn)` (the old text still works) |

## 0.5.0 - 2026-11-16

### Added

- `eap_aka_prime`: the keys of EAP-AKA' (RFC 9048), KAUSF, and `KAut::mac()` for AT_MAC.
- `Milenage::answer_challenge()`: checks a challenge and gives the answer of the UE.
- `Sqn::from_seq_ind()`, `Sqn::seq()` and `Sqn::ind()`: a SQN as SEQ and IND.
- `kdf::derive_algorithm_key()`: the key of an algorithm from its numbers.

### Changed

- **Breaking:** `identity` is that of oxirush-utils 0.3.

## 0.4.0 - 2026-11-07

### Changed

- **Breaking:** `identity::Algorithm` replaces `IntegrityAlgorithm` and
  `CipheringAlgorithm`.
- **Breaking:** the default features are only `std`. Enable `suci` for SUCI and `batch`
  for batches. `nai` is part of `suci`.
- **Breaking:** the batch functions are in the module `batch`.
- **Breaking:** keyed contexts replace `nea_cipher` and `nia_mac`.
- **Breaking:** `derive_kamf` takes the identity of the SUPI, without `imsi-` or `nai-`.
- **Breaking:** the functions that select an algorithm take the order of preference.
- **Breaking:** `service_request_short_mac` takes the first octet of the message.
- **Breaking:** `Snow3G::new` takes the octets of the key and of the IV.
- **Breaking:** `deconceal` returns `Truncated` for a scheme output that is too short.

### Removed

- **Breaking:** the copies of the identities outside `identity`. The table shows the new
  paths.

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
| `nea_cipher_bits(&key, count, bearer, direction, data, bits, algorithm)`, `nia_mac_bits` | `CipheringContext::new(&key, algorithm).cipher_bits(count, bearer, direction, data, bits)`, `IntegrityContext::mac_bits` |
| `nas_5gs::mac_job(..)`, `nas_eps::mac_job(..)` | `batch::MacJob::new(key, count.get(), bearer, direction, message, algorithm)` |
| `nea_cipher_batch(&mut jobs)`, `nia_mac_batch` | `batch::cipher(&mut jobs)`, `batch::mac` |
| `milenage::authentication_vector_batch`, `check_autn_batch` | `batch::authentication_vectors`, `batch::check_autn` |
| `select_integrity_algo(capability)` | `select_integrity_algorithm(capability, DEFAULT_INTEGRITY_PREFERENCE)` |
| `select_integrity_algo_with_preference(capability, &order)` | `select_integrity_algorithm(capability, &order)` |
| `service_request_short_mac(key, count, direction, octet, algorithm)` | `service_request_short_mac(key, count, direction, 0xc7, octet, algorithm)?` |
| `service_request_short_mac_with_header(key, count, direction, first_octet, octet, algorithm)` | `service_request_short_mac(key, count, direction, first_octet, octet, algorithm)?` |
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

### Added

- `milenage`: MILENAGE, and the authentication vector, the AUTN and the AUTS of a
  subscriber.
- Keyed contexts and batches.
- Vector code for SNOW 3G, ZUC and AES on x86-64 and AArch64.

### Changed

- **Breaking:** each key and each bounded value has its own type. Functions return a
  `Result` instead of a panic.
- **Breaking:** the items of 5G are in `nas_5gs`, those of 4G in `nas_eps`, those of
  MILENAGE in `milenage`, and what they share is at the root.
- Keys are wiped when they are dropped, and each operation clears the stack and the
  registers that it used.

## 0.2.0 - 2026-09-27

### Added

- `nas_eps`: the keys and the NAS protection of 4G.
- The keys of a move between 4G and 5G.

### Changed

- The minimum supported Rust version is 1.88.
