# Changelog

## Unreleased

### Added

- `nas_5gs::serving_network_name()`: the serving network name of a PLMN, with three digits
  of MNC.
- `nas_5gs::EphemeralPrivateKey` and `Protection::EciesWithEphemeral`: conceal a SUCI with
  a key that you choose, for a test with a known result.
- `from_slice()` for `HomeNetworkPrivateKey`, `HomeNetworkPublicKey` and
  `EphemeralPrivateKey`: a key of a profile from a slice, with an error for a wrong length.
- `EphemeralPrivateKey::shared_secret()`: the `SharedSecret` with a home network key.
- `wiped()`: clears the stack and the registers after code of your own that moves keys.

### Changed

- **Breaking:** `identity` is that of oxirush-utils 0.6. Update your other dependencies on
  oxirush-utils together.
- **Breaking:** `AccessKeyCount::Handover` is `AccessKeyCount::HandoverWithNewKey`: the COUNT
  2^32 - 1 is only for a KAMF or a KASME that the handover itself brings.
- **Breaking:** `SuciError::Identity` holds the error of the identity, which says why it cannot
  be concealed.

- **Breaking:** `re_establishment_nas_mac()` returns a `ReEstablishmentNasMac` with the fields
  `ul_nas_mac` and `dl_nas_mac`, not two `u16`.
- **Breaking:** `eap_aka_prime::Keys::derive()` returns a `Result`.
- `derive_kamf()` and `eap_aka_prime::Keys::derive()` refuse an IMSI with `imsi-` in front,
  which gave other keys. Pass `supi.identity()`.
- The text of each error is shorter and has one form: `invalid K: expected 16 octets,
  found 15`.
- `NasCount::estimate_from_low_bits()` returns `InvalidParameter`, not `OutOfRange`, for a
  number of bits that is not 1 to 8.

### Removed

- **Breaking:** `derive_kamf_prime()` and `KamfMobilityDirection`: use
  `derive_kamf_prime_idle()` or `derive_kamf_prime_handover()`.
- **Breaking:** `SecurityError::UnsupportedAlgorithm`: `Algorithm::try_from(number)?` returns the
  error of oxirush-utils, which `?` converts.
- **Breaking:** `kdf::build_s()`: `kdf::kdf()` takes FC and the parameters. A parameter can be
  a key, and `build_s()` left it in freed heap.
- **Breaking:** `VectorJob::into_vector()` and `AutnJob::into_response()`, which left a copy
  of the keys in the job. Use `vector()` and `response()`, which return a reference.

### Fixed

- `Milenage::answer_challenge()` left CK, IK and RES on the stack. With 0.5.0, call
  `check_autn()` and `auts()` instead.
- `{:?}` of a key that `kdf`, `extract_128` or `derive_algorithm_key` returned printed the key
  with zeroize 1.9.0. The crate now needs 1.9.1. With 0.5.0, run `cargo update -p zeroize`.
- `Milenage::new()`, `Milenage::with_constants()` and `Keys::kausf()` now clear what they
  used.
- In a build with `--cfg aes_backend="soft"`, MILENAGE could leave up to 184 octets of its
  stack uncleared.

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
