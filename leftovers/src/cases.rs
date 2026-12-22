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

//! The operations that are scanned, each with the values that it must not
//! leave.

use crate::values::{
    Secret, aes_secrets, cmac_secrets, eea3_iv, hmac_secrets, keystream_secrets, milenage_secrets,
    reversed, s, secret, without, zuc_stages,
};
use oxirush_security::batch::{self, CipherJob, MacJob};
use oxirush_security::eap_aka_prime;
use oxirush_security::identity::Algorithm;
use oxirush_security::identity::{Plmn, Supi};
use oxirush_security::kdf::{derive_algorithm_key, extract_128, kdf};
use oxirush_security::nas_5gs::{self, NasConnection};
use oxirush_security::{
    AccessKeyCount, Autn, Bearer, CipheringContext, Ck, Direction, Ik, IntegrityContext, NasCount,
    Rand, Snow3G, Zuc, constant_time_eq, nas_eps,
};
// The algorithms on a key and a message, which the NAS functions and the contexts run
use oxirush_security::hooks::{nea_cipher, nea_cipher_bits, nia_mac, nia_mac_bits};
use std::hint::black_box;
use std::mem::ManuallyDrop;
use std::sync::Arc;

/// An operation to scan.
pub struct Case {
    pub name: String,
    pub secrets: Vec<Secret>,
    /// What the operation returns in a register, which is the program's,
    /// and which nothing of the crate may keep a copy of on the stack. It
    /// is looked for on the stack alone, and where the crate is optimized:
    /// an unoptimized build keeps such a value in the frames that it goes
    /// through, as the documentation of the crate says.
    pub returned: Vec<Secret>,
    /// Whether the operation has a form for each kind of instructions. A
    /// derivation and a SUCI have one form.
    pub forms: usize,
    pub run: Arc<dyn Fn() + Send + Sync>,
}

/// A value on the heap for as long as the program runs: an operation gets
/// a reference to it, and no copy of it is on a stack.
pub fn kept<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

/// A value that is not dropped. To free or to wipe it would write on the
/// stack that the scan reads.
pub fn spare<T>(value: T) -> ManuallyDrop<T> {
    ManuallyDrop::new(value)
}

/// What an operation needs, made on the heap by a function of its own: the
/// copies that making it left on the stack are below the caller, where
/// [`here`](crate::here) paints over them.
#[inline(never)]
fn prepared<T>(make: impl FnOnce() -> T) -> ManuallyDrop<Box<T>> {
    ManuallyDrop::new(Box::new(make()))
}

pub fn octets<const N: usize>(hexadecimal: &str) -> [u8; N] {
    hex::decode(hexadecimal)
        .expect("hexadecimal digits")
        .try_into()
        .expect("the length of the value")
}

/// The key of the examples of FIPS 197, whose round keys are known.
const KEY: &str = "2b7e151628aed2a6abf7158809cf4f3c";
const COUNT: u32 = 0x1234;
const CIPHERING: [(&str, Algorithm); 3] = [
    ("128-EEA1", Algorithm::Snow3g),
    ("128-EEA2", Algorithm::Aes),
    ("128-EEA3", Algorithm::Zuc),
];
const INTEGRITY: [(&str, Algorithm); 3] = [
    ("128-EIA1", Algorithm::Snow3g),
    ("128-EIA2", Algorithm::Aes),
    ("128-EIA3", Algorithm::Zuc),
];

struct Cases(Vec<Case>);

impl Cases {
    fn add(
        &mut self,
        name: impl Into<String>,
        forms: usize,
        secrets: Vec<Secret>,
        run: impl Fn() + Send + Sync + 'static,
    ) {
        self.add_returning(name, forms, secrets, Vec::new(), run);
    }

    /// A case whose operation returns `returned` in a register.
    fn add_returning(
        &mut self,
        name: impl Into<String>,
        forms: usize,
        secrets: Vec<Secret>,
        returned: Vec<Secret>,
        run: impl Fn() + Send + Sync + 'static,
    ) {
        self.0.push(Case {
            name: name.into(),
            secrets,
            returned,
            forms,
            run: Arc::new(run),
        });
    }
}

pub fn all() -> Vec<Case> {
    let mut cases = Cases(Vec::new());
    algorithms(&mut cases);
    contexts(&mut cases);
    batches(&mut cases);
    generators(&mut cases);
    derivations(&mut cases);
    comparisons(&mut cases);
    milenage(&mut cases);
    suci(&mut cases);
    cases.0
}

/// What a ciphering algorithm handles with the key: what is expanded from
/// it, and the keystream of the message.
fn ciphering_secrets(key: &[u8; 16], algorithm: Algorithm, bearer: u8) -> Vec<Secret> {
    let key_of_algorithm = nas_eps::KNasEnc::new(key);
    let mut keystream = vec![0u8; 64];
    let (bearer_input, downlink) = (Bearer::new(bearer).expect("five bits"), Direction::Downlink);
    nea_cipher(
        &key_of_algorithm,
        COUNT,
        bearer_input,
        downlink,
        &mut keystream,
        algorithm,
    );
    let mut secrets = aes_secrets(key);
    secrets.push(reversed(key));
    secrets.extend(zuc_stages(key, &eea3_iv(COUNT, bearer, 1)));
    secrets.extend(keystream_secrets(&keystream));
    secrets
}

/// What an integrity algorithm handles with the key: what is expanded
/// from it, the subkeys of CMAC, and the keystream words of the two MACs
/// that have some.
fn integrity_secrets(key: &[u8; 16], bearer: u8) -> Vec<Secret> {
    let words =
        |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|word| word.to_le_bytes()).collect() };
    let mut secrets = aes_secrets(key);
    secrets.push(reversed(key));
    secrets.extend(cmac_secrets(key));

    // 128-EIA1: z1 to z5 of SNOW 3G with the IV of the MAC, of which P and
    // Q are two words each (TS 35.215 §4.4)
    let fresh = u32::from(bearer) << 27;
    let iv = [fresh ^ (1 << 15), COUNT ^ (1 << 31), fresh, COUNT];
    let mut swapped = [0u8; 16];
    for (at, chunk) in swapped.chunks_mut(4).enumerate() {
        chunk.copy_from_slice(&key[12 - 4 * at..16 - 4 * at]);
    }
    let iv: Vec<u8> = iv.iter().flat_map(|word| word.to_be_bytes()).collect();
    let mut z = [0u32; 5];
    Snow3G::new(&swapped, iv.as_slice().try_into().expect("16 octets")).fill(&mut z);
    secrets.push(secret("128-EIA1 z1 to z4", &words(&z[..4])));
    secrets.push(secret("128-EIA1 P", &words(&[z[1], z[0]])));
    secrets.push(secret("128-EIA1 Q", &words(&[z[3], z[2]])));

    // 128-EIA3: the keystream of ZUC with the IV of the MAC (TS 35.221 §4.2)
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&COUNT.to_be_bytes());
    iv[4] = bearer << 3;
    iv.copy_within(0..8, 8);
    iv[8] ^= 0x80;
    iv[14] ^= 0x80;
    let mut z = [0u32; 8];
    Zuc::new(key, &iv).fill(&mut z);
    secrets.push(secret("128-EIA3 keystream words 0 to 3", &words(&z[..4])));
    secrets.push(secret("128-EIA3 keystream words 4 to 7", &words(&z[4..])));
    secrets.extend(zuc_stages(key, &iv));
    secrets
}

fn algorithms(cases: &mut Cases) {
    let octets_of_key: [u8; 16] = octets(KEY);
    assert_eq!(
        hex::encode(crate::values::round_keys(&octets_of_key)[10]),
        "d014f9a8c9ee2589e13f0cc8b6630ca6",
        "the last round key of FIPS 197 Appendix A.1"
    );
    let enc = kept(nas_5gs::KNasEnc::new(&octets_of_key));
    let int = kept(nas_5gs::KNasInt::new(&octets_of_key));
    let eps_enc = kept(nas_eps::KNasEnc::new(&octets_of_key));
    let eps_int = kept(nas_eps::KNasInt::new(&octets_of_key));
    let count = NasCount::new(COUNT).expect("24 bits");
    let (access, downlink) = (NasConnection::ThreeGpp, Direction::Downlink);
    let bearer = Bearer::from(access);

    for (name, algorithm) in CIPHERING {
        let secrets = ciphering_secrets(&octets_of_key, algorithm, 1);
        for length in [64usize, 1500] {
            cases.add(
                format!("nea_cipher {name}, {length} octets"),
                3,
                secrets.clone(),
                move || {
                    let mut data = spare(vec![0u8; length]);
                    let key = black_box(enc);
                    crate::here();
                    nea_cipher(
                        key,
                        COUNT,
                        bearer,
                        downlink,
                        black_box(&mut data),
                        algorithm,
                    );
                },
            );
        }
        cases.add(
            format!("nea_cipher_bits {name}, 11997 bits"),
            3,
            secrets.clone(),
            move || {
                let mut data = spare(vec![0u8; 1500]);
                let (key, data) = (black_box(enc), black_box(&mut data));
                crate::here();
                let value = spare(nea_cipher_bits(
                    key, COUNT, bearer, downlink, data, 11997, algorithm,
                ));
                crate::owned(&value);
            },
        );
        cases.add(
            format!("nas_5gs::nas_cipher {name}, 64 octets"),
            3,
            secrets.clone(),
            move || {
                let mut data = spare(vec![0u8; 64]);
                let (key, data) = (black_box(enc), black_box(&mut data));
                crate::here();
                nas_5gs::nas_cipher(key, count, access, downlink, data, algorithm);
            },
        );
        cases.add(
            format!("nas_eps::nas_cipher {name}, 64 octets"),
            3,
            ciphering_secrets(&octets_of_key, algorithm, 0),
            move || {
                let mut data = spare(vec![0u8; 64]);
                let (key, data) = (black_box(eps_enc), black_box(&mut data));
                crate::here();
                nas_eps::nas_cipher(key, count, downlink, data, algorithm);
            },
        );
    }

    for (name, algorithm) in INTEGRITY {
        let secrets = integrity_secrets(&octets_of_key, 1);
        for length in [61usize, 1500] {
            cases.add(
                format!("nia_mac {name}, {length} octets"),
                3,
                secrets.clone(),
                move || {
                    let data = spare(vec![0x5au8; length]);
                    let (key, data) = (black_box(int), black_box(&data));
                    crate::here();
                    let value = spare(nia_mac(key, COUNT, bearer, downlink, data, algorithm));
                    crate::owned(&value);
                },
            );
        }
        cases.add(
            format!("nia_mac_bits {name}, 11997 bits"),
            3,
            secrets.clone(),
            move || {
                let data = spare(vec![0x5au8; 1500]);
                let (key, data) = (black_box(int), black_box(&data));
                crate::here();
                let value = spare(nia_mac_bits(
                    key, COUNT, bearer, downlink, data, 11997, algorithm,
                ));
                crate::owned(&value);
            },
        );
        cases.add(
            format!("nas_5gs::nas_mac {name}, 61 octets"),
            3,
            secrets.clone(),
            move || {
                let data = spare(vec![0x5au8; 61]);
                let (key, data) = (black_box(int), black_box(&data));
                crate::here();
                let value = spare(nas_5gs::nas_mac(
                    key, count, access, downlink, data, algorithm,
                ));
                crate::owned(&value);
            },
        );
        cases.add(
            format!("nas_5gs::nas_container_mac {name}"),
            3,
            aes_secrets(&octets_of_key),
            move || {
                let key = black_box(int);
                crate::here();
                let value = spare(nas_5gs::nas_container_mac(
                    key,
                    &[0x22, 0x15, 0x22],
                    algorithm,
                ));
                crate::owned(&value);
            },
        );
        let eps_secrets = integrity_secrets(&octets_of_key, 0);
        cases.add(
            format!("nas_eps::nas_mac {name}, 61 octets"),
            3,
            eps_secrets.clone(),
            move || {
                let data = spare(vec![0x5au8; 61]);
                let (key, data) = (black_box(eps_int), black_box(&data));
                crate::here();
                let value = spare(nas_eps::nas_mac(key, count, downlink, data, algorithm));
                crate::owned(&value);
            },
        );
        cases.add(
            format!("nas_eps::service_request_short_mac {name}"),
            3,
            aes_secrets(&octets_of_key),
            move || {
                let key = black_box(eps_int);
                crate::here();
                let value = spare(nas_eps::service_request_short_mac(
                    key, count, 0xc7, 0x34, algorithm,
                ));
                crate::owned(&value);
            },
        );
        cases.add(
            format!("nas_eps::re_establishment_nas_mac {name}"),
            3,
            aes_secrets(&octets_of_key),
            move || {
                let key = black_box(eps_int);
                crate::here();
                let value = spare(nas_eps::re_establishment_nas_mac(
                    key,
                    count,
                    0x0123_4567,
                    algorithm,
                ));
                crate::owned(&value);
            },
        );
    }
}

fn contexts(cases: &mut Cases) {
    let octets_of_key: [u8; 16] = octets(KEY);
    let enc = kept(nas_5gs::KNasEnc::new(&octets_of_key));
    let int = kept(nas_5gs::KNasInt::new(&octets_of_key));
    let (bearer, downlink) = (Bearer::from(NasConnection::ThreeGpp), Direction::Downlink);

    for (name, algorithm) in CIPHERING {
        let secrets = ciphering_secrets(&octets_of_key, algorithm, 1);
        cases.add(
            format!("CipheringContext::new {name}"),
            3,
            aes_secrets(&octets_of_key),
            move || {
                crate::here();
                let value = spare(CipheringContext::new(black_box(enc), algorithm));
                crate::owned(&value);
            },
        );
        for length in [64usize, 1500] {
            cases.add(
                format!("CipheringContext::cipher {name}, {length} octets"),
                3,
                secrets.clone(),
                move || {
                    // The context is made in the form of the code that
                    // the operation runs in, and is wiped when it is
                    // dropped
                    let context = prepared(|| CipheringContext::new(enc, algorithm));
                    let mut data = spare(vec![0u8; length]);
                    crate::here();
                    black_box(&context).cipher(COUNT, bearer, downlink, black_box(&mut data));
                },
            );
        }
        cases.add(
            format!("CipheringContext::cipher_bits {name}, 11997 bits"),
            3,
            secrets.clone(),
            move || {
                let context = prepared(|| CipheringContext::new(enc, algorithm));
                let mut data = spare(vec![0u8; 1500]);
                let data = black_box(&mut data);
                crate::here();
                let value =
                    spare(black_box(&context).cipher_bits(COUNT, bearer, downlink, data, 11997));
                crate::owned(&value);
            },
        );
    }
    for (name, algorithm) in INTEGRITY {
        let secrets = integrity_secrets(&octets_of_key, 1);
        let mut of_key = aes_secrets(&octets_of_key);
        of_key.extend(cmac_secrets(&octets_of_key));
        cases.add(
            format!("IntegrityContext::new {name}"),
            3,
            of_key,
            move || {
                crate::here();
                let value = spare(IntegrityContext::new(black_box(int), algorithm));
                crate::owned(&value);
            },
        );
        for length in [61usize, 1500] {
            cases.add(
                format!("IntegrityContext::mac {name}, {length} octets"),
                3,
                secrets.clone(),
                move || {
                    let context = prepared(|| IntegrityContext::new(int, algorithm));
                    let data = spare(vec![0x5au8; length]);
                    crate::here();
                    let value =
                        spare(black_box(&context).mac(COUNT, bearer, downlink, black_box(&data)));
                    crate::owned(&value);
                },
            );
        }
        cases.add(
            format!("IntegrityContext::mac_bits {name}, 11997 bits"),
            3,
            secrets.clone(),
            move || {
                let context = prepared(|| IntegrityContext::new(int, algorithm));
                let data = spare(vec![0x5au8; 1500]);
                let data = black_box(&data);
                crate::here();
                let value =
                    spare(black_box(&context).mac_bits(COUNT, bearer, downlink, data, 11997));
                crate::owned(&value);
            },
        );
    }
}

/// Messages that each have a key of their own: every one of an algorithm,
/// then of the three in turn, from keys and from contexts. Sixteen fill
/// the generators and the chains that run side by side; one, two and three
/// take those of fewer messages.
fn batches(cases: &mut Cases) {
    const MESSAGES: usize = 16;
    const SIZES: [(usize, usize); 5] = [(16, 64), (16, 1500), (1, 64), (2, 64), (3, 64)];
    let keys: Vec<[u8; 16]> = (0..MESSAGES)
        .map(|index| {
            let mut key: [u8; 16] = octets(KEY);
            key[0] ^= index as u8;
            key[15] ^= (index as u8) << 4;
            key
        })
        .collect();
    let enc = kept(keys.iter().map(nas_5gs::KNasEnc::new).collect::<Vec<_>>());
    let int = kept(keys.iter().map(nas_5gs::KNasInt::new).collect::<Vec<_>>());
    let (bearer, downlink) = (Bearer::from(NasConnection::ThreeGpp), Direction::Downlink);

    // Every message of one algorithm, then the three in turn
    let mut kinds: Vec<(String, Option<usize>)> = Vec::new();
    for (at, (name, _)) in CIPHERING.iter().enumerate() {
        kinds.push((format!("of {name}"), Some(at)));
    }
    kinds.push(("of the three algorithms".into(), None));

    for (kind, one) in kinds {
        let algorithm_of = Arc::new(move |index: usize| one.unwrap_or(index % 3));
        // The keys of the first messages with what is expanded from them,
        // and the keystream of the first message of each algorithm
        let mut secrets = Vec::new();
        for (index, key) in keys.iter().enumerate().take(4) {
            let algorithm = CIPHERING[algorithm_of(index)].1;
            let mut of_message = ciphering_secrets(key, algorithm, 1);
            if index > 0 {
                of_message.truncate(7);
            }
            secrets.extend(of_message);
        }
        for (form, contexts) in [("keys", false), ("contexts", true)] {
            for (messages, length) in SIZES {
                let of = algorithm_of.clone();
                cases.add(
                    format!("batch::cipher {kind}, {messages} x {length} octets, from {form}"),
                    3,
                    secrets.clone(),
                    move || {
                        let mut data = spare(vec![vec![0u8; length]; messages]);
                        let contexts = prepared(|| -> Vec<CipheringContext> {
                            (0..messages)
                                .filter(|_| contexts)
                                .map(|index| {
                                    CipheringContext::new(&enc[index], CIPHERING[of(index)].1)
                                })
                                .collect()
                        });
                        let jobs: Vec<CipherJob<'_>> = data
                            .iter_mut()
                            .enumerate()
                            .map(|(index, data)| match contexts.get(index) {
                                Some(context) => context.job(COUNT, bearer, downlink, data),
                                None => {
                                    let algorithm = CIPHERING[of(index)].1;
                                    CipherJob::new(
                                        &enc[index],
                                        COUNT,
                                        bearer,
                                        downlink,
                                        data,
                                        algorithm,
                                    )
                                }
                            })
                            .collect();
                        let mut jobs = spare(jobs);
                        crate::here();
                        batch::cipher(black_box(&mut jobs));
                    },
                );
            }
        }

        let mut secrets = Vec::new();
        for key in keys.iter().take(4) {
            secrets.extend(integrity_secrets(key, 1));
        }
        for (form, contexts) in [("keys", false), ("contexts", true)] {
            for (messages, length) in SIZES {
                let of = algorithm_of.clone();
                let kind = kind.replace("EEA", "EIA");
                let length = length - 3;
                cases.add(
                    format!("batch::mac {kind}, {messages} x {length} octets, from {form}"),
                    3,
                    secrets.clone(),
                    move || {
                        let data = spare(vec![vec![0x5au8; length]; messages]);
                        let contexts = prepared(|| -> Vec<IntegrityContext> {
                            (0..messages)
                                .filter(|_| contexts)
                                .map(|index| {
                                    IntegrityContext::new(&int[index], INTEGRITY[of(index)].1)
                                })
                                .collect()
                        });
                        let jobs: Vec<MacJob<'_>> = data
                            .iter()
                            .enumerate()
                            .map(|(index, data)| match contexts.get(index) {
                                Some(context) => context.job(COUNT, bearer, downlink, data),
                                None => {
                                    let algorithm = INTEGRITY[of(index)].1;
                                    MacJob::new(
                                        &int[index],
                                        COUNT,
                                        bearer,
                                        downlink,
                                        data,
                                        algorithm,
                                    )
                                }
                            })
                            .collect();
                        let mut jobs = spare(jobs);
                        crate::here();
                        batch::mac(black_box(&mut jobs));
                    },
                );
            }
        }
    }
}

/// The two keystream generators, which a program may use by themselves.
fn generators(cases: &mut Cases) {
    let key: &'static [u8; 16] = kept(octets(KEY));
    let iv: &'static [u8; 16] = kept(octets("000102030405060708090a0b0c0d0e0f"));
    let words =
        |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|word| word.to_le_bytes()).collect() };

    let mut expected = [0u32; 40];
    Snow3G::new(key, iv).fill(&mut expected);
    let big_endian: Vec<u8> = key
        .chunks(4)
        .flat_map(|word| word.iter().rev().copied().collect::<Vec<u8>>())
        .collect();
    let secrets = vec![
        secret("the key", key),
        secret("the key, as words", &big_endian),
        secret("keystream words 0 to 3", &words(&expected[..4])),
        secret("keystream words 36 to 39", &words(&expected[36..])),
    ];
    cases.add("Snow3G::new", 3, secrets.clone(), move || {
        crate::here();
        let value = spare(Snow3G::new(black_box(key), black_box(iv)));
        crate::owned(&value);
    });
    cases.add("Snow3G::fill", 3, secrets.clone(), move || {
        let mut generator = prepared(|| Snow3G::new(black_box(key), black_box(iv)));
        let mut keystream = spare(vec![0u32; 40]);
        crate::here();
        generator.fill(black_box(&mut keystream));
    });
    let returned = returned_words(&expected[..4]);
    cases.add_returning("Snow3G::next_word", 3, secrets, returned, move || {
        let mut generator = prepared(|| Snow3G::new(black_box(key), black_box(iv)));
        let mut keystream = spare(vec![0u32; 4]);
        crate::here();
        for word in keystream.iter_mut() {
            *word = generator.next_word();
        }
    });

    Zuc::new(key, iv).fill(&mut expected);
    let mut secrets = vec![
        secret("the key", key),
        secret("keystream words 0 to 3", &words(&expected[..4])),
        secret("keystream words 36 to 39", &words(&expected[36..])),
    ];
    secrets.extend(zuc_stages(key, iv));
    cases.add("Zuc::new", 3, secrets.clone(), move || {
        crate::here();
        let value = spare(Zuc::new(black_box(key), black_box(iv)));
        crate::owned(&value);
    });
    cases.add("Zuc::fill", 3, secrets.clone(), move || {
        let mut generator = prepared(|| Zuc::new(black_box(key), black_box(iv)));
        let mut keystream = spare(vec![0u32; 40]);
        crate::here();
        generator.fill(black_box(&mut keystream));
    });
    let returned = returned_words(&expected[..4]);
    cases.add_returning("Zuc::next_word", 3, secrets, returned, move || {
        let mut generator = prepared(|| Zuc::new(black_box(key), black_box(iv)));
        let mut keystream = spare(vec![0u32; 4]);
        crate::here();
        for word in keystream.iter_mut() {
            *word = generator.next_word();
        }
    });
}

/// The keystream words that `next_word` returns, one at a time in a
/// register.
fn returned_words(words: &[u32]) -> Vec<Secret> {
    (words.iter().enumerate())
        .map(|(at, word)| secret(&format!("keystream word {at}"), &word.to_le_bytes()))
        .collect()
}

/// A derivation, with the key of its HMAC and the string S that it hashes
/// when the scan knows it: the key, its two padded blocks, and then the
/// inner hash and the 256 bits of the result.
fn derivation(
    cases: &mut Cases,
    name: &str,
    key: &[u8],
    s: Option<Vec<u8>>,
    run: impl Fn() + Send + Sync + 'static,
) {
    let mut secrets = hmac_secrets(
        "the key of the derivation",
        key,
        s.as_deref().unwrap_or(&[]),
    );
    if s.is_none() {
        secrets.truncate(3);
    }
    cases.add(name, 1, secrets, run);
}

fn derivations(cases: &mut Cases) {
    let ck = kept(Ck::new(&octets("b40ba9a3c58b2a05bbf0d987b21bf8cb")));
    let ik = kept(Ik::new(&octets("f769bcd751044604127672711c6d3441")));
    let rand = kept(Rand::new(&octets("23553cbe9637a89d218ae64dae47bf35")));
    let autn = kept(Autn::new(&octets("55f328b43577b9b94a9ffac354dfafb3")));
    let ck_ik: Vec<u8> = [&ck.as_octets()[..], ik.as_octets()].concat();
    let sn: &'static [u8] = b"5G:mnc093.mcc208.3gppnetwork.org";
    let res: &'static [u8] = kept(octets::<8>("a54211d5e3ba50bf"));
    let supi = kept(Supi::imsi("208930000000001").expect("an IMSI"));
    let count = NasCount::new(0x01_0203).expect("24 bits");
    let (nea2, nia2) = (Algorithm::Aes, Algorithm::Aes);

    // The keys of the 5GS hierarchy, each distinct
    let key = |first: u8| -> [u8; 32] { core::array::from_fn(|at| first ^ (at as u8 * 7)) };
    let kausf = kept(nas_5gs::KAusf::new(&key(0x11)));
    let kseaf = kept(nas_5gs::KSeaf::new(&key(0x22)));
    let kamf = kept(nas_5gs::KAmf::new(&key(0x33)));
    let kgnb = kept(nas_5gs::KGnb::new(&key(0x44)));
    let nh = kept(nas_5gs::Nh::new(&key(0x55)));
    let kn3iwf = kept(nas_5gs::KN3iwf::new(&key(0x66)));
    let kasme = kept(nas_eps::KAsme::new(&key(0x77)));
    let kenb = kept(nas_eps::KEnb::new(&key(0x88)));
    let eps_nh = kept(nas_eps::Nh::new(&key(0x99)));

    let s_kausf = s(0x6a, &[sn, &autn.as_octets()[..6]]);
    derivation(
        cases,
        "nas_5gs::derive_kausf",
        &ck_ik,
        Some(s_kausf),
        move || {
            crate::here();
            let value = spare(nas_5gs::derive_kausf(
                black_box(ck),
                black_box(ik),
                sn,
                autn,
            ));
            crate::owned(&value);
        },
    );
    // The keys of EAP-AKA': CK' and IK' of the network name, then those of
    // PRF', whose key is IK' || CK'
    let s_ck_ik_prime = s(0x20, &[sn, &autn.as_octets()[..6]]);
    derivation(
        cases,
        "eap_aka_prime::derive_ck_ik_prime",
        &ck_ik,
        Some(s_ck_ik_prime),
        move || {
            crate::here();
            let value = spare(eap_aka_prime::derive_ck_ik_prime(
                black_box(ck),
                black_box(ik),
                sn,
                autn,
            ));
            crate::owned(&value);
        },
    );
    let ck_prime = kept(eap_aka_prime::CkPrime::new(&octets(
        "0093962d0dd84aa5684b045c9edffa04",
    )));
    let ik_prime = kept(eap_aka_prime::IkPrime::new(&octets(
        "ccfc230ca74fcc96c0a5d61164f5a76c",
    )));
    let ik_ck_prime: Vec<u8> = [&ik_prime.as_octets()[..], ck_prime.as_octets()].concat();
    derivation(
        cases,
        "eap_aka_prime::Keys::derive",
        &ik_ck_prime,
        None,
        move || {
            crate::here();
            let value = spare(eap_aka_prime::Keys::derive(
                black_box(ck_prime),
                black_box(ik_prime),
                b"0208930000000001",
            ));
            crate::owned(&value);
        },
    );
    // KAUSF is the first half of the EMSK
    let keys = kept(eap_aka_prime::Keys::derive(ck_prime, ik_prime, b"0").expect("an identity"));
    let emsk = &keys.emsk().as_octets()[..32];
    let of_emsk = vec![secret("the first half of the EMSK", emsk)];
    cases.add("eap_aka_prime::Keys::kausf", 1, of_emsk, move || {
        crate::here();
        let value = spare(black_box(keys).kausf());
        crate::owned(&value);
    });
    let packet: &'static [u8] = kept([0x5a; 60]);
    let k_aut = keys.k_aut();
    derivation(
        cases,
        "eap_aka_prime::KAut::mac",
        k_aut.as_octets(),
        Some(packet.to_vec()),
        move || {
            crate::here();
            let value = spare(black_box(k_aut).mac(packet));
            crate::owned(&value);
        },
    );
    let s_res = s(0x6b, &[sn, rand.as_octets(), res]);
    derivation(
        cases,
        "nas_5gs::compute_res_star",
        &ck_ik,
        Some(s_res.clone()),
        move || {
            crate::here();
            let value = spare(nas_5gs::compute_res_star(
                black_box(ck),
                black_box(ik),
                sn,
                rand,
                res,
            ));
            crate::owned(&value);
        },
    );
    derivation(
        cases,
        "nas_5gs::compute_xres_star",
        &ck_ik,
        Some(s_res),
        move || {
            crate::here();
            let value = spare(nas_5gs::compute_xres_star(
                black_box(ck),
                black_box(ik),
                sn,
                rand,
                res,
            ));
            crate::owned(&value);
        },
    );
    let s_kseaf = s(0x6c, &[sn]);
    derivation(
        cases,
        "nas_5gs::derive_kseaf",
        kausf.as_octets(),
        Some(s_kseaf),
        move || {
            crate::here();
            let value = spare(nas_5gs::derive_kseaf(black_box(kausf), sn));
            crate::owned(&value);
        },
    );
    let s_kamf = s(0x6d, &[b"208930000000001", &[0, 0]]);
    derivation(
        cases,
        "nas_5gs::derive_kamf",
        kseaf.as_octets(),
        Some(s_kamf),
        move || {
            crate::here();
            let value = spare(nas_5gs::derive_kamf(
                black_box(kseaf),
                supi.identity(),
                &[0, 0],
            ));
            crate::owned(&value);
        },
    );
    let s_knas = s(0x69, &[&[0x01], &[0x02]]);
    derivation(
        cases,
        "nas_5gs::derive_knas_enc",
        kamf.as_octets(),
        Some(s_knas),
        move || {
            crate::here();
            let value = spare(nas_5gs::derive_knas_enc(black_box(kamf), nea2));
            crate::owned(&value);
        },
    );

    // A program that moves what a derivation returns to the heap: the key
    // crosses the program's frames on its way there, and `wiped` clears
    // them. The derived key is on the heap alone.
    let moved = nas_5gs::derive_knas_int(kamf, nia2);
    let mut secrets = hmac_secrets("the key of the derivation", kamf.as_octets(), &[]);
    secrets.truncate(3);
    secrets.push(secret("KNASint, moved to the heap", moved.as_octets()));
    cases.add(
        "wiped, nas_5gs::derive_knas_int moved to the heap",
        1,
        secrets,
        move || {
            crate::here();
            let boxed = spare(oxirush_security::wiped(|| {
                Box::new(nas_5gs::derive_knas_int(black_box(kamf), nia2))
            }));
            crate::owned(&boxed);
        },
    );

    macro_rules! of {
        ($name:literal, $key:expr, $call:expr) => {
            derivation(cases, $name, $key.as_octets(), None, move || {
                crate::here();
                let value = spare($call);
                crate::owned(&value);
            });
        };
        // A derivation with a parameter that is a key
        ($name:literal, $key:expr, $fc:literal, $parameter:expr, $call:expr) => {
            let s = s($fc, &[$parameter.as_octets()]);
            let mut secrets = hmac_secrets("the key of the derivation", $key.as_octets(), &s);
            secrets.push(secret("the key in S", $parameter.as_octets()));
            cases.add($name, 1, secrets, move || {
                crate::here();
                let value = spare($call);
                crate::owned(&value);
            });
        };
    }
    of!(
        "nas_5gs::derive_knas_int",
        kamf,
        nas_5gs::derive_knas_int(black_box(kamf), nia2)
    );
    of!(
        "nas_5gs::derive_kgnb",
        kamf,
        nas_5gs::derive_kgnb(black_box(kamf), count)
    );
    of!(
        "nas_5gs::derive_kgnb, at a handover",
        kamf,
        nas_5gs::derive_kgnb(black_box(kamf), AccessKeyCount::HandoverWithNewKey)
    );
    of!(
        "nas_5gs::derive_kn3iwf",
        kamf,
        nas_5gs::derive_kn3iwf(black_box(kamf), count)
    );
    of!(
        "nas_5gs::derive_krrc_enc",
        kgnb,
        nas_5gs::derive_krrc_enc(black_box(kgnb), nea2)
    );
    of!(
        "nas_5gs::derive_krrc_int",
        kgnb,
        nas_5gs::derive_krrc_int(black_box(kgnb), nia2)
    );
    of!(
        "nas_5gs::derive_kup_enc",
        kgnb,
        nas_5gs::derive_kup_enc(black_box(kgnb), nea2)
    );
    of!(
        "nas_5gs::derive_kup_int",
        kgnb,
        nas_5gs::derive_kup_int(black_box(kgnb), nia2)
    );
    of!(
        "nas_5gs::derive_kng_ran_star",
        kgnb,
        nas_5gs::derive_kng_ran_star(black_box(kgnb), 501, 632_628)
    );
    of!(
        "nas_5gs::derive_kng_ran_star, from NH",
        nh,
        nas_5gs::derive_kng_ran_star(black_box(nh), 501, 632_628)
    );
    of!(
        "nas_5gs::derive_kng_ran_star_ng_enb",
        kgnb,
        nas_5gs::derive_kng_ran_star_ng_enb(black_box(kgnb), 503, 6_300)
    );
    of!(
        "nas_5gs::derive_nh",
        kamf,
        0x6f,
        kgnb,
        nas_5gs::derive_nh(black_box(kamf), kgnb)
    );
    of!(
        "nas_5gs::derive_mapped_kasme_idle",
        kamf,
        nas_5gs::derive_mapped_kasme_idle(black_box(kamf), count)
    );
    of!(
        "nas_5gs::derive_mapped_kasme_handover",
        kamf,
        nas_5gs::derive_mapped_kasme_handover(black_box(kamf), count)
    );
    of!(
        "nas_5gs::derive_mapped_kamf_idle",
        kasme,
        nas_5gs::derive_mapped_kamf_idle(black_box(kasme), count)
    );
    of!(
        "nas_5gs::derive_mapped_kamf_handover",
        kasme,
        0x76,
        eps_nh,
        nas_5gs::derive_mapped_kamf_handover(black_box(kasme), eps_nh)
    );
    of!(
        "nas_5gs::derive_kamf_prime_idle",
        kamf,
        nas_5gs::derive_kamf_prime_idle(black_box(kamf), count)
    );
    of!(
        "nas_5gs::derive_kamf_prime_handover",
        kamf,
        nas_5gs::derive_kamf_prime_handover(black_box(kamf), count)
    );
    of!(
        "nas_5gs::derive_ksn",
        kgnb,
        nas_5gs::derive_ksn(black_box(kgnb), 7)
    );
    of!(
        "nas_5gs::derive_sor_mac_ausf",
        kausf,
        nas_5gs::derive_sor_mac_ausf(black_box(kausf), &[1, 2], 1, Some(&[0xaa, 0xbb]))
    );
    of!(
        "nas_5gs::derive_sor_mac_ue",
        kausf,
        nas_5gs::derive_sor_mac_ue(black_box(kausf), 1)
    );
    of!(
        "nas_5gs::derive_upu_mac_ausf",
        kausf,
        nas_5gs::derive_upu_mac_ausf(black_box(kausf), &[0xaa, 0xbb, 0xcc], 1)
    );
    of!(
        "nas_5gs::derive_upu_mac_ue",
        kausf,
        nas_5gs::derive_upu_mac_ue(black_box(kausf), 1)
    );
    of!(
        "nas_5gs::derive_tnap_usage_key",
        kn3iwf,
        nas_5gs::derive_tnap_usage_key(black_box(kn3iwf), nas_5gs::TnapKeyUsage::Ipsec)
    );
    of!(
        "nas_5gs::derive_kiab",
        kgnb,
        nas_5gs::derive_kiab(
            black_box(kgnb),
            [192, 0, 2, 1].into(),
            [198, 51, 100, 2].into(),
        )
    );
    let ksn = kept(nas_5gs::KSn::new(&key(0xcc)));
    of!(
        "nas_5gs::derive_kiab, from KSN",
        ksn,
        nas_5gs::derive_kiab(
            black_box(ksn),
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1].into(),
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2].into(),
        )
    );
    of!(
        "nas_5gs::derive_kasme_srvcc",
        kamf,
        nas_5gs::derive_kasme_srvcc(black_box(kamf), count)
    );

    // RES* and XRES* go through SHA-256 alone: the scan looks for them
    let res_star = kept(nas_5gs::ResStar::new(&octets(
        "5cc9527f4d21c43bee83a15443acf1c4",
    )));
    let xres_star = kept(nas_5gs::XresStar::new(res_star.as_octets()));
    let of_hash = vec![secret("RES*", res_star.as_octets())];
    cases.add(
        "nas_5gs::compute_hres_star",
        1,
        of_hash.clone(),
        move || {
            crate::here();
            let value = spare(nas_5gs::compute_hres_star(rand, black_box(res_star)));
            crate::owned(&value);
        },
    );
    cases.add("nas_5gs::compute_hxres_star", 1, of_hash, move || {
        crate::here();
        let value = spare(nas_5gs::compute_hxres_star(rand, black_box(xres_star)));
        crate::owned(&value);
    });

    let plmn = Plmn::new("208", "93").expect("an MCC and an MNC");
    let s_kasme = s(0x10, &[&plmn.to_nas_octets(), &autn.as_octets()[..6]]);
    derivation(
        cases,
        "nas_eps::derive_kasme",
        &ck_ik,
        Some(s_kasme),
        move || {
            crate::here();
            let value = spare(nas_eps::derive_kasme(
                black_box(ck),
                black_box(ik),
                plmn,
                autn,
            ));
            crate::owned(&value);
        },
    );
    derivation(
        cases,
        "nas_eps::derive_kasme_handover",
        &ck_ik,
        None,
        move || {
            crate::here();
            let value = spare(nas_eps::derive_kasme_handover(
                black_box(ck),
                black_box(ik),
                0x1234_5678,
            ));
            crate::owned(&value);
        },
    );
    derivation(
        cases,
        "nas_eps::derive_kasme_idle_mobility",
        &ck_ik,
        None,
        move || {
            crate::here();
            let value = spare(nas_eps::derive_kasme_idle_mobility(
                black_box(ck),
                black_box(ik),
                1,
                2,
            ));
            crate::owned(&value);
        },
    );
    of!(
        "nas_eps::derive_kenb",
        kasme,
        nas_eps::derive_kenb(black_box(kasme), count)
    );
    // The key of an ng-eNB, for the derivations of an eNB
    cases.add(
        "nas_eps::KEnb::from(&KGnb)",
        1,
        vec![secret("the key", kgnb.as_octets())],
        move || {
            crate::here();
            let value = spare(nas_eps::KEnb::from(black_box(kgnb)));
            crate::owned(&value);
        },
    );
    cases.add(
        "nas_eps::KEnb::from(&KSn)",
        1,
        vec![secret("the key", ksn.as_octets())],
        move || {
            crate::here();
            let value = spare(nas_eps::KEnb::from(black_box(ksn)));
            crate::owned(&value);
        },
    );
    of!(
        "nas_eps::derive_nh",
        kasme,
        0x12,
        kenb,
        nas_eps::derive_nh(black_box(kasme), kenb)
    );
    of!(
        "nas_eps::derive_kenb_star",
        kenb,
        nas_eps::derive_kenb_star(black_box(kenb), 42, 6300)
    );
    of!(
        "nas_eps::derive_kenb_star, from NH",
        eps_nh,
        nas_eps::derive_kenb_star(black_box(eps_nh), 42, 6300)
    );
    of!(
        "nas_eps::derive_knas_enc",
        kasme,
        nas_eps::derive_knas_enc(black_box(kasme), nea2)
    );
    of!(
        "nas_eps::derive_knas_int",
        kasme,
        nas_eps::derive_knas_int(black_box(kasme), nia2)
    );
    of!(
        "nas_eps::derive_krrc_enc",
        kenb,
        nas_eps::derive_krrc_enc(black_box(kenb), nea2)
    );
    of!(
        "nas_eps::derive_krrc_int",
        kenb,
        nas_eps::derive_krrc_int(black_box(kenb), nia2)
    );
    of!(
        "nas_eps::derive_kup_enc",
        kenb,
        nas_eps::derive_kup_enc(black_box(kenb), nea2)
    );
    of!(
        "nas_eps::derive_kup_int",
        kenb,
        nas_eps::derive_kup_int(black_box(kenb), nia2)
    );
    of!(
        "nas_eps::derive_ck_ik_handover",
        kasme,
        nas_eps::derive_ck_ik_handover(black_box(kasme), count)
    );
    of!(
        "nas_eps::derive_ck_ik_idle_mobility",
        kasme,
        nas_eps::derive_ck_ik_idle_mobility(black_box(kasme), count)
    );
    of!(
        "nas_eps::derive_ck_ik_srvcc",
        kasme,
        nas_eps::derive_ck_ik_srvcc(black_box(kasme), count)
    );
    of!(
        "nas_eps::derive_nas_token",
        kasme,
        nas_eps::derive_nas_token(black_box(kasme), count)
    );
    of!(
        "nas_eps::derive_skenb",
        kenb,
        nas_eps::derive_skenb(black_box(kenb), 0x0123)
    );
    of!(
        "nas_eps::derive_skgnb",
        kenb,
        nas_eps::derive_skgnb(black_box(kenb), 0x0123)
    );
    of!(
        "nas_eps::derive_lwip_psk",
        kenb,
        nas_eps::derive_lwip_psk(black_box(kenb), 0x0123)
    );
    of!(
        "nas_eps::derive_skwt",
        kenb,
        nas_eps::derive_skwt(black_box(kenb), 0x0123)
    );
    let master: &'static [u8; 32] = kept(key(0xaa));
    derivation(cases, "nas_eps::derive_kn", master, None, move || {
        crate::here();
        let value = spare(nas_eps::derive_kn(
            black_box(master),
            &[0x01, 0x23],
            b"208930000000001",
        ));
        crate::owned(&value);
    });
    of!(
        "kdf::kdf, NH from KAMF and KgNB",
        kamf,
        0x6f,
        kgnb,
        kdf(
            black_box(kamf).as_octets(),
            0x6f,
            &[black_box(kgnb).as_octets()]
        )
    );
    let s_key = s(0x69, &[&[0x02], &[0x02]]);
    derivation(
        cases,
        "kdf::derive_algorithm_key",
        master,
        Some(s_key),
        move || {
            crate::here();
            let value = spare(derive_algorithm_key(black_box(master), 0x69, 0x02, 0x02));
            crate::owned(&value);
        },
    );
    let derived: &'static [u8; 32] = kept(core::array::from_fn(|at| 0xbb ^ (at as u8 * 5)));
    let of_derived = vec![secret("the 256 bits that are derived", derived)];
    cases.add("kdf::extract_128", 1, of_derived, move || {
        crate::here();
        let value = spare(extract_128(black_box(derived)));
        crate::owned(&value);
    });
}

fn comparisons(cases: &mut Cases) {
    let expected: &'static [u8; 16] = kept(octets("5cc9527f4d21c43bee83a15443acf1c4"));
    let xres_star = kept(nas_5gs::XresStar::new(expected));
    let res_star = kept(nas_5gs::ResStar::new(expected));
    let kamf = kept(nas_5gs::KAmf::new(&core::array::from_fn(|at| {
        0x33 ^ (at as u8 * 7)
    })));
    let other = kept(kamf.clone());
    let of_response = vec![secret("XRES*", expected)];
    cases.add("constant_time_eq", 1, of_response.clone(), move || {
        crate::here();
        let value = spare(constant_time_eq(
            black_box(expected),
            black_box(res_star.as_octets()),
        ));
        crate::owned(&value);
    });
    cases.add("XresStar::accepts", 1, of_response, move || {
        crate::here();
        let value = spare(black_box(xres_star).accepts(black_box(res_star)));
        crate::owned(&value);
    });
    let hxres_star = kept(nas_5gs::HxresStar::new(expected));
    let hres_star = kept(nas_5gs::HresStar::new(expected));
    let of_hash = vec![secret("HXRES*", expected)];
    cases.add("HxresStar::accepts", 1, of_hash, move || {
        crate::here();
        let value = spare(black_box(hxres_star).accepts(black_box(hres_star)));
        crate::owned(&value);
    });
    let of_key = vec![secret("KAMF", kamf.as_octets())];
    cases.add("a key == a key", 1, of_key, move || {
        crate::here();
        let value = spare(black_box(kamf) == black_box(other));
        crate::owned(&value);
    });
}

/// MILENAGE with the subscriber of test set 1 of TS 35.208: each function,
/// and the authentication of TS 33.102 on them, with what they handle of K
/// and OPc that they do not return.
fn milenage(cases: &mut Cases) {
    use oxirush_security::milenage::{Amf, Auts, Constants, K, Milenage, Op, Opc, Sqn};
    let k_octets: [u8; 16] = octets("465b5ce8b199b49faa5f0a2ee238a6bc");
    let opc_octets: [u8; 16] = octets("cd63cb71954a9f4e48a5994e37a02baf");
    let (rand_octets, sqn_octets, amf_octets): ([u8; 16], [u8; 6], [u8; 2]) = (
        octets("23553cbe9637a89d218ae64dae47bf35"),
        octets("ff9bb4d0b607"),
        octets("b9b9"),
    );
    let k = kept(K::new(&k_octets));
    let op = kept(Op::new(&octets("cdc202d5123e20f62b6d676ac72cb318")));
    let subscriber = kept(Milenage::new(k, &Opc::new(&opc_octets)));
    let rand = kept(Rand::new(&rand_octets));
    let (sqn, amf) = (kept(Sqn::new(&sqn_octets)), kept(Amf::new(&amf_octets)));
    let secrets = milenage_secrets(
        &k_octets,
        &opc_octets,
        &rand_octets,
        &sqn_octets,
        &amf_octets,
    );
    // The AUTS has an AMF of zeros
    let of_auts = milenage_secrets(&k_octets, &opc_octets, &rand_octets, &sqn_octets, &[0, 0]);
    let autn = kept(*subscriber.authentication_vector(rand, sqn, amf).autn());
    let auts = kept(subscriber.auts(rand, sqn));
    let mut wrong = *autn.as_octets();
    wrong[15] ^= 1;
    let wrong_autn = kept(Autn::new(&wrong));
    let mut wrong = *auts.as_octets();
    wrong[13] ^= 1;
    let wrong_auts = kept(Auts::new(&wrong));

    // An AUTN with the separation bit, and the SQN before that of the vector
    let separated = Amf::new(&[0x80, 0x00]);
    let accepted = subscriber.authentication_vector(rand, sqn, &separated);
    let accepted = kept(*accepted.autn());
    let sqn_ms = kept(Sqn::try_from(sqn.get() - 1).expect("48 bits"));

    let mut of_op = aes_secrets(&k_octets);
    of_op.push(secret("OP", op.as_octets()));
    cases.add("Opc::from_op", 3, of_op, move || {
        crate::here();
        let value = spare(Opc::from_op(black_box(k), black_box(op)));
        crate::owned(&value);
    });
    let opc = kept(Opc::new(&opc_octets));
    let of_subscriber = vec![secret("K", &k_octets), secret("OPc", &opc_octets)];
    cases.add("Milenage::new", 1, of_subscriber.clone(), move || {
        crate::here();
        let value = spare(Milenage::new(black_box(k), black_box(opc)));
        crate::owned(&value);
    });
    cases.add("Milenage::with_constants", 1, of_subscriber, move || {
        crate::here();
        let constants = Constants::default();
        let value = spare(Milenage::with_constants(
            black_box(k),
            black_box(opc),
            constants,
        ));
        crate::owned(&value);
    });
    macro_rules! function {
        ($name:literal, $secrets:expr, $returned:expr, |$subscriber:ident| $call:expr) => {
            cases.add_returning($name, 3, $secrets.clone(), $returned, move || {
                let $subscriber = black_box(subscriber);
                crate::here();
                let value = spare($call);
                crate::owned(&value);
            });
        };
        ($name:literal, $secrets:expr, |$subscriber:ident| $call:expr) => {
            function!($name, $secrets, Vec::new(), |$subscriber| $call)
        };
    }
    // f1, f1*, f2, f5 and f5* return their value in a register: MAC-A,
    // MAC-S and RES, which travel in clear, are not looked for among the
    // values of the work, and each is looked for on the stack where the
    // crate is optimized
    let named = |name: &str, octets: usize| -> Vec<Secret> {
        let (_, value) = secrets.iter().find(|(of, _)| of == name).expect("a value");
        vec![secret(&format!("{name}, as returned"), &value[..octets])]
    };
    let mac_a = without(&secrets, &["OUT1, high half"]);
    let mac_s = without(&secrets, &["OUT1, low half"]);
    let of_res = without(&secrets, &["OUT2, low half"]);
    let returned = named("OUT1, high half", 8);
    function!("Milenage::f1", mac_a, returned, |m| m.f1(rand, sqn, amf));
    let returned = named("OUT1, low half", 8);
    function!("Milenage::f1_star", mac_s, returned, |m| m
        .f1_star(rand, sqn, amf));
    let returned = named("OUT2, low half", 8);
    function!("Milenage::f2", of_res, returned, |m| m.f2(rand));
    function!("Milenage::f3", secrets, |m| m.f3(rand));
    function!("Milenage::f4", secrets, |m| m.f4(rand));
    let returned = named("OUT2, high half", 6);
    function!("Milenage::f5", secrets, returned, |m| m.f5(rand));
    let returned = named("OUT5, high half", 6);
    function!("Milenage::f5_star", secrets, returned, |m| m.f5_star(rand));
    function!("Milenage::f2345", secrets, |m| m.f2345(rand));
    function!("Milenage::authentication_vector", secrets, |m| m
        .authentication_vector(rand, sqn, amf));
    function!("Milenage::check_autn", secrets, |m| m
        .check_autn(rand, autn));
    function!("Milenage::check_autn of a wrong AUTN", secrets, |m| m
        .check_autn(rand, wrong_autn));
    function!("Milenage::answer_challenge, accepted", secrets, |m| m
        .answer_challenge(rand, accepted, sqn_ms));
    function!("Milenage::answer_challenge, a used SQN", secrets, |m| m
        .answer_challenge(rand, accepted, sqn));
    function!("Milenage::auts", of_auts, |m| m.auts(rand, sqn));
    function!("Milenage::verify_auts", of_auts, |m| m
        .verify_auts(rand, auts));
    function!("Milenage::verify_auts of a wrong AUTS", of_auts, |m| m
        .verify_auts(rand, wrong_auts));

    // XRES* and RES*, a derivation from CK and IK
    let vector = kept(subscriber.authentication_vector(rand, sqn, amf));
    let response = kept(
        subscriber
            .check_autn(rand, autn)
            .expect("the AUTN of the vector"),
    );
    let sn: &'static [u8] = b"5G:mnc093.mcc208.3gppnetwork.org";
    let ck_ik: Vec<u8> = [&vector.ck().as_octets()[..], vector.ik().as_octets()].concat();
    let s_res = s(0x6b, &[sn, rand.as_octets(), vector.xres().as_octets()]);
    derivation(
        cases,
        "AuthenticationVector::xres_star",
        &ck_ik,
        Some(s_res.clone()),
        move || {
            crate::here();
            let value = spare(black_box(vector).xres_star(sn));
            crate::owned(&value);
        },
    );
    derivation(
        cases,
        "UsimResponse::res_star",
        &ck_ik,
        Some(s_res),
        move || {
            crate::here();
            let value = spare(black_box(response).res_star(sn));
            crate::owned(&value);
        },
    );
    // Batches of 1, 2, 3, 8 and 9 subscribers, each with its K: the
    // subscriber above first, whose values are looked for
    for count in [1usize, 2, 3, 8, 9] {
        let subscribers: &'static [Milenage] = Box::leak(
            (0..count)
                .map(|index| {
                    let mut k = k_octets;
                    k[0] ^= index as u8;
                    Milenage::new(&K::new(&k), &Opc::new(&opc_octets))
                })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        cases.add(
            format!("batch::authentication_vectors of {count}"),
            3,
            secrets.clone(),
            move || {
                use oxirush_security::batch::VectorJob;
                let mut jobs = prepared(|| {
                    let jobs = subscribers
                        .iter()
                        .map(|subscriber| VectorJob::new(subscriber, rand, sqn, amf));
                    jobs.collect::<Vec<_>>()
                });
                crate::here();
                batch::authentication_vectors(black_box(&mut jobs));
            },
        );
        cases.add(
            format!("batch::check_autn of {count}"),
            3,
            secrets.clone(),
            move || {
                use oxirush_security::batch::AutnJob;
                let mut jobs = prepared(|| {
                    let jobs = subscribers
                        .iter()
                        .map(|subscriber| AutnJob::new(subscriber, rand, autn));
                    jobs.collect::<Vec<_>>()
                });
                crate::here();
                batch::check_autn(black_box(&mut jobs));
            },
        );
    }

    let res = kept(response.res().clone());
    let of_xres = vec![secret("XRES", vector.xres().as_octets())];
    cases.add("Xres::accepts", 1, of_xres, move || {
        crate::here();
        let value = spare(black_box(vector).xres().accepts(black_box(res)));
        crate::owned(&value);
    });
}

/// SUCI with the home network keys and the data of TS 33.501 Annex C.4,
/// whose intermediate values the Annex gives.
fn suci(cases: &mut Cases) {
    use nas_5gs::{
        EphemeralPrivateKey, HomeNetworkPrivateKey, Protection, conceal_imsi, conceal_nai,
        deconceal,
    };
    use oxirush_security::identity::{NaiSuci, ProtectionScheme, RoutingIndicator, Suci};
    let h = |hexadecimal: &str| hex::decode(hexadecimal).expect("hexadecimal digits");
    let plmn = Plmn::new("274", "012").expect("an MCC and an MNC");
    let identity = |scheme: u8, output: &str| -> &'static [u8] {
        let mut identity = vec![0x01, 0x72, 0x24, 0x10, 0xf0, 0xff, scheme, 27];
        identity.extend(h(output));
        kept(identity).as_slice()
    };

    // Profile A, Annex C.4.3.1
    let octets_a: &'static [u8; 32] = kept(octets(
        "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d",
    ));
    let private_a = kept(HomeNetworkPrivateKey::profile_a(octets_a));
    let public_a = kept(private_a.public_key());
    let mut clamped = *octets_a;
    clamped[0] &= 248;
    clamped[31] = (clamped[31] & 127) | 64;
    let secrets_a = vec![
        secret("the home network private key", octets_a),
        secret("the home network private key, clamped", &clamped),
        secret(
            "the shared secret",
            &h("028ddf890ec83cdf163947ce45f6ec1a0e3070ea5fe57e2b1f05139f3e82422a"),
        ),
        secret("the encryption key", &h("2ba342cabd2b3b1e5e4e890da11b65f6")),
        secret("the ICB", &h("e2622cb0cdd08204e721c8ea9b95a7c6")),
        secret(
            "the MAC key",
            &h("d9846966fb7cf5fcf11266c5957dea60b83fff2b7c940690a4bfe57b1eb52bd2"),
        ),
    ];
    let suci_a = identity(
        1,
        "b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457dcb02352410cddd9e730ef3fa87",
    );
    cases.add("deconceal, Profile A", 1, secrets_a.clone(), move || {
        let suci = prepared(|| {
            Suci::from_nas_octets(black_box(suci_a)).expect("the SUCI of Annex C.4.3.1")
        });
        crate::here();
        let supi = spare(deconceal(&suci, Some(black_box(private_a))));
        crate::owned(&supi);
        assert!(supi.is_ok(), "its key");
    });
    let of_key = secrets_a[..2].to_vec();
    cases.add(
        "HomeNetworkPrivateKey::profile_a",
        1,
        of_key.clone(),
        move || {
            crate::here();
            let value = spare(HomeNetworkPrivateKey::profile_a(black_box(octets_a)));
            crate::owned(&value);
        },
    );
    cases.add(
        "HomeNetworkPrivateKey::from_slice, Profile A",
        1,
        of_key.clone(),
        move || {
            crate::here();
            let value = spare(HomeNetworkPrivateKey::from_slice(
                ProtectionScheme::PROFILE_A,
                black_box(octets_a),
            ));
            crate::owned(&value);
        },
    );
    cases.add(
        "HomeNetworkPrivateKey::public_key, Profile A",
        1,
        of_key,
        move || {
            crate::here();
            let value = spare(black_box(private_a).public_key());
            crate::owned(&value);
        },
    );
    // The ephemeral key of a concealment is drawn: the scan cannot know
    // it, and looks at how deep the operation goes and at what is cleared
    cases.add("conceal_imsi, Profile A", 1, Vec::new(), move || {
        let protection = Protection::Ecies {
            key_id: 27,
            key: public_a,
        };
        crate::here();
        let suci = spare(conceal_imsi(
            plmn,
            black_box("001002086"),
            RoutingIndicator::default(),
            protection,
        ));
        crate::owned(&suci);
        assert!(suci.is_ok(), "a concealment");
    });

    // The ephemeral key of Annex C.4.3.1, given: the scan knows each value
    let ephemeral_octets_a: &'static [u8; 32] = kept(octets(
        "c80949f13ebe61af4ebdbd293ea4f942696b9e815d7e8f0096bbf6ed7de62256",
    ));
    let ephemeral_a = kept(EphemeralPrivateKey::profile_a(ephemeral_octets_a));
    let mut ephemeral_clamped = *ephemeral_octets_a;
    ephemeral_clamped[0] &= 248;
    ephemeral_clamped[31] = (ephemeral_clamped[31] & 127) | 64;
    let mut secrets_ephemeral_a = vec![
        secret("the ephemeral private key", ephemeral_octets_a),
        secret("the ephemeral private key, clamped", &ephemeral_clamped),
    ];
    secrets_ephemeral_a.extend(secrets_a[2..].iter().cloned());
    cases.add(
        "conceal_imsi with its ephemeral key, Profile A",
        1,
        secrets_ephemeral_a.clone(),
        move || {
            let protection = Protection::EciesWithEphemeral {
                key_id: 27,
                key: public_a,
                ephemeral: ephemeral_a,
            };
            crate::here();
            let suci = spare(conceal_imsi(
                plmn,
                black_box("001002086"),
                RoutingIndicator::default(),
                protection,
            ));
            crate::owned(&suci);
            assert!(suci.is_ok(), "a concealment");
        },
    );
    let subscriber = kept("nai-user17@example.com".parse::<Supi>().expect("a NAI"));
    cases.add(
        "conceal_nai with its ephemeral key, Profile A",
        1,
        secrets_ephemeral_a.clone(),
        move || {
            let protection = Protection::EciesWithEphemeral {
                key_id: 27,
                key: public_a,
                ephemeral: ephemeral_a,
            };
            crate::here();
            let routing = RoutingIndicator::default();
            let suci = spare(conceal_nai(black_box(subscriber), routing, protection));
            crate::owned(&suci);
            assert!(suci.is_ok(), "a concealment");
        },
    );
    let of_ephemeral = secrets_ephemeral_a[..2].to_vec();
    cases.add(
        "EphemeralPrivateKey::profile_a",
        1,
        of_ephemeral.clone(),
        move || {
            crate::here();
            let value = spare(EphemeralPrivateKey::profile_a(black_box(
                ephemeral_octets_a,
            )));
            crate::owned(&value);
        },
    );
    cases.add(
        "EphemeralPrivateKey::from_slice, Profile A",
        1,
        of_ephemeral.clone(),
        move || {
            crate::here();
            let value = spare(EphemeralPrivateKey::from_slice(
                ProtectionScheme::PROFILE_A,
                black_box(ephemeral_octets_a),
            ));
            crate::owned(&value);
        },
    );
    cases.add(
        "EphemeralPrivateKey::public_key, Profile A",
        1,
        of_ephemeral,
        move || {
            crate::here();
            let value = spare(black_box(ephemeral_a).public_key());
            crate::owned(&value);
        },
    );
    cases.add(
        "EphemeralPrivateKey::shared_secret, Profile A",
        1,
        secrets_ephemeral_a[..2].to_vec(),
        move || {
            crate::here();
            let value = spare(black_box(ephemeral_a).shared_secret(black_box(public_a)));
            crate::owned(&value);
            assert!(value.is_ok(), "a secret");
        },
    );

    // Profile B, Annex C.4.4.1
    let octets_b: &'static [u8; 32] = kept(octets(
        "f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda",
    ));
    let private_b = kept(HomeNetworkPrivateKey::profile_b(octets_b).expect("a key of Profile B"));
    let public_b = kept(private_b.public_key());
    let shared = h("6c7e6518980025b982fbb2ff746e3c2e85a196d252099a7ad23ea7b4c0959cae");
    let low_first = |octets: &[u8]| -> Vec<u8> { octets.iter().rev().copied().collect() };
    let secrets_b = vec![
        secret("the home network private key", octets_b),
        secret(
            "the home network private key, as a number",
            &low_first(octets_b),
        ),
        secret("the shared secret", &shared),
        secret("the shared secret, as a number", &low_first(&shared)),
        secret("the encryption key", &h("8a65c3aed80295c12bd55087e965702a")),
        secret("the ICB", &h("ef285b4061c3baee858ab6ec68487dae")),
        secret(
            "the MAC key",
            &h("a5ebac0bc48d9cf7ae5ce39cd840ac6c761aec04078fab954d634f923e901c64"),
        ),
    ];
    let suci_b = identity(
        2,
        "039aab8376597021e855679a9778ea0b67396e68c66df32c0f41e9acca2da9b9d146a33fc2716ac7dae96aa30a4d",
    );
    cases.add("deconceal, Profile B", 1, secrets_b.clone(), move || {
        let suci = prepared(|| {
            Suci::from_nas_octets(black_box(suci_b)).expect("the SUCI of Annex C.4.4.1")
        });
        crate::here();
        let supi = spare(deconceal(&suci, Some(black_box(private_b))));
        crate::owned(&supi);
        assert!(supi.is_ok(), "its key");
    });
    let of_key = secrets_b[..2].to_vec();
    cases.add(
        "HomeNetworkPrivateKey::profile_b",
        1,
        of_key.clone(),
        move || {
            crate::here();
            let value = spare(HomeNetworkPrivateKey::profile_b(black_box(octets_b)));
            crate::owned(&value);
        },
    );
    cases.add(
        "HomeNetworkPrivateKey::from_slice, Profile B",
        1,
        of_key.clone(),
        move || {
            crate::here();
            let value = spare(HomeNetworkPrivateKey::from_slice(
                ProtectionScheme::PROFILE_B,
                black_box(octets_b),
            ));
            crate::owned(&value);
        },
    );
    cases.add(
        "HomeNetworkPrivateKey::public_key, Profile B",
        1,
        of_key,
        move || {
            crate::here();
            let value = spare(black_box(private_b).public_key());
            crate::owned(&value);
        },
    );
    cases.add("conceal_imsi, Profile B", 1, Vec::new(), move || {
        let protection = Protection::Ecies {
            key_id: 27,
            key: public_b,
        };
        crate::here();
        let suci = spare(conceal_imsi(
            plmn,
            black_box("001002086"),
            RoutingIndicator::default(),
            protection,
        ));
        crate::owned(&suci);
        assert!(suci.is_ok(), "a concealment");
    });

    // The ephemeral key of Annex C.4.4.1, given
    let ephemeral_octets_b: &'static [u8; 32] = kept(octets(
        "99798858a1dc6a2c68637149a4b1dbfd1fdff5addd62a2142f06699ed7602529",
    ));
    let ephemeral_b =
        kept(EphemeralPrivateKey::profile_b(ephemeral_octets_b).expect("a key of Profile B"));
    let mut secrets_ephemeral_b = vec![
        secret("the ephemeral private key", ephemeral_octets_b),
        secret(
            "the ephemeral private key, as a number",
            &low_first(ephemeral_octets_b),
        ),
    ];
    secrets_ephemeral_b.extend(secrets_b[2..].iter().cloned());
    cases.add(
        "conceal_imsi with its ephemeral key, Profile B",
        1,
        secrets_ephemeral_b.clone(),
        move || {
            let protection = Protection::EciesWithEphemeral {
                key_id: 27,
                key: public_b,
                ephemeral: ephemeral_b,
            };
            crate::here();
            let suci = spare(conceal_imsi(
                plmn,
                black_box("001002086"),
                RoutingIndicator::default(),
                protection,
            ));
            crate::owned(&suci);
            assert!(suci.is_ok(), "a concealment");
        },
    );
    let of_ephemeral = vec![
        secret("the ephemeral private key", ephemeral_octets_b),
        secret(
            "the ephemeral private key, as a number",
            &low_first(ephemeral_octets_b),
        ),
    ];
    cases.add(
        "EphemeralPrivateKey::profile_b",
        1,
        of_ephemeral.clone(),
        move || {
            crate::here();
            let value = spare(EphemeralPrivateKey::profile_b(black_box(
                ephemeral_octets_b,
            )));
            crate::owned(&value);
        },
    );
    cases.add(
        "EphemeralPrivateKey::from_slice, Profile B",
        1,
        of_ephemeral.clone(),
        move || {
            crate::here();
            let value = spare(EphemeralPrivateKey::from_slice(
                ProtectionScheme::PROFILE_B,
                black_box(ephemeral_octets_b),
            ));
            crate::owned(&value);
        },
    );
    cases.add(
        "EphemeralPrivateKey::public_key, Profile B",
        1,
        of_ephemeral,
        move || {
            crate::here();
            let value = spare(black_box(ephemeral_b).public_key());
            crate::owned(&value);
        },
    );
    cases.add(
        "EphemeralPrivateKey::shared_secret, Profile B",
        1,
        secrets_ephemeral_b[..2].to_vec(),
        move || {
            crate::here();
            let value = spare(black_box(ephemeral_b).shared_secret(black_box(public_b)));
            crate::owned(&value);
            assert!(value.is_ok(), "a secret");
        },
    );

    // A network specific identifier, whose username of 17 octets takes two
    // blocks of keystream (Annex C.4.3.2)
    let nai = kept(
        concat!(
            "type1.rid678.schid1.hnkey27.",
            "ecckey977d8b2fdaa7b64aa700d04227d5b440630ea4ec50f9082273a26bb678c92222.",
            "cip8e358a1582adb15322c10e515141d2039a.mac12e1d7783a97f1ac@3gpp.com"
        )
        .parse::<NaiSuci>()
        .map(Suci::Nai)
        .expect("the SUCI of Annex C.4.3.2"),
    );
    let secrets_nai = vec![
        secret("the home network private key", octets_a),
        secret(
            "the shared secret",
            &h("511c1df473bb88317f923501f8ba944fd3b667d25699dcb552dbcef60bbdc56d"),
        ),
        secret("the encryption key", &h("fe77b87d87f40428edd71bca69d79059")),
        secret(
            "the MAC key",
            &h("d87b69f4fe8cd6b211264ea5e69f682f151a82252684cdb15a047e6ef0595028"),
        ),
    ];
    cases.add("deconceal, Profile A, a NAI", 1, secrets_nai, move || {
        crate::here();
        let supi = spare(deconceal(black_box(nai), Some(black_box(private_a))));
        crate::owned(&supi);
        assert!(supi.is_ok(), "its key");
    });
}

/// Public functions that compute nothing with a key: those of a value that is
/// no key, and those that make a job, move its result or return a part of a
/// value.
const WITHOUT_A_KEY: &str = "
    AccessKeyCount::get Bearer::get Bearer::new Count::get NasCount::estimate
    NasCount::estimate_from_low_bits NasCount::from_parts NasCount::get
    NasCount::new NasCount::next NasCount::overflow NasCount::sequence_number
    NasCount::wrapping_estimate NasCount::wrapping_estimate_from_low_bits
    NasCount::wrapping_next
    implementation select_ciphering_algorithm select_integrity_algorithm
    compute_hash_mme serving_network_name
    Amf::separation_bit Autn::sqn_xor_ak Constants::new Milenage::constants
    Sqn::from_seq_ind Sqn::get Sqn::ind Sqn::seq
    EphemeralPrivateKey::scheme HomeNetworkPrivateKey::scheme
    HomeNetworkPublicKey::from_slice HomeNetworkPublicKey::profile_a
    HomeNetworkPublicKey::profile_b
    HomeNetworkPublicKey::scheme HomeNetworkPublicKey::to_octets
    CipherJob::new CipherJob::bits MacJob::new MacJob::bits MacJob::mac
    CipheringContext::algorithm CipheringContext::job CipheringContext::job_bits
    IntegrityContext::algorithm IntegrityContext::job IntegrityContext::job_bits
    AutnJob::new AutnJob::response
    VectorJob::new VectorJob::vector
    AuthenticationVector::autn AuthenticationVector::ck AuthenticationVector::ik
    AuthenticationVector::rand AuthenticationVector::xres
    UsimResponse::amf UsimResponse::ck UsimResponse::ik UsimResponse::res
    UsimResponse::sqn
    Keys::emsk Keys::k_aut Keys::k_encr Keys::k_re Keys::msk
    NasToken::transmitted as_octets from_slice
    cleared narrow scalar unwiped";

/// Returns the public functions of the crate that no case names, and that
/// [`WITHOUT_A_KEY`] does not list. A method goes by `Type::method`, and a
/// conversion from a reference, as those of keys are, by `Type::from(&Source)`.
pub fn missing(cases: &[Case]) -> Vec<String> {
    let mut sources = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../src"
    ))];
    let mut missing = Vec::new();
    while let Some(path) = sources.pop() {
        if path.is_dir() {
            let entries = std::fs::read_dir(&path).expect("a directory of the crate");
            sources.extend(entries.map(|entry| entry.expect("an entry").path()));
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("a source of the crate");
        let mut of = "";
        for line in source.lines().take_while(|line| *line != "mod tests {") {
            if let Some(header) = line.strip_prefix("impl") {
                let named = header.trim_end_matches(" {").rsplit(' ').next();
                of = named.unwrap_or("").split('<').next().unwrap_or("");
            } else if line == "}" {
                of = "";
            }
            // The type of the source without its path
            if let Some((source, _)) = line
                .strip_prefix("impl From<&")
                .and_then(|header| header.split_once("> for "))
            {
                let source = source.rsplit("::").next().unwrap_or("");
                let name = format!("{of}::from(&{source})");
                if !cases.iter().any(|case| case.name.contains(&name)) {
                    missing.push(name);
                }
            }
            let declared = line.trim_start().replace("const fn ", "fn ");
            let Some(rest) = declared.strip_prefix("pub fn ") else {
                continue;
            };
            let name = rest.split(['(', '<']).next().unwrap_or("");
            let name = if of.is_empty() {
                name.to_string()
            } else {
                format!("{of}::{name}")
            };
            let named = |text: &str| {
                let mut words = text.split(|c: char| !c.is_alphanumeric() && c != '_' && c != ':');
                words.any(|word| word == name || word.ends_with(&format!("::{name}")))
            };
            if !named(WITHOUT_A_KEY) && !cases.iter().any(|case| named(&case.name)) {
                missing.push(name);
            }
        }
    }
    missing.sort();
    missing
}
