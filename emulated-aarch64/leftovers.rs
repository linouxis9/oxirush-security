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

//! The operations whose leftovers the host looks for on the emulated
//! AArch64 processor: what each of them leaves on the stack and in the
//! registers when it has returned.
//!
//! The guest program prepares an operation in one call and runs it in the
//! next, so that the host paints the stack between the two. What an
//! operation takes lives in the memory of the program and not on its
//! stack: the keys are statics, and the contexts, the generators and the
//! messages are in a [`Prepared`] that the guest keeps.

use core::mem::ManuallyDrop;
use oxirush_security::batch::{self, CipherJob, MacJob, VectorJob};
use oxirush_security::identity::Algorithm;
use oxirush_security::milenage::{Amf, K, Milenage, Opc, Sqn};
use oxirush_security::nas_5gs::{
    KAmf, KGnb, KNasEnc, KNasInt, NasConnection, derive_knas_int, nas_cipher, nas_mac,
};
use oxirush_security::nas_eps::KEnb;
use oxirush_security::{
    Autn, Bearer, CipheringContext, Direction, IntegrityContext, NasCount, Rand, Snow3G, Zuc,
    constant_time_eq,
};

/// The key of the examples of FIPS 197, whose round keys are known.
pub const KEY: [u8; 16] = [
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
];
pub const IV: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
pub const COUNT: u32 = 0x1234;
pub const BEARER: u8 = 1;
/// What a message has before it is ciphered: not zeros, which would make
/// of the ciphered message the keystream that the host looks for.
pub const PLAIN: u8 = 0x5a;
/// The messages of a batch, and the longest message.
pub const MESSAGES: usize = 9;
pub const LONGEST: usize = 1500;

/// The key of message `index` of a batch.
pub const fn key_of(index: usize) -> [u8; 16] {
    let mut key = KEY;
    key[0] ^= index as u8;
    key[15] ^= (index as u8) << 4;
    key
}

/// KAMF, from which a NAS key is derived. The KgNB that becomes a KeNB has
/// the same octets.
pub const KAMF: [u8; 32] = {
    let mut key = [0u8; 32];
    let mut at = 0;
    while at < 32 {
        key[at] = 0x33 ^ (at as u8).wrapping_mul(7);
        at += 1;
    }
    key
};

/// The subscriber of MILENAGE of test set 1 of TS 35.208, and the RAND,
/// the SQN and the AMF of its challenge.
pub const MILENAGE_K: [u8; 16] = [
    0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e, 0xe2, 0x38, 0xa6, 0xbc,
];
pub const MILENAGE_OPC: [u8; 16] = [
    0xcd, 0x63, 0xcb, 0x71, 0x95, 0x4a, 0x9f, 0x4e, 0x48, 0xa5, 0x99, 0x4e, 0x37, 0xa0, 0x2b, 0xaf,
];
pub const MILENAGE_RAND: [u8; 16] = [
    0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d, 0x21, 0x8a, 0xe6, 0x4d, 0xae, 0x47, 0xbf, 0x35,
];
pub const MILENAGE_SQN: [u8; 6] = [0xff, 0x9b, 0xb4, 0xd0, 0xb6, 0x07];
pub const MILENAGE_AMF: [u8; 2] = [0xb9, 0xb9];

static MILENAGE_RAND_: Rand = Rand::new(&MILENAGE_RAND);
static MILENAGE_SQN_: Sqn = Sqn::new(&MILENAGE_SQN);
static MILENAGE_AMF_: Amf = Amf::new(&MILENAGE_AMF);

static ENC: KNasEnc = KNasEnc::new(&KEY);
static INT: KNasInt = KNasInt::new(&KEY);
static K_AMF: KAmf = KAmf::new(&KAMF);
static K_GNB: KGnb = KGnb::new(&KAMF);
static ENCS: [KNasEnc; MESSAGES] = [
    KNasEnc::new(&key_of(0)),
    KNasEnc::new(&key_of(1)),
    KNasEnc::new(&key_of(2)),
    KNasEnc::new(&key_of(3)),
    KNasEnc::new(&key_of(4)),
    KNasEnc::new(&key_of(5)),
    KNasEnc::new(&key_of(6)),
    KNasEnc::new(&key_of(7)),
    KNasEnc::new(&key_of(8)),
];
static INTS: [KNasInt; MESSAGES] = [
    KNasInt::new(&key_of(0)),
    KNasInt::new(&key_of(1)),
    KNasInt::new(&key_of(2)),
    KNasInt::new(&key_of(3)),
    KNasInt::new(&key_of(4)),
    KNasInt::new(&key_of(5)),
    KNasInt::new(&key_of(6)),
    KNasInt::new(&key_of(7)),
    KNasInt::new(&key_of(8)),
];

pub const CIPHERING: [Algorithm; 3] = [Algorithm::Snow3g, Algorithm::Aes, Algorithm::Zuc];
pub const INTEGRITY: [Algorithm; 3] = [Algorithm::Snow3g, Algorithm::Aes, Algorithm::Zuc];

/// What an operation is, for the host to know which values to look for.
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    /// An algorithm with [`KEY`]: 0, 1 or 2 for SNOW 3G, AES or ZUC.
    Ciphering(usize),
    Integrity(usize),
    /// Messages with the keys of [`key_of`], of every algorithm.
    Batch,
    /// A generator with [`KEY`] and [`IV`]: SNOW 3G, or ZUC.
    Generator(bool),
    /// A derivation from [`KAMF`].
    Derivation,
    /// A comparison of [`KEY`] with itself.
    Comparison,
    /// A key with the octets of [`KAMF`] that becomes a key of another type.
    Conversion,
    /// MILENAGE with [`MILENAGE_K`] and [`MILENAGE_OPC`] for
    /// [`MILENAGE_RAND`], with the AMF of the challenge or, for an AUTS,
    /// zeros.
    Milenage {
        auts: bool,
    },
}

/// The operations: their names, and what they are.
pub const CASES: [(&str, Kind); 27] = [
    ("nas_cipher 128-NEA1, 64 octets", Kind::Ciphering(0)),
    ("nas_cipher 128-NEA2, 64 octets", Kind::Ciphering(1)),
    ("nas_cipher 128-NEA3, 64 octets", Kind::Ciphering(2)),
    ("nas_cipher 128-NEA1, 1500 octets", Kind::Ciphering(0)),
    ("nas_cipher 128-NEA2, 1500 octets", Kind::Ciphering(1)),
    ("nas_cipher 128-NEA3, 1500 octets", Kind::Ciphering(2)),
    ("nas_mac 128-NIA1, 1500 octets", Kind::Integrity(0)),
    ("nas_mac 128-NIA2, 1500 octets", Kind::Integrity(1)),
    ("nas_mac 128-NIA3, 1500 octets", Kind::Integrity(2)),
    ("CipheringContext::new 128-EEA2", Kind::Ciphering(1)),
    (
        "CipheringContext::cipher 128-EEA2, 1500 octets",
        Kind::Ciphering(1),
    ),
    ("IntegrityContext::new 128-EIA2", Kind::Integrity(1)),
    (
        "IntegrityContext::mac 128-EIA2, 1500 octets",
        Kind::Integrity(1),
    ),
    (
        "batch::cipher of the three algorithms, 9 x 300 octets",
        Kind::Batch,
    ),
    (
        "batch::mac of the three algorithms, 9 x 300 octets",
        Kind::Batch,
    ),
    (
        "batch::mac of 128-EIA2, 8 x 300 octets, from contexts",
        Kind::Batch,
    ),
    ("Snow3G::new", Kind::Generator(true)),
    ("Snow3G::fill", Kind::Generator(true)),
    ("Zuc::new", Kind::Generator(false)),
    ("Zuc::fill", Kind::Generator(false)),
    ("nas_5gs::derive_knas_int", Kind::Derivation),
    ("constant_time_eq", Kind::Comparison),
    (
        "Milenage::authentication_vector",
        Kind::Milenage { auts: false },
    ),
    ("Milenage::check_autn", Kind::Milenage { auts: false }),
    ("Milenage::verify_auts", Kind::Milenage { auts: true }),
    (
        "batch::authentication_vectors of 9",
        Kind::Milenage { auts: false },
    ),
    ("KEnb::from a KGnb", Kind::Conversion),
];

/// What the operations take, and where their values go: in the memory of
/// the program, off its stack.
pub struct Prepared {
    milenage: Option<(Milenage, Rand, Autn, oxirush_security::milenage::Auts)>,
    /// Nine subscribers, the first of them that of [`MILENAGE_K`].
    subscribers: Option<[Milenage; MESSAGES]>,
    ciphering: Option<CipheringContext>,
    integrity: Option<IntegrityContext>,
    integrity_of: [Option<IntegrityContext>; MESSAGES],
    snow3g: Option<Snow3G>,
    zuc: Option<Zuc>,
    data: [[u8; LONGEST]; MESSAGES],
    keystream: [u32; 40],
    /// Where the value of the last operation is, when it is a key, a
    /// context or a generator: its first address and the one after its
    /// last. The value is the program's, and is no leftover.
    pub owned: [u64; 2],
}

impl Default for Prepared {
    fn default() -> Self {
        Self::new()
    }
}

impl Prepared {
    pub const fn new() -> Self {
        Self {
            milenage: None,
            subscribers: None,
            ciphering: None,
            integrity: None,
            integrity_of: [const { None }; MESSAGES],
            snow3g: None,
            zuc: None,
            data: [[PLAIN; LONGEST]; MESSAGES],
            keystream: [0; 40],
            owned: [0; 2],
        }
    }

    /// Make what operation `case` takes.
    pub fn prepare(&mut self, case: usize) {
        let (aes, cmac) = (Algorithm::Aes, Algorithm::Aes);
        match case {
            10 => self.ciphering = Some(CipheringContext::new(&ENC, aes)),
            12 => self.integrity = Some(IntegrityContext::new(&INT, cmac)),
            15 => {
                for (context, key) in self.integrity_of.iter_mut().zip(&INTS) {
                    *context = Some(IntegrityContext::new(key, cmac));
                }
            }
            17 => self.snow3g = Some(Snow3G::new(&KEY, &IV)),
            19 => self.zuc = Some(Zuc::new(&KEY, &IV)),
            22..=24 => {
                let subscriber = Milenage::new(&K::new(&MILENAGE_K), &Opc::new(&MILENAGE_OPC));
                let rand = Rand::new(&MILENAGE_RAND);
                let sqn = Sqn::new(&MILENAGE_SQN);
                let vector =
                    subscriber.authentication_vector(&rand, &sqn, &Amf::new(&MILENAGE_AMF));
                let auts = subscriber.auts(&rand, &sqn);
                self.milenage = Some((subscriber, rand, *vector.autn(), auts));
            }
            25 => {
                self.subscribers = Some(core::array::from_fn(|index| {
                    let mut k = MILENAGE_K;
                    k[0] ^= index as u8;
                    Milenage::new(&K::new(&k), &Opc::new(&MILENAGE_OPC))
                }));
            }
            _ => {}
        }
    }

    /// Say where the value of an operation is. It stays where the
    /// operation returned it, in the frame of [`run`](Self::run), and is
    /// not dropped: a move or a drop would be the program's doing.
    fn keep<T>(&mut self, value: &ManuallyDrop<T>) -> u64 {
        let from = core::ptr::from_ref(value) as u64;
        self.owned = [from, from + size_of::<T>() as u64];
        0
    }

    /// Run operation `case`, and nothing after it.
    #[inline(never)]
    pub fn run(&mut self, case: usize) -> u64 {
        let bearer = Bearer::new(BEARER).unwrap_or(Bearer::ZERO);
        let downlink = Direction::Downlink;
        self.owned = [0; 2];
        match case {
            // The NAS connection of 3GPP access is the BEARER 1
            0..=5 => {
                let data = &mut self.data[0][..if case < 3 { 64 } else { LONGEST }];
                let count = NasCount::new(COUNT).unwrap_or(NasCount::ZERO);
                let algorithm = CIPHERING[case % 3];
                nas_cipher(
                    &ENC,
                    count,
                    NasConnection::ThreeGpp,
                    downlink,
                    data,
                    algorithm,
                );
                0
            }
            6..=8 => {
                let (data, algorithm) = (&self.data[0], INTEGRITY[case % 3]);
                let count = NasCount::new(COUNT).unwrap_or(NasCount::ZERO);
                nas_mac(
                    &INT,
                    count,
                    NasConnection::ThreeGpp,
                    downlink,
                    data,
                    algorithm,
                )
                .into()
            }
            9 => {
                let context = CipheringContext::new(&ENC, Algorithm::Aes);
                self.keep(&ManuallyDrop::new(context))
            }
            10 => match &self.ciphering {
                Some(context) => {
                    context.cipher(COUNT, bearer, downlink, &mut self.data[0]);
                    0
                }
                None => u64::MAX,
            },
            11 => {
                let context = IntegrityContext::new(&INT, Algorithm::Aes);
                self.keep(&ManuallyDrop::new(context))
            }
            12 => match &self.integrity {
                Some(context) => context.mac(COUNT, bearer, downlink, &self.data[0]).into(),
                None => u64::MAX,
            },
            13 => {
                let mut index = 0;
                let mut jobs = self.data.each_mut().map(|data| {
                    let (key, algorithm) = (&ENCS[index], CIPHERING[index % 3]);
                    index += 1;
                    CipherJob::new(key, COUNT, bearer, downlink, &mut data[..300], algorithm)
                });
                batch::cipher(&mut jobs);
                0
            }
            14 | 15 => {
                let from_contexts = case == 15;
                let contexts = &self.integrity_of;
                if from_contexts && contexts.iter().any(Option::is_none) {
                    return u64::MAX;
                }
                let mut index = 0;
                let mut jobs = self.data.each_ref().map(|data| {
                    let (at, data) = (index, &data[..300]);
                    index += 1;
                    match &contexts[at] {
                        Some(context) if from_contexts => {
                            context.job(COUNT, bearer, downlink, data)
                        }
                        _ => {
                            let algorithm = INTEGRITY[at % 3];
                            MacJob::new(&INTS[at], COUNT, bearer, downlink, data, algorithm)
                        }
                    }
                });
                // Eight chains of AES side by side, or nine messages
                let jobs = &mut jobs[..if from_contexts { 8 } else { MESSAGES }];
                batch::mac(jobs);
                jobs.iter().filter_map(MacJob::mac).map(u64::from).sum()
            }
            16 => self.keep(&ManuallyDrop::new(Snow3G::new(&KEY, &IV))),
            17 => match &mut self.snow3g {
                Some(generator) => {
                    generator.fill(&mut self.keystream);
                    0
                }
                None => u64::MAX,
            },
            18 => self.keep(&ManuallyDrop::new(Zuc::new(&KEY, &IV))),
            19 => match &mut self.zuc {
                Some(generator) => {
                    generator.fill(&mut self.keystream);
                    0
                }
                None => u64::MAX,
            },
            20 => {
                let key = derive_knas_int(&K_AMF, Algorithm::Aes);
                self.keep(&ManuallyDrop::new(key))
            }
            21 => constant_time_eq(&KEY, ENC.as_octets()).into(),
            22..=24 => match &self.milenage {
                Some((subscriber, rand, autn, auts)) => match case {
                    22 => {
                        let (sqn, amf) = (Sqn::new(&MILENAGE_SQN), Amf::new(&MILENAGE_AMF));
                        let vector = subscriber.authentication_vector(rand, &sqn, &amf);
                        self.keep(&ManuallyDrop::new(vector))
                    }
                    23 => {
                        let response = subscriber.check_autn(rand, autn);
                        self.keep(&ManuallyDrop::new(response))
                    }
                    _ => {
                        let sqn_ms = subscriber.verify_auts(rand, auts);
                        self.keep(&ManuallyDrop::new(sqn_ms))
                    }
                },
                None => u64::MAX,
            },
            25 => match &self.subscribers {
                Some(subscribers) => {
                    let (rand, sqn, amf) = (&MILENAGE_RAND_, &MILENAGE_SQN_, &MILENAGE_AMF_);
                    let job = |subscriber| VectorJob::new(subscriber, rand, sqn, amf);
                    let mut jobs = ManuallyDrop::new(subscribers.each_ref().map(job));
                    batch::authentication_vectors(&mut *jobs);
                    // The vectors are the program's
                    let from = core::ptr::from_ref(&jobs) as u64;
                    self.owned = [from, from + size_of_val(&jobs) as u64];
                    0
                }
                None => u64::MAX,
            },
            26 => self.keep(&ManuallyDrop::new(KEnb::from(&K_GNB))),
            _ => u64::MAX,
        }
    }
}
