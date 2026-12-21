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

//! What a program leaves when it moves a key, and what it leaves with `wiped`.
//!
//! None of this is an operation of the crate, which cannot clear what the
//! program leaves in its own frames and in the heap.

use crate::cases::{kept, octets, spare};
use crate::values::{Secret, secret};
use oxirush_security::identity::Algorithm;
use oxirush_security::milenage::{Amf, ChallengeAnswer, K, Milenage, Opc, Sqn};
use oxirush_security::nas_5gs::{HomeNetworkPrivateKey, KAmf, KNasInt, SuciError, derive_kausf};
use oxirush_security::nas_5gs::{derive_knas_int, serving_network_name};
use oxirush_security::{Rand, SecurityError, identity::Plmn, wiped};
use std::hint::black_box;
use std::sync::Arc;

/// What the scan must find after a move.
#[derive(Clone, Copy, PartialEq)]
pub enum Leaves {
    /// Nothing, in any build.
    Nothing,
    /// A copy, in every build: a block of the heap that is freed.
    Copy,
    /// A copy or nothing, as the compiler lays out the frames.
    AsBuilt,
}

/// A form in which a program moves a key, or passes it by reference.
pub struct Move {
    pub form: &'static str,
    pub leaves: Leaves,
    pub secrets: Vec<Secret>,
    pub run: Arc<dyn Fn() + Send + Sync>,
}

pub fn all() -> Vec<Move> {
    let mut moves = Vec::new();
    let mut add = |form, leaves, secrets: &[Secret], run: Arc<dyn Fn() + Send + Sync>| {
        let secrets = secrets.to_vec();
        moves.push(Move {
            form,
            leaves,
            secrets,
            run,
        });
    };

    let k = K::new(&octets("465b5ce8b199b49faa5f0a2ee238a6bc"));
    let opc = Opc::new(&octets("cd63cb71954a9f4e48a5994e37a02baf"));
    let subscriber = kept(Milenage::new(&k, &opc));
    let rand = kept(Rand::new(&octets("23553cbe9637a89d218ae64dae47bf35")));
    let (sqn_ms, sqn) = (Sqn::try_from(0x40), Sqn::try_from(0x41));
    let sqn_ms = kept(sqn_ms.expect("48 bits"));
    let amf = Amf::new(&[0x80, 0x00]);
    let vector = kept(subscriber.authentication_vector(rand, &sqn.expect("48 bits"), &amf));
    let (ck, ik, autn) = (vector.ck(), vector.ik(), vector.autn());
    let of_response = [
        secret("CK", ck.as_octets()),
        secret("IK", ik.as_octets()),
        secret("RES", vector.xres().as_octets()),
    ];

    use Leaves::{AsBuilt, Copy, Nothing};
    add(
        "let response = check_autn(..)?",
        AsBuilt,
        &of_response,
        Arc::new(move || {
            let answer = || -> Result<u64, SecurityError> {
                let response = black_box(subscriber).check_autn(rand, autn)?;
                Ok(black_box(&response).sqn().get())
            };
            crate::here();
            let _ = black_box(answer());
        }),
    );
    add(
        "let result = check_autn(..); match &result",
        Nothing,
        &of_response,
        Arc::new(move || {
            crate::here();
            let result = black_box(subscriber).check_autn(rand, autn);
            match &result {
                Ok(response) => assert_eq!(black_box(response).sqn().get(), 0x41),
                Err(error) => panic!("{error}"),
            }
        }),
    );
    add(
        "match answer_challenge(..) { Accepted(response) => .. }",
        AsBuilt,
        &of_response,
        Arc::new(move || {
            crate::here();
            match black_box(subscriber).answer_challenge(rand, autn, sqn_ms) {
                ChallengeAnswer::Accepted(response) => {
                    assert_eq!(black_box(&response).sqn().get(), 0x41);
                }
                other => panic!("{other:?}"),
            }
        }),
    );
    add(
        "match &answer { Accepted(response) => .. }",
        Nothing,
        &of_response,
        Arc::new(move || {
            crate::here();
            let answer = black_box(subscriber).answer_challenge(rand, autn, sqn_ms);
            match &answer {
                ChallengeAnswer::Accepted(response) => {
                    assert_eq!(black_box(response).sqn().get(), 0x41);
                }
                other => panic!("{other:?}"),
            }
        }),
    );
    add(
        "Box::new(check_autn(..))",
        AsBuilt,
        &of_response,
        Arc::new(move || {
            crate::here();
            let boxed = spare(Box::new(black_box(subscriber).check_autn(rand, autn)));
            crate::owned(&boxed);
        }),
    );
    add(
        "wiped(|| check_autn(..).map(Box::new))",
        Nothing,
        &of_response,
        Arc::new(move || {
            crate::here();
            let boxed = spare(wiped(|| {
                black_box(subscriber).check_autn(rand, autn).map(Box::new)
            }));
            crate::owned(&boxed);
        }),
    );

    let sn_name = serving_network_name(Plmn::new("208", "93").expect("a PLMN"));
    let sn_name: &'static [u8] = kept(sn_name).as_bytes();
    let kausf = derive_kausf(ck, ik, sn_name, autn).expect("a short name");
    add(
        "let k_ausf = derive_kausf(..)?",
        AsBuilt,
        &[secret("KAUSF", kausf.as_octets())],
        Arc::new(move || {
            let derive = || -> Result<(), SecurityError> {
                let k_ausf = derive_kausf(black_box(ck), black_box(ik), sn_name, autn)?;
                black_box(&k_ausf);
                Ok(())
            };
            crate::here();
            let _ = black_box(derive());
        }),
    );

    let kamf = kept(KAmf::new(&core::array::from_fn(|at| 0x33 ^ (at as u8 * 7))));
    let derived = derive_knas_int(kamf, Algorithm::Aes);
    let of_knas_int = [secret("KNASint", derived.as_octets())];
    add(
        "Box::new(derive_knas_int(..))",
        AsBuilt,
        &of_knas_int,
        Arc::new(move || {
            crate::here();
            let boxed = spare(Box::new(derive_knas_int(black_box(kamf), Algorithm::Aes)));
            crate::owned(&boxed);
        }),
    );
    // The vector has no room for a second key: its first block is freed
    add(
        "keys.push(key), of a vector that grows",
        Copy,
        &of_knas_int,
        Arc::new(move || {
            crate::here();
            let mut keys = spare(Vec::<KNasInt>::with_capacity(1));
            keys.push(derive_knas_int(black_box(kamf), Algorithm::Aes));
            keys.push(derive_knas_int(black_box(kamf), Algorithm::Snow3g));
            black_box(&keys);
        }),
    );

    let private: &'static [u8; 32] = kept(octets(
        "f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda",
    ));
    let low_first: Vec<u8> = private.iter().rev().copied().collect();
    let of_private = [
        secret("the private key", private),
        secret("the private key, as a number", &low_first),
    ];
    add(
        "HomeNetworkPrivateKey::profile_b(..)?",
        AsBuilt,
        &of_private,
        Arc::new(move || {
            let read = || -> Result<(), SuciError> {
                let key = HomeNetworkPrivateKey::profile_b(black_box(private))?;
                black_box(&key);
                Ok(())
            };
            crate::here();
            let _ = black_box(read());
        }),
    );
    add(
        "wiped(|| HomeNetworkPrivateKey::profile_b(..).map(Box::new))",
        Nothing,
        &of_private,
        Arc::new(move || {
            crate::here();
            let boxed = spare(wiped(|| {
                HomeNetworkPrivateKey::profile_b(black_box(private)).map(Box::new)
            }));
            crate::owned(&boxed);
        }),
    );
    moves
}
