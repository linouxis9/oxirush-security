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

//! Computes the MAC of a 5G NAS message with each integrity algorithm.

use oxirush_security::identity::Algorithm;
use oxirush_security::nas_5gs::{KNasInt, NasConnection, nas_mac};
use oxirush_security::{Direction, IntegrityContext, NasCount};

fn main() {
    // An example key.
    let key = KNasInt::new(&[
        0x2b, 0xd6, 0x45, 0x9f, 0x82, 0xc5, 0xb3, 0x00, 0x95, 0x2c, 0x49, 0x10, 0x48, 0x81, 0xff,
        0x48,
    ]);

    // The NAS COUNT, the access and the direction of the message.
    let count = NasCount::new(0x00a6f056).expect("a 24-bit NAS COUNT");
    let connection = NasConnection::ThreeGpp;
    let direction = Direction::Uplink;

    // The sequence number, then a REGISTRATION COMPLETE.
    let message = [0x56, 0x7e, 0x00, 0x43];

    println!("=== NAS Integrity MAC computation ===\n");
    // A key hides its octets. Ask for them to print them.
    println!("Key:       {key:?}, {}", hex::encode(key.as_octets()));
    println!("COUNT:     0x{:08x}", count.get());
    println!("Bearer:    {} (3GPP access)", u8::from(connection));
    println!("Direction: {} (uplink)", u8::from(direction));
    println!("Message:   {}\n", hex::encode(message));

    let mac = |algorithm| nas_mac(&key, count, connection, direction, &message, algorithm);

    let algorithms = [
        Algorithm::Snow3g, // SNOW 3G
        Algorithm::Aes,    // AES-CMAC
        Algorithm::Zuc,    // ZUC
        Algorithm::Null,   // null integrity: the MAC is zero
    ];
    for algorithm in algorithms {
        println!(
            "{:<8} MAC: 0x{:08x}",
            format!("{algorithm:?}"),
            mac(algorithm)
        );

        // A context keeps the key for the next messages.
        let context = IntegrityContext::new(&key, algorithm);
        assert_eq!(
            context.mac(count, connection, direction, &message),
            mac(algorithm)
        );
    }
    assert_eq!(mac(Algorithm::Null), 0, "NIA0 must always return 0");

    // Each algorithm gives another MAC.
    assert_ne!(mac(Algorithm::Snow3g), mac(Algorithm::Aes));
    assert_ne!(mac(Algorithm::Aes), mac(Algorithm::Zuc));

    println!("\nAll MACs computed successfully.");
}
