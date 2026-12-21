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

//! Computes the MAC of a 4G NAS message with each integrity algorithm, and the
//! short MAC of a SERVICE REQUEST.

use oxirush_security::identity::Algorithm;
use oxirush_security::nas_eps::{KNasInt, nas_mac, service_request_short_mac};
use oxirush_security::{Direction, NasCount};

fn main() {
    // An example key.
    let key = KNasInt::new(&[
        0x2b, 0xd6, 0x45, 0x9f, 0x82, 0xc5, 0xb3, 0x00, 0x95, 0x2c, 0x49, 0x10, 0x48, 0x81, 0xff,
        0x48,
    ]);

    // The NAS COUNT and the direction of the message.
    let count = NasCount::new(0x00a6f056).expect("a 24-bit NAS COUNT");
    let direction = Direction::Uplink;

    // The sequence number, then an EMM STATUS.
    let message = [0x56, 0x07, 0x60, 0x03];

    println!("=== EPS NAS integrity MAC computation ===\n");
    println!("Key:       {}", hex::encode(key.as_octets()));
    println!("COUNT:     0x{:08x}", count.get());
    println!("Direction: {} (uplink)", u8::from(direction));
    println!("Message:   {}\n", hex::encode(message));

    let mac = |algorithm| nas_mac(&key, count, direction, &message, algorithm);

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
    }
    assert_eq!(mac(Algorithm::Null), 0, "EIA0 must always return 0");

    // A SERVICE REQUEST carries the KSI and the low 5 bits of the NAS COUNT.
    let ksi_and_sequence_number = (1 << 5) | 0x16;
    let short_mac = service_request_short_mac(
        &key,
        count,
        direction,
        0xc7,
        ksi_and_sequence_number,
        Algorithm::Aes,
    )
    .expect("the first octet of a SERVICE REQUEST");
    println!("SERVICE REQUEST short MAC (EIA2): 0x{short_mac:04x}");

    // The MME gets the full NAS COUNT from the 5 bits and the lowest one that
    // it accepts.
    let lowest = NasCount::new(0x00a6f050).expect("a 24-bit NAS COUNT");
    let estimated = lowest.estimate_from_low_bits(ksi_and_sequence_number, 5);
    assert_eq!(estimated, Ok(count));

    // Each algorithm gives another MAC.
    assert_ne!(mac(Algorithm::Snow3g), mac(Algorithm::Aes));
    assert_ne!(mac(Algorithm::Aes), mac(Algorithm::Zuc));

    println!("\nAll MACs computed successfully.");
}
