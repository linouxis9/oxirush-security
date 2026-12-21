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

//! The two ECIES profiles of TS 33.501 Annex C.3.4, and the home network keys.

use super::{ProtectionScheme, SuciError};
use crate::common::wipe;
use aes::Aes128Enc;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use alloc::vec::Vec;
use core::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

// Of the encryption key, the initial counter block and the MAC key.
const ENC_KEY_LEN: usize = 16;
const ICB_LEN: usize = 16;
const MAC_KEY_LEN: usize = 32;
pub(super) const MAC_LEN: usize = 8;
pub(super) const PROFILE_A_PUBLIC_KEY_LEN: usize = 32;
// Compressed.
pub(super) const PROFILE_B_PUBLIC_KEY_LEN: usize = 33;

/// A private key of the home network, which reads the SUCIs of one profile.
///
/// It is wiped when it is dropped, and `{:?}` shows only its profile.
///
/// # Examples
///
/// ```
/// use oxirush_security::identity::ProtectionScheme;
/// use oxirush_security::nas_5gs::HomeNetworkPrivateKey;
///
/// // A key of TS 33.501 Annex C.4.3, as a configuration file has it
/// let (profile, key) = (1, "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d");
/// let scheme = ProtectionScheme::new(profile)?;
/// let private_key = HomeNetworkPrivateKey::from_slice(scheme, &hex::decode(key)?)?;
///
/// let public_key = private_key.public_key().to_octets();
/// let expected = "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650";
/// assert_eq!(hex::encode(public_key), expected);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct HomeNetworkPrivateKey(Private);

enum Private {
    A(x25519_dalek::StaticSecret),
    B(p256::SecretKey),
}

// The caller clears the stack.
impl Private {
    fn profile_a(octets: &[u8; 32]) -> Self {
        Self::A(x25519_dalek::StaticSecret::from(*octets))
    }

    fn profile_b(octets: &[u8; 32]) -> Result<Self, SuciError> {
        match p256::SecretKey::from_bytes(octets.into()) {
            Ok(key) => Ok(Self::B(key)),
            Err(_) => Err(SuciError::InvalidKey),
        }
    }

    fn from_slice(scheme: ProtectionScheme, octets: &[u8]) -> Result<Self, SuciError> {
        match scheme {
            ProtectionScheme::PROFILE_A => Ok(Self::profile_a(key_octets(octets)?)),
            ProtectionScheme::PROFILE_B => Self::profile_b(key_octets(octets)?),
            _ => Err(SuciError::InvalidKey),
        }
    }
}

fn key_octets(octets: &[u8]) -> Result<&[u8; 32], SuciError> {
    let got = octets.len();
    let expected = 32;
    (octets.try_into()).map_err(|_| SuciError::InvalidKeyLength { expected, got })
}

impl HomeNetworkPrivateKey {
    /// Creates a key of Profile A from the 32 octets of an X25519 private key.
    pub fn profile_a(octets: &[u8; 32]) -> Self {
        wipe::suci(|| Self(Private::profile_a(octets)))
    }

    /// Creates a key of Profile B from the 32 octets of a secp256r1 private
    /// key, high octet first.
    ///
    /// # Errors
    ///
    /// [`InvalidKey`](SuciError::InvalidKey) if the number is zero, or not
    /// below the order of the curve.
    pub fn profile_b(octets: &[u8; 32]) -> Result<Self, SuciError> {
        wipe::suci(|| Private::profile_b(octets).map(Self))
    }

    /// Creates a key of the profile `scheme` from a slice, for example from a
    /// configuration file.
    ///
    /// # Errors
    ///
    /// - [`InvalidKeyLength`](SuciError::InvalidKeyLength): `octets` is not 32
    ///   octets long.
    /// - [`InvalidKey`](SuciError::InvalidKey): `scheme` is not a profile, or
    ///   the key is not valid for it. See [`profile_b`](Self::profile_b).
    pub fn from_slice(scheme: ProtectionScheme, octets: &[u8]) -> Result<Self, SuciError> {
        wipe::suci(|| Private::from_slice(scheme, octets).map(Self))
    }

    /// Returns the profile: [`ProtectionScheme::PROFILE_A`] or
    /// [`ProtectionScheme::PROFILE_B`].
    pub fn scheme(&self) -> ProtectionScheme {
        match self.0 {
            Private::A(_) => ProtectionScheme::PROFILE_A,
            Private::B(_) => ProtectionScheme::PROFILE_B,
        }
    }

    /// Returns the public key, which the home network gives to its subscribers.
    pub fn public_key(&self) -> HomeNetworkPublicKey {
        wipe::suci(|| {
            HomeNetworkPublicKey(match &self.0 {
                Private::A(key) => Public::A(x25519_dalek::PublicKey::from(key).to_bytes()),
                Private::B(key) => Public::B(key.public_key()),
            })
        })
    }
}

// Shows nothing of the key.
impl fmt::Debug for HomeNetworkPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HomeNetworkPrivateKey({:?}, ..)", self.scheme())
    }
}

/// A public key of the home network, which conceals the SUPI of a UE.
#[derive(Clone, PartialEq, Eq)]
pub struct HomeNetworkPublicKey(Public);

#[derive(Clone, PartialEq, Eq)]
enum Public {
    A([u8; 32]),
    B(p256::PublicKey),
}

impl HomeNetworkPublicKey {
    /// Creates a key of Profile A from the 32 octets of an X25519 public key.
    pub fn profile_a(octets: &[u8; 32]) -> Self {
        Self(Public::A(*octets))
    }

    /// Creates a key of Profile B from a point of secp256r1.
    ///
    /// `sec1` is the compressed form (33 octets) or the uncompressed form (65
    /// octets).
    ///
    /// # Errors
    ///
    /// - [`InvalidKeyLength`](SuciError::InvalidKeyLength): `sec1` has not the
    ///   length of the form that its first octet names.
    /// - [`InvalidKey`](SuciError::InvalidKey): `sec1` has another form, or is
    ///   not a point of the curve.
    pub fn profile_b(sec1: &[u8]) -> Result<Self, SuciError> {
        // p256 would also decode the other encodings of SEC 1, such as tag
        // 0x05.
        let expected = match sec1.first() {
            Some(0x02 | 0x03) => PROFILE_B_PUBLIC_KEY_LEN,
            Some(0x04) => 65,
            _ => return Err(SuciError::InvalidKey),
        };
        let got = sec1.len();
        if got != expected {
            return Err(SuciError::InvalidKeyLength { expected, got });
        }
        match p256::PublicKey::from_sec1_bytes(sec1) {
            Ok(key) => Ok(Self(Public::B(key))),
            Err(_) => Err(SuciError::InvalidKey),
        }
    }

    /// Creates a key of the profile `scheme` from a slice, for example from a
    /// configuration file.
    ///
    /// # Errors
    ///
    /// - [`InvalidKeyLength`](SuciError::InvalidKeyLength): `octets` is not 32
    ///   octets long for Profile A. For Profile B, see
    ///   [`profile_b`](Self::profile_b).
    /// - [`InvalidKey`](SuciError::InvalidKey): `scheme` is not a profile, or
    ///   `octets` is not a key of it.
    pub fn from_slice(scheme: ProtectionScheme, octets: &[u8]) -> Result<Self, SuciError> {
        match scheme {
            ProtectionScheme::PROFILE_A => Ok(Self::profile_a(key_octets(octets)?)),
            ProtectionScheme::PROFILE_B => Self::profile_b(octets),
            _ => Err(SuciError::InvalidKey),
        }
    }

    /// Returns the profile: [`ProtectionScheme::PROFILE_A`] or
    /// [`ProtectionScheme::PROFILE_B`].
    pub fn scheme(&self) -> ProtectionScheme {
        match self.0 {
            Public::A(_) => ProtectionScheme::PROFILE_A,
            Public::B(_) => ProtectionScheme::PROFILE_B,
        }
    }

    /// Returns the octets: 32 for Profile A, and the 33 of the compressed form
    /// for Profile B.
    pub fn to_octets(&self) -> Vec<u8> {
        use p256::elliptic_curve::sec1::ToSec1Point;
        match &self.0 {
            Public::A(key) => key.to_vec(),
            Public::B(key) => key.to_sec1_point(true).as_bytes().to_vec(),
        }
    }
}

impl fmt::Debug for HomeNetworkPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HomeNetworkPublicKey({:?}, ", self.scheme())?;
        for octet in self.to_octets() {
            write!(f, "{octet:02x}")?;
        }
        f.write_str(")")
    }
}

/// The private key of one concealment.
///
/// A UE needs a new one for each SUCI: [`Protection::Ecies`] draws it. Choose
/// one yourself only for a test with a known result, with
/// [`Protection::EciesWithEphemeral`].
///
/// It is wiped when it is dropped, and `{:?}` shows only its profile.
///
/// # Examples
///
/// The SUCI of TS 33.501 Annex C.4.3.1:
///
/// ```
/// use oxirush_security::identity::{Plmn, RoutingIndicator};
/// use oxirush_security::nas_5gs::{
///     EphemeralPrivateKey, HomeNetworkPublicKey, Protection, conceal_imsi,
/// };
///
/// let mut octets = [0; 32];
/// let home = "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650";
/// hex::decode_to_slice(home, &mut octets)?;
/// let home = HomeNetworkPublicKey::profile_a(&octets);
/// let ephemeral = "c80949f13ebe61af4ebdbd293ea4f942696b9e815d7e8f0096bbf6ed7de62256";
/// hex::decode_to_slice(ephemeral, &mut octets)?;
/// let ephemeral = EphemeralPrivateKey::profile_a(&octets);
///
/// let protection = Protection::EciesWithEphemeral { key_id: 27, key: &home, ephemeral: &ephemeral };
/// let plmn = Plmn::new("274", "012")?;
/// let suci = conceal_imsi(plmn, "001002086", RoutingIndicator::default(), protection)?;
/// let output = "b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d84\
///               57dcb02352410cddd9e730ef3fa87";
/// assert_eq!(suci.to_string(), format!("suci-0-274-012-0-1-27-{output}"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// [`Protection::Ecies`]: super::Protection::Ecies
/// [`Protection::EciesWithEphemeral`]: super::Protection::EciesWithEphemeral
pub struct EphemeralPrivateKey(Private);

impl EphemeralPrivateKey {
    /// Creates a key of Profile A from the 32 octets of an X25519 private key.
    pub fn profile_a(octets: &[u8; 32]) -> Self {
        wipe::suci(|| Self(Private::profile_a(octets)))
    }

    /// Creates a key of Profile B from the 32 octets of a secp256r1 private
    /// key, high octet first.
    ///
    /// # Errors
    ///
    /// [`InvalidKey`](SuciError::InvalidKey) if the number is zero, or not
    /// below the order of the curve.
    pub fn profile_b(octets: &[u8; 32]) -> Result<Self, SuciError> {
        wipe::suci(|| Private::profile_b(octets).map(Self))
    }

    /// Creates a key of the profile `scheme` from a slice, for example from a
    /// configuration file.
    ///
    /// # Errors
    ///
    /// - [`InvalidKeyLength`](SuciError::InvalidKeyLength): `octets` is not 32
    ///   octets long.
    /// - [`InvalidKey`](SuciError::InvalidKey): `scheme` is not a profile, or
    ///   the key is not valid for it. See [`profile_b`](Self::profile_b).
    pub fn from_slice(scheme: ProtectionScheme, octets: &[u8]) -> Result<Self, SuciError> {
        wipe::suci(|| Private::from_slice(scheme, octets).map(Self))
    }

    // Draws a key of the profile of `home`.
    fn drawn(home: &HomeNetworkPublicKey) -> Result<Self, SuciError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        match home.0 {
            Public::A(_) => {
                getrandom::fill(seed.as_mut()).map_err(|_| SuciError::RandomSource)?;
                Ok(Self::profile_a(&seed))
            }
            // Drawn again if zero or not below the order of the curve, about
            // once in 2^32.
            Public::B(_) => loop {
                getrandom::fill(seed.as_mut()).map_err(|_| SuciError::RandomSource)?;
                if let Ok(key) = Self::profile_b(&seed) {
                    return Ok(key);
                }
            },
        }
    }

    /// Returns the profile: [`ProtectionScheme::PROFILE_A`] or
    /// [`ProtectionScheme::PROFILE_B`].
    pub fn scheme(&self) -> ProtectionScheme {
        match self.0 {
            Private::A(_) => ProtectionScheme::PROFILE_A,
            Private::B(_) => ProtectionScheme::PROFILE_B,
        }
    }

    /// Returns the public key, as a SUCI carries it.
    ///
    /// It has 32 octets for Profile A, and the 33 of the compressed form for
    /// Profile B.
    pub fn public_key(&self) -> Vec<u8> {
        use p256::elliptic_curve::sec1::ToSec1Point;
        wipe::suci(|| match &self.0 {
            Private::A(key) => x25519_dalek::PublicKey::from(key).to_bytes().to_vec(),
            Private::B(key) => key.public_key().to_sec1_point(true).as_bytes().to_vec(),
        })
    }

    /// Computes the shared secret with the public key of the home network.
    ///
    /// # Errors
    ///
    /// - [`WrongKeyType`](SuciError::WrongKeyType): `home` is of another
    ///   profile.
    /// - [`InvalidKey`](SuciError::InvalidKey): `home` is a weak point of
    ///   Curve25519.
    pub fn shared_secret(&self, home: &HomeNetworkPublicKey) -> Result<SharedSecret, SuciError> {
        wipe::suci(|| match (&self.0, &home.0) {
            (Private::A(secret), Public::A(home)) => {
                let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(*home));
                // A point of small order gives the same secret to everyone.
                if !shared.was_contributory() {
                    return Err(SuciError::InvalidKey);
                }
                Ok(SharedSecret::new(shared.as_bytes()))
            }
            (Private::B(secret), Public::B(home)) => {
                let shared = p256::elliptic_curve::ecdh::diffie_hellman(
                    secret.to_nonzero_scalar(),
                    home.as_affine(),
                );
                let octets: &[u8; 32] = shared
                    .raw_secret_bytes()
                    .as_slice()
                    .try_into()
                    .expect("32 octets");
                Ok(SharedSecret::new(octets))
            }
            _ => Err(SuciError::WrongKeyType {
                suci: home.scheme(),
                key: self.scheme(),
            }),
        })
    }
}

// Shows nothing of the key.
impl fmt::Debug for EphemeralPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EphemeralPrivateKey({:?}, ..)", self.scheme())
    }
}

crate::common::keys::key! {
    /// The shared secret of an ephemeral key and a home network key.
    ///
    /// It is wiped when it is dropped, and `{:?}` hides it.
    SharedSecret, 32
}

// The encryption key, the ICB and the MAC key: the ANSI-X9.63-KDF with SHA-256,
// with the ephemeral public key as SharedInfo1 (TS 33.501 Annex C.3.2).
struct KeyingData(Zeroizing<[u8; 64]>);

impl KeyingData {
    fn new(shared_secret: &[u8], ephemeral_public_key: &[u8]) -> Self {
        use crate::common::sha256::sha256;
        const { assert!(ENC_KEY_LEN + ICB_LEN + MAC_KEY_LEN == 64) };
        let mut data = Zeroizing::new([0u8; 64]);
        let (halves, _) = data.as_chunks_mut::<32>();
        for (counter, half) in (1u32..).zip(halves) {
            let digest = sha256(&[shared_secret, &counter.to_be_bytes(), ephemeral_public_key]);
            half.copy_from_slice(digest.as_ref());
        }
        Self(data)
    }

    fn encryption_key(&self) -> &[u8; ENC_KEY_LEN] {
        self.0.first_chunk().expect("K has 64 octets")
    }

    fn icb(&self) -> &[u8; ICB_LEN] {
        self.0[ENC_KEY_LEN..]
            .first_chunk()
            .expect("K has 64 octets")
    }

    fn mac_key(&self) -> &[u8; MAC_KEY_LEN] {
        self.0.last_chunk().expect("K has 64 octets")
    }

    // The first eight octets of HMAC-SHA-256.
    fn mac_tag(&self, ciphertext: &[u8]) -> [u8; MAC_LEN] {
        let mac = Zeroizing::new(crate::common::sha256::hmac_sha256(
            self.mac_key(),
            ciphertext,
        ));
        *mac.first_chunk().expect("SHA-256 gives 32 octets")
    }

    fn cipher(&self, data: &[u8]) -> Vec<u8> {
        aes128_ctr(self.encryption_key(), self.icb(), data)
    }
}

// AES-128-CTR. Only the last 32 bits of the counter block count, modulo 2^32
// (TS 33.501 Annex C.3.4.0).
fn aes128_ctr(key: &[u8; 16], icb: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let aes = Aes128Enc::new(key.into());
    let mut out = Vec::with_capacity(data.len());
    let mut counter = Zeroizing::new(*icb);
    for chunk in data.chunks(16) {
        let mut block = aes::Block::from(*counter);
        aes.encrypt_block(&mut block);
        for (d, k) in chunk.iter().zip(block.iter()) {
            out.push(d ^ k);
        }
        block.as_mut_slice().zeroize();
        let (_, low) = counter.split_at_mut(12);
        let next = u32::from_be_bytes([low[0], low[1], low[2], low[3]]).wrapping_add(1);
        low.copy_from_slice(&next.to_be_bytes());
    }
    out
}

// The ephemeral public key, the ciphertext and the MAC tag.
fn scheme_output(keys: &KeyingData, ephemeral_public_key: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let ciphertext = keys.cipher(plaintext);
    let mac = keys.mac_tag(&ciphertext);
    let mut output = Vec::with_capacity(ephemeral_public_key.len() + ciphertext.len() + MAC_LEN);
    output.extend_from_slice(ephemeral_public_key);
    output.extend_from_slice(&ciphertext);
    output.extend_from_slice(&mac);
    output
}

// `plaintext` is not empty. `ephemeral` is `None` for a fresh key.
pub(super) fn conceal(
    key: &HomeNetworkPublicKey,
    ephemeral: Option<&EphemeralPrivateKey>,
    plaintext: &[u8],
) -> Result<Vec<u8>, SuciError> {
    let drawn;
    let ephemeral = match ephemeral {
        Some(ephemeral) => ephemeral,
        None => {
            drawn = EphemeralPrivateKey::drawn(key)?;
            &drawn
        }
    };
    let shared = ephemeral.shared_secret(key)?;
    let public = ephemeral.public_key();
    let keys = KeyingData::new(shared.as_octets(), &public);
    Ok(scheme_output(&keys, &public, plaintext))
}

// Decrypts only under a right MAC tag. The comparison takes constant time.
pub(super) fn deconceal(
    key: &HomeNetworkPrivateKey,
    scheme_output: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SuciError> {
    let public_key_len = match key.0 {
        Private::A(_) => PROFILE_A_PUBLIC_KEY_LEN,
        Private::B(_) => PROFILE_B_PUBLIC_KEY_LEN,
    };
    // An ephemeral public key, at least one octet of ciphertext and a tag.
    if scheme_output.len() < public_key_len + 1 + MAC_LEN {
        return Err(SuciError::Truncated);
    }
    let (ephemeral, rest) = scheme_output.split_at(public_key_len);
    let (ciphertext, mac) = rest.split_at(rest.len() - MAC_LEN);

    let keys = match &key.0 {
        Private::A(home) => {
            let point: [u8; 32] = ephemeral.try_into().expect("32 octets were split off");
            let shared = home.diffie_hellman(&x25519_dalek::PublicKey::from(point));
            // A point of small order gives a secret that needs no key of the
            // home network.
            if !shared.was_contributory() {
                return Err(SuciError::MalformedPoint);
            }
            KeyingData::new(shared.as_bytes(), ephemeral)
        }
        Private::B(home) => {
            // TS 33.514 §4.2.1.3: an uncompressed point is refused.
            if !matches!(ephemeral[0], 0x02 | 0x03) {
                return Err(SuciError::MalformedPoint);
            }
            let point = p256::PublicKey::from_sec1_bytes(ephemeral)
                .map_err(|_| SuciError::MalformedPoint)?;
            let shared = p256::elliptic_curve::ecdh::diffie_hellman(
                home.to_nonzero_scalar(),
                point.as_affine(),
            );
            KeyingData::new(shared.raw_secret_bytes().as_slice(), ephemeral)
        }
    };
    if mac.ct_eq(&keys.mac_tag(ciphertext)).unwrap_u8() != 1 {
        return Err(SuciError::MacMismatch);
    }
    Ok(Zeroizing::new(keys.cipher(ciphertext)))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// The keying data and the scheme output of a shared secret, an
    /// ephemeral public key and a plaintext, as the UE computes them: for
    /// the intermediate values of Annex C.4.
    pub(in crate::nas_5gs::suci) struct Steps {
        pub encryption_key: [u8; 16],
        pub icb: [u8; 16],
        pub mac_key: [u8; 32],
        pub ciphertext: Vec<u8>,
        pub mac_tag: [u8; 8],
    }

    pub(in crate::nas_5gs::suci) fn steps(
        shared_secret: &[u8],
        ephemeral_public_key: &[u8],
        plaintext: &[u8],
    ) -> Steps {
        let keys = KeyingData::new(shared_secret, ephemeral_public_key);
        let ciphertext = keys.cipher(plaintext);
        Steps {
            encryption_key: *keys.encryption_key(),
            icb: *keys.icb(),
            mac_key: *keys.mac_key(),
            mac_tag: keys.mac_tag(&ciphertext),
            ciphertext,
        }
    }

    /// TS 33.501 Annex C.3.4.0: the counter blocks follow from the ICB by
    /// "the standard incrementing function in section B.1 of NIST Special
    /// Publication 800-38A with m = 32 bits". The low 32 bits count modulo
    /// 2^32, and the 96 bits before them stay as the ICB has them.
    ///
    /// The ciphertext is that of OpenSSL's AES-128 in ECB mode over the
    /// counter blocks written out by hand: the ICB, then the ICB with
    /// 00000000 and with 00000001 in its last four octets.
    #[test]
    fn the_counter_of_aes_ctr_wraps_within_its_low_32_bits() {
        let key = [0x2b; 16];
        let mut icb = [0x11; 16];
        icb[12..].copy_from_slice(&[0xff; 4]);
        let ciphertext = aes128_ctr(&key, &icb, b"verylongusername1@and-then-some-more");
        assert_eq!(
            hex::encode(ciphertext),
            "25c21910b8e66ee4adf491532c01539af6187cb86ab3bb84ee8371ef6a7e8a0fe33ec06c"
        );

        // No carry leaves the low 32 bits, whatever is before them
        let block = |counter: [u8; 16]| {
            let mut block = aes::Block::from(counter);
            Aes128Enc::new(&key.into()).encrypt_block(&mut block);
            block
        };
        let keystream = aes128_ctr(&key, &[0xff; 16], &[0u8; 32]);
        let mut second = [0xff; 16];
        second[12..].copy_from_slice(&[0; 4]);
        assert_eq!(keystream[..16], block([0xff; 16])[..]);
        assert_eq!(keystream[16..], block(second)[..]);
    }

    /// An ephemeral public key and a MAC tag with no octet of ciphertext
    /// between them are too short, under either profile.
    #[test]
    fn a_scheme_output_without_ciphertext_is_truncated() {
        let a = HomeNetworkPrivateKey::profile_a(&[0x42; 32]);
        let b = HomeNetworkPrivateKey::profile_b(&[0x42; 32]).unwrap();
        for (key, public_key_len) in [(a, PROFILE_A_PUBLIC_KEY_LEN), (b, PROFILE_B_PUBLIC_KEY_LEN)]
        {
            let output = vec![0x5a; public_key_len + MAC_LEN];
            assert_eq!(deconceal(&key, &output).err(), Some(SuciError::Truncated));
        }
    }

    #[test]
    fn a_private_key_shows_its_profile_alone() {
        let a = HomeNetworkPrivateKey::profile_a(&[0x42; 32]);
        assert_eq!(
            format!("{a:?}"),
            "HomeNetworkPrivateKey(ProtectionScheme(1: profile A), ..)"
        );
        assert_eq!(a.scheme(), ProtectionScheme::PROFILE_A);
        assert_eq!(a.public_key().scheme(), ProtectionScheme::PROFILE_A);
        let b = HomeNetworkPrivateKey::profile_b(&[0x42; 32]).unwrap();
        assert_eq!(
            format!("{b:?}"),
            "HomeNetworkPrivateKey(ProtectionScheme(2: profile B), ..)"
        );
        assert_eq!(b.public_key().to_octets().len(), 33);
        // Zero and the order of the curve are no private keys
        assert_eq!(
            HomeNetworkPrivateKey::profile_b(&[0; 32]).unwrap_err(),
            SuciError::InvalidKey
        );
        assert_eq!(
            HomeNetworkPrivateKey::profile_b(&[0xff; 32]).unwrap_err(),
            SuciError::InvalidKey
        );
    }

    #[test]
    fn a_profile_b_public_key_is_compressed_or_uncompressed() {
        use p256::elliptic_curve::sec1::ToSec1Point;
        let key = HomeNetworkPrivateKey::profile_b(&[0x42; 32])
            .unwrap()
            .public_key();
        let compressed = key.to_octets();
        assert_eq!(
            HomeNetworkPublicKey::profile_b(&compressed),
            Ok(key.clone())
        );
        let Public::B(point) = &key.0 else {
            panic!("a key of Profile B");
        };
        let uncompressed = point.to_sec1_point(false);
        assert_eq!(
            HomeNetworkPublicKey::profile_b(uncompressed.as_bytes()),
            Ok(key)
        );
        // x and y alone, an X25519 key, an x that no point of the curve
        // has, and nothing
        let mut no_point = [0x01; 33];
        no_point[0] = 0x02;
        for other in [
            &uncompressed.as_bytes()[1..],
            &[0x42; 32][..],
            &no_point[..],
            &[][..],
        ] {
            assert_eq!(
                HomeNetworkPublicKey::profile_b(other),
                Err(SuciError::InvalidKey),
                "{other:02x?}"
            );
        }
        // Each form with an octet less
        for (form, expected) in [(&compressed[..], 33), (uncompressed.as_bytes(), 65)] {
            let got = expected - 1;
            assert_eq!(
                HomeNetworkPublicKey::profile_b(&form[..got]),
                Err(SuciError::InvalidKeyLength { expected, got })
            );
        }
    }

    #[test]
    fn a_key_from_a_slice_is_the_key_of_its_profile() {
        let (a, b) = (ProtectionScheme::PROFILE_A, ProtectionScheme::PROFILE_B);
        let octets = [0x42; 32];
        let home_a = HomeNetworkPrivateKey::profile_a(&octets).public_key();
        let home_b = HomeNetworkPrivateKey::profile_b(&octets)
            .unwrap()
            .public_key();
        for (scheme, public) in [(a, &home_a), (b, &home_b)] {
            let private = HomeNetworkPrivateKey::from_slice(scheme, &octets).unwrap();
            assert_eq!(&private.public_key(), public);
            let ephemeral = EphemeralPrivateKey::from_slice(scheme, &octets).unwrap();
            assert_eq!(ephemeral.public_key(), public.to_octets());
            assert_eq!(
                HomeNetworkPublicKey::from_slice(scheme, &public.to_octets()).as_ref(),
                Ok(public)
            );

            let short = HomeNetworkPrivateKey::from_slice(scheme, &octets[1..]).unwrap_err();
            assert_eq!(
                short.to_string(),
                "invalid ECIES key: expected 32 octets, found 31"
            );
            assert_eq!(
                EphemeralPrivateKey::from_slice(scheme, &octets[1..]).unwrap_err(),
                short
            );
        }
        let short = HomeNetworkPublicKey::from_slice(a, &octets[1..]);
        let (expected, got) = (32, 31);
        assert_eq!(short, Err(SuciError::InvalidKeyLength { expected, got }));
        // A scheme that has no key, and a number that is no key of its profile
        for (scheme, octets) in [(ProtectionScheme::NULL, [0x42; 32]), (b, [0; 32])] {
            let error = HomeNetworkPrivateKey::from_slice(scheme, &octets).unwrap_err();
            assert_eq!(
                error.to_string(),
                "invalid ECIES key: expected a valid key of Profile A or Profile B"
            );
            assert_eq!(
                HomeNetworkPublicKey::from_slice(scheme, &octets),
                Err(error)
            );
            assert_eq!(
                EphemeralPrivateKey::from_slice(scheme, &octets).unwrap_err(),
                error
            );
        }
    }
}
