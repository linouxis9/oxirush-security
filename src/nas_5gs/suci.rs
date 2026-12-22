//! Conceals a SUPI as a SUCI, and reads it back (TS 33.501 Annex C).
//!
//! - A UE calls [`conceal_imsi`] or [`conceal_nai`] with the public key of its
//!   home network.
//! - The home network (the SIDF) reads the SUCI with
//!   [`Suci::from_nas_octets_tolerant`], then calls [`deconceal`] with its
//!   private key. [`Suci::from_nas_octets`] refuses what a receiver must accept:
//!   a spare bit that is set, and a SUPI format of 4 to 7.
//!
//! Profile A (X25519), Profile B (secp256r1) and the null scheme are supported.
//! The null scheme conceals nothing.

mod ecies;

pub use ecies::{EphemeralPrivateKey, HomeNetworkPrivateKey, HomeNetworkPublicKey, SharedSecret};

use crate::common::wipe;
use alloc::{format, vec::Vec};
use core::fmt;
use ecies::{PROFILE_A_PUBLIC_KEY_LEN, PROFILE_B_PUBLIC_KEY_LEN};
use oxirush_utils::identity::{
    self, Fault, ImsiSuci, NaiSuci, Plmn, ProtectionScheme, RoutingIndicator, Suci, Supi, SupiType,
    nai, tbcd,
};

/// How to conceal a SUPI.
#[non_exhaustive]
#[derive(Clone, Copy, Debug)]
pub enum Protection<'a> {
    /// The null scheme: the SUPI stays readable.
    Null,
    /// ECIES, with the profile of the key. Two SUCIs of one SUPI are different.
    Ecies {
        /// The identifier that the home network gave to the key, 1 to 254.
        key_id: u8,
        /// The public key of the home network.
        key: &'a HomeNetworkPublicKey,
    },
    /// ECIES with an ephemeral key that you choose, for a test with a known
    /// result.
    ///
    /// A UE must not use this: it needs a new random key for each SUCI.
    EciesWithEphemeral {
        /// The identifier that the home network gave to the key, 1 to 254.
        key_id: u8,
        /// The public key of the home network.
        key: &'a HomeNetworkPublicKey,
        /// The ephemeral private key, of the same profile as `key`.
        ephemeral: &'a EphemeralPrivateKey,
    },
}

impl<'a> Protection<'a> {
    // `None` for the null scheme.
    fn ecies(
        self,
    ) -> Option<(
        u8,
        &'a HomeNetworkPublicKey,
        Option<&'a EphemeralPrivateKey>,
    )> {
        match self {
            Self::Null => None,
            Self::Ecies { key_id, key } => Some((key_id, key, None)),
            Self::EciesWithEphemeral {
                key_id,
                key,
                ephemeral,
            } => Some((key_id, key, Some(ephemeral))),
        }
    }
}

/// Why a SUCI was not read, concealed or de-concealed.
///
/// `?` turns an error of [`Suci::from_nas_octets_tolerant`] into it.
///
/// # What to tell the peer
///
/// Log the variant, but do not send it to the UE.
/// [`MalformedPoint`](Self::MalformedPoint), [`MacMismatch`](Self::MacMismatch)
/// and [`Plaintext`](Self::Plaintext) tell an attacker how far a forged SUCI
/// went.
///
/// A UDM answers another network function with one of three causes (TS 29.503
/// §6.3.7.3):
///
/// | Cause | Variants |
/// |-------|----------|
/// | `UNSUPPORTED_PROTECTION_SCHEME` | [`UnknownScheme`](Self::UnknownScheme), [`ProprietaryScheme`](Self::ProprietaryScheme) |
/// | `INVALID_HN_PUBLIC_KEY_IDENTIFIER` | [`KeyIdentifier`](Self::KeyIdentifier), [`MissingKey`](Self::MissingKey), [`WrongKeyType`](Self::WrongKeyType) |
/// | `INVALID_SCHEME_OUTPUT` | The others |
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuciError {
    /// The SUCI or its scheme output is too short.
    Truncated,
    /// The mobile identity is not a SUCI.
    NotASuci,
    /// The MCC or the MNC is not made of decimal digits.
    HomeNetwork,
    /// The routing indicator is not 1 to 4 decimal digits.
    ///
    /// A GCI or a GLI allows only `0`.
    RoutingIndicator,
    /// The protection scheme identifier is reserved (3 to 11) or above 15.
    UnknownScheme(u8),
    /// The key identifier does not fit the scheme.
    ///
    /// It is 0 with the null scheme, and 1 to 254 with another scheme.
    KeyIdentifier(u8),
    /// The scheme output of the null scheme is not an identity of the SUPI
    /// type.
    SchemeOutput,
    /// The SUPI type is not defined: 4 to 7 in the NAI format.
    SupiType(u8),
    /// The SUPI type of the NAI is not the SUPI format of the mobile identity.
    SupiTypeMismatch,
    /// A GCI or a GLI has another scheme than the null scheme.
    NullSchemeRequired,
    /// A field of the NAI is wrong.
    Nai(identity::Error),
    /// The SUCI does not say how long the MNC is, so the IMSI is unknown.
    ///
    /// The NAI format writes every MNC with three digits. Read the SUCI from
    /// the mobile identity instead.
    MncLengthUnknown,
    /// The SUCI needs a private key, and none was given.
    MissingKey,
    /// The key is of another profile than the SUCI or the home network key.
    WrongKeyType {
        /// The scheme of the SUCI, or the profile of the home network key.
        suci: ProtectionScheme,
        /// The profile of the key.
        key: ProtectionScheme,
    },
    /// The scheme is one that the operator defined. The value is its
    /// identifier.
    ProprietaryScheme(u8),
    /// The ephemeral public key is not a valid point.
    MalformedPoint,
    /// The MAC tag is wrong: the SUCI is for another key, or it was changed.
    MacMismatch,
    /// The MAC tag is right, but the plaintext is not an identity of the SUPI
    /// type.
    Plaintext,
    /// A key is not valid for its profile.
    InvalidKey,
    /// A key has the wrong number of octets.
    InvalidKeyLength {
        /// The number of octets of such a key.
        expected: usize,
        /// The number of octets given.
        got: usize,
    },
    /// The identity or the SUCI is not valid. The error says why.
    Identity(identity::Error),
    /// The random number generator of the system failed.
    RandomSource,
}

impl fmt::Display for SuciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated SUCI"),
            Self::NotASuci => f.write_str("expected a SUCI, found another mobile identity"),
            Self::HomeNetwork => {
                f.write_str("invalid home network identifier: expected an MCC and an MNC")
            }
            Self::RoutingIndicator => f.write_str(
                "invalid routing indicator: expected 1 to 4 digits, or 0 for a GCI or a GLI",
            ),
            Self::UnknownScheme(identifier) => {
                write!(f, "unknown protection scheme {identifier}")
            }
            Self::KeyIdentifier(identifier) => write!(
                f,
                "invalid home network public key identifier for the scheme: {identifier}"
            ),
            Self::SchemeOutput => {
                f.write_str("invalid scheme output: expected an identity in clear")
            }
            Self::SupiType(kind) => write!(f, "unknown SUPI type {kind}"),
            Self::SupiTypeMismatch => {
                f.write_str("the NAI and the mobile identity have different SUPI types")
            }
            Self::NullSchemeRequired => f.write_str("expected the null scheme for a GCI or a GLI"),
            Self::Nai(error) | Self::Identity(error) => error.fmt(f),
            Self::MncLengthUnknown => {
                f.write_str("unknown number of MNC digits in the realm of an IMSI")
            }
            Self::MissingKey => f.write_str("missing home network private key"),
            Self::WrongKeyType { suci, key } => write!(
                f,
                "expected a key of {}, found a key of {}",
                Profile(*suci),
                Profile(*key)
            ),
            Self::ProprietaryScheme(identifier) => write!(
                f,
                "unsupported protection scheme {identifier}, which the home operator defines"
            ),
            Self::MalformedPoint => f.write_str("invalid ephemeral public key"),
            Self::MacMismatch => f.write_str("wrong MAC tag"),
            Self::Plaintext => {
                f.write_str("invalid plaintext: expected an identity of the SUPI type")
            }
            Self::InvalidKey => {
                f.write_str("invalid ECIES key: expected a valid key of its profile")
            }
            Self::InvalidKeyLength { expected, got } => write!(
                f,
                "invalid ECIES key: expected {expected} octets, found {got}"
            ),
            Self::RandomSource => f.write_str("the random number generator of the system failed"),
        }
    }
}

impl core::error::Error for SuciError {}

// A scheme with a key, as the text of an error names it.
struct Profile(ProtectionScheme);

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ProtectionScheme::PROFILE_A => f.write_str("Profile A"),
            ProtectionScheme::PROFILE_B => f.write_str("Profile B"),
            other => write!(f, "scheme {}", other.identifier()),
        }
    }
}

// A field of the NAI format is [`SuciError::Nai`].
impl From<identity::Error> for SuciError {
    fn from(error: identity::Error) -> Self {
        let given = match error.fault {
            Fault::Value { given, .. } | Fault::Range { given, .. } => u8::try_from(given).ok(),
            _ => None,
        };
        match (error.member, error.fault, given) {
            ("suci" | "scheme-output", Fault::Length { given, min, .. }, _) if given < min => {
                Self::Truncated
            }
            ("suci", Fault::Octet { .. }, _) => Self::NotASuci,
            ("plmn" | "mcc" | "mnc", ..) => Self::HomeNetwork,
            ("routing-indicator", ..) => Self::RoutingIndicator,
            // A scheme that a GCI or a GLI cannot have.
            ("protection-scheme", _, Some(1 | 2 | 12..=15)) => Self::NullSchemeRequired,
            ("protection-scheme", _, Some(scheme @ 3..)) => Self::UnknownScheme(scheme),
            ("home-network-public-key-identifier", _, Some(identifier)) => {
                Self::KeyIdentifier(identifier)
            }
            ("msin" | "username", ..) => Self::SchemeOutput,
            ("supi-type", Fault::Range { .. }, Some(kind)) => Self::SupiType(kind),
            ("supi-type", _, Some(1..)) => Self::SupiTypeMismatch,
            ("suci" | "supi-format" | "supi-type" | "protection-scheme" | "scheme-output", ..) => {
                Self::Identity(error)
            }
            _ => Self::Nai(error),
        }
    }
}

fn public_key_len(scheme: ProtectionScheme) -> Option<usize> {
    match scheme {
        ProtectionScheme::PROFILE_A => Some(PROFILE_A_PUBLIC_KEY_LEN),
        ProtectionScheme::PROFILE_B => Some(PROFILE_B_PUBLIC_KEY_LEN),
        _ => None,
    }
}

/// Conceals an IMSI: the PLMN of its home network, and its MSIN.
///
/// If the USIM has no routing indicator, use `RoutingIndicator::default()`.
///
/// # Errors
///
/// - [`Identity`](SuciError::Identity): `msin` is empty or not made of decimal
///   digits, or the IMSI is longer than 15 digits.
/// - [`KeyIdentifier`](SuciError::KeyIdentifier): the key identifier is 0 or
///   255.
/// - [`WrongKeyType`](SuciError::WrongKeyType): the ephemeral key is of another
///   profile.
/// - [`InvalidKey`](SuciError::InvalidKey): the public key is a weak point of
///   Curve25519.
/// - [`RandomSource`](SuciError::RandomSource): the system gave no random
///   number.
///
/// # Examples
///
/// ```
/// use oxirush_security::identity::{Plmn, ProtectionScheme, RoutingIndicator, Suci};
/// use oxirush_security::nas_5gs::{
///     HomeNetworkPrivateKey, Protection, SuciError, conceal_imsi, deconceal,
/// };
///
/// // The home network has a key pair of Profile A, and gives its
/// // subscribers the public key with the identifier 1
/// let private_key = HomeNetworkPrivateKey::profile_a(&[0x42; 32]);
/// let public_key = private_key.public_key();
///
/// // A UE conceals its IMSI, 208 93 0000000001
/// let protection = Protection::Ecies { key_id: 1, key: &public_key };
/// let plmn = Plmn::new("208", "93")?;
/// let suci = conceal_imsi(plmn, "0000000001", RoutingIndicator::default(), protection)?;
/// let identity = suci.to_nas_octets()?;
///
/// // The SIDF reads the mobile identity and chooses its key. The second value
/// // lists what was wrong and accepted, such as a spare bit that is set
/// let (received, _) = Suci::from_nas_octets_tolerant(&identity)?;
/// assert_eq!(received.protection_scheme(), ProtectionScheme::PROFILE_A);
/// assert_eq!(received.home_network_public_key_identifier(), 1);
///
/// let supi = deconceal(&received, Some(&private_key))?;
/// assert_eq!(supi.to_string(), "imsi-208930000000001");
///
/// // Without the key, and with a tag that was changed
/// assert_eq!(deconceal(&received, None), Err(SuciError::MissingKey));
/// let mut changed = identity.clone();
/// *changed.last_mut().unwrap() ^= 1;
/// let (changed, _) = Suci::from_nas_octets_tolerant(&changed)?;
/// assert_eq!(deconceal(&changed, Some(&private_key)), Err(SuciError::MacMismatch));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn conceal_imsi(
    plmn: Plmn,
    msin: &str,
    routing_indicator: RoutingIndicator,
    protection: Protection<'_>,
) -> Result<Suci, SuciError> {
    wipe::suci(|| {
        let clear = ImsiSuci::null(plmn, routing_indicator, msin).map_err(SuciError::Identity)?;
        match protection.ecies() {
            None => Ok(Suci::Imsi(clear)),
            Some((key_id, key, ephemeral)) => {
                // TS 33.501 Annex C.3.1: the plaintext is the MSIN in BCD.
                let bcd = tbcd::encode(msin).map_err(SuciError::Identity)?;
                let output = protect(key_id, key, ephemeral, &bcd)?;
                let routing = routing_indicator;
                let suci = ImsiSuci::concealed(plmn, routing, key.scheme(), key_id, output)?;
                Ok(Suci::Imsi(suci))
            }
        }
    })
}

/// Conceals a SUPI that is a NAI: a network specific identifier, a GCI or a
/// GLI.
///
/// Only the username is concealed. The realm stays readable. A GCI or a GLI
/// needs the null scheme and the routing indicator `0`.
///
/// # Errors
///
/// Those of [`conceal_imsi`], and:
///
/// - [`Identity`](SuciError::Identity): `supi` is an IMSI, or it has no
///   username and the scheme is not the null scheme.
/// - [`NullSchemeRequired`](SuciError::NullSchemeRequired): `supi` is a GCI or
///   a GLI, and the scheme is another one.
/// - [`RoutingIndicator`](SuciError::RoutingIndicator): `supi` is a GCI or a
///   GLI, and the routing indicator is not `0`.
/// - [`Nai`](SuciError::Nai): the username or the realm is not valid.
pub fn conceal_nai(
    supi: &Supi,
    routing_indicator: RoutingIndicator,
    protection: Protection<'_>,
) -> Result<Suci, SuciError> {
    wipe::suci(|| {
        // The digits of an IMSI are no NAI.
        let kind = supi.supi_type();
        if kind == SupiType::Imsi {
            Supi::network_specific(supi.identity()).map_err(SuciError::Identity)?;
        }
        let (username, realm) = supi.identity().rsplit_once('@').unwrap_or_default();
        // The null scheme checks the realm and the username.
        let refused = |error: identity::Error| match error.member {
            "routing-indicator" => SuciError::RoutingIndicator,
            _ => SuciError::Nai(error),
        };
        let clear = NaiSuci::null(kind, routing_indicator, username, realm).map_err(refused)?;
        match protection.ecies() {
            None => Ok(Suci::Nai(clear)),
            Some(_) if kind != SupiType::NetworkSpecific => Err(SuciError::NullSchemeRequired),
            Some((key_id, key, ephemeral)) => {
                // ECIES needs at least one octet of plaintext.
                nai::check_username(username).map_err(SuciError::Identity)?;
                let output = protect(key_id, key, ephemeral, username.as_bytes())?;
                let (routing, scheme) = (routing_indicator, key.scheme());
                let suci = NaiSuci::concealed(kind, routing, scheme, key_id, output, realm)?;
                Ok(Suci::Nai(suci))
            }
        }
    })
}

fn protect(
    key_id: u8,
    key: &HomeNetworkPublicKey,
    ephemeral: Option<&EphemeralPrivateKey>,
    plaintext: &[u8],
) -> Result<Vec<u8>, SuciError> {
    // Checked before a key is drawn.
    if matches!(key_id, 0 | 255) {
        return Err(SuciError::KeyIdentifier(key_id));
    }
    ecies::conceal(key, ephemeral, plaintext)
}

fn deconcealed(suci: &Suci, plaintext: &[u8]) -> Option<Supi> {
    match suci {
        Suci::Imsi(suci) => {
            // Decimal digits only.
            let msin = tbcd::decode(plaintext).ok()?;
            let routing = suci.routing_indicator();
            ImsiSuci::null(suci.plmn(), routing, &msin).ok()?;
            Supi::imsi(&format!("{}{msin}", suci.plmn().digits())).ok()
        }
        Suci::Nai(suci) => {
            let username = core::str::from_utf8(plaintext).ok()?;
            let (kind, routing, realm) = (suci.supi_type(), suci.routing_indicator(), suci.realm());
            NaiSuci::null(kind, routing, username, realm).ok()?;
            supi_of_nai(kind, &format!("{username}@{realm}"))
        }
    }
}

/// Reads the SUPI from a SUCI.
///
/// `key` is the private key for the scheme and the key identifier of the SUCI.
/// The null scheme ignores it.
///
/// The MAC tag is compared in constant time, and nothing is decrypted if it is
/// wrong.
///
/// Pass [`Supi::identity`] of the result to
/// [`derive_kamf`](crate::nas_5gs::derive_kamf).
///
/// # Errors
///
/// - [`MissingKey`](SuciError::MissingKey): `key` is `None` and the scheme
///   needs one.
/// - [`WrongKeyType`](SuciError::WrongKeyType): `key` is of another profile.
/// - [`Truncated`](SuciError::Truncated): the scheme output is too short.
/// - [`MalformedPoint`](SuciError::MalformedPoint): the ephemeral public key is
///   not valid.
/// - [`MacMismatch`](SuciError::MacMismatch): the MAC tag is wrong.
/// - [`Plaintext`](SuciError::Plaintext): the MAC tag is right, but the
///   plaintext is not an identity.
/// - [`ProprietaryScheme`](SuciError::ProprietaryScheme): the operator defined
///   the scheme.
/// - [`MncLengthUnknown`](SuciError::MncLengthUnknown): the SUCI is an IMSI in
///   the NAI format.
/// - [`SchemeOutput`](SuciError::SchemeOutput): the null scheme has no valid
///   identity.
///
/// See [`SuciError`] for what to tell the peer.
pub fn deconceal(suci: &Suci, key: Option<&HomeNetworkPrivateKey>) -> Result<Supi, SuciError> {
    wipe::suci(|| {
        let scheme = suci.protection_scheme();
        let (clear, output) = match suci {
            Suci::Nai(nai) if nai.supi_type() == SupiType::Imsi => {
                return Err(SuciError::MncLengthUnknown);
            }
            Suci::Imsi(imsi) => (imsi.msin(), imsi.concealed_output()),
            Suci::Nai(nai) => (nai.clear(), nai.concealed_output()),
        };
        match (suci, clear, public_key_len(scheme)) {
            (Suci::Imsi(imsi), Some(msin), _) => {
                Ok(Supi::imsi(&format!("{}{msin}", imsi.plmn().digits()))?)
            }
            (Suci::Nai(nai), Some(clear), _) => {
                let text = format!("{clear}@{}", nai.realm());
                supi_of_nai(nai.supi_type(), &text).ok_or(SuciError::SchemeOutput)
            }
            (_, None, Some(_)) => {
                let key = key.ok_or(SuciError::MissingKey)?;
                if key.scheme() != scheme {
                    return Err(SuciError::WrongKeyType {
                        suci: scheme,
                        key: key.scheme(),
                    });
                }
                let plaintext = ecies::deconceal(key, output.unwrap_or_default())?;
                deconcealed(suci, &plaintext).ok_or(SuciError::Plaintext)
            }
            _ => Err(SuciError::ProprietaryScheme(scheme.identifier())),
        }
    })
}

fn supi_of_nai(kind: SupiType, nai: &str) -> Option<Supi> {
    match kind {
        SupiType::NetworkSpecific => Supi::network_specific(nai).ok(),
        SupiType::Gli => Supi::gli(nai).ok(),
        SupiType::Gci => Supi::gci(nai).ok(),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod test_keys {
    //! The home network keys of TS 33.501 Annex C.4.
    use super::{HomeNetworkPrivateKey, HomeNetworkPublicKey};

    pub(crate) const PROFILE_A_PRIV: &str =
        "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d";
    pub(crate) const PROFILE_A_PUB: &str =
        "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650";
    pub(crate) const PROFILE_B_PRIV: &str =
        "F1AB1074477EBCC7F554EA1C5FC368B1616730155E0041AC447D6301975FECDA";
    pub(crate) const PROFILE_B_PUB: &str = "0472DA71976234CE833A6907425867B82E074D44EF907DFB4B3E21C1C2256EBCD15A7DED52FCBB097A4ED250E036C7B9C8C7004C4EEDC4F068CD7BF8D3F900E3B4";

    fn octets<const N: usize>(hexadecimal: &str) -> [u8; N] {
        hex::decode(hexadecimal).unwrap().try_into().unwrap()
    }

    pub(crate) fn private_a() -> HomeNetworkPrivateKey {
        HomeNetworkPrivateKey::profile_a(&octets(PROFILE_A_PRIV))
    }

    pub(crate) fn public_a() -> HomeNetworkPublicKey {
        HomeNetworkPublicKey::profile_a(&octets(PROFILE_A_PUB))
    }

    pub(crate) fn private_b() -> HomeNetworkPrivateKey {
        HomeNetworkPrivateKey::profile_b(&octets(PROFILE_B_PRIV)).unwrap()
    }

    pub(crate) fn public_b() -> HomeNetworkPublicKey {
        HomeNetworkPublicKey::profile_b(&hex::decode(PROFILE_B_PUB).unwrap()).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::test_keys::*;
    use super::*;

    /// The SUCI of a mobile identity, as a SIDF reads it: with the
    /// tolerant readers of oxirush-utils.
    fn read_suci(octets: &[u8]) -> Result<Suci, SuciError> {
        Ok(Suci::from_nas_octets_tolerant(octets)?.0)
    }

    /// The de-concealment of a SUCI as a method, for the chains of these
    /// tests.
    trait Deconceal {
        fn deconceal(&self, key: Option<&HomeNetworkPrivateKey>) -> Result<Supi, SuciError>;
    }

    impl Deconceal for Suci {
        fn deconceal(&self, key: Option<&HomeNetworkPrivateKey>) -> Result<Supi, SuciError> {
            deconceal(self, key)
        }
    }

    fn plmn(mcc: &str, mnc: &str) -> Plmn {
        Plmn::new(mcc, mnc).unwrap()
    }

    /// The mobile identity of a SUCI of an IMSI of 208 93, with the
    /// routing indicator 0.
    fn identity(scheme: u8, key_id: u8, scheme_output: &[u8]) -> Vec<u8> {
        let mut identity = vec![0x01, 0x02, 0xf8, 0x39, 0xf0, 0xff, scheme, key_id];
        identity.extend_from_slice(scheme_output);
        identity
    }

    fn ecies(key_id: u8, key: &HomeNetworkPublicKey) -> Protection<'_> {
        Protection::Ecies { key_id, key }
    }

    /// The keys of Annex C.4 are a pair.
    #[test]
    fn the_public_key_of_a_private_key_is_the_one_of_annex_c4() {
        assert_eq!(private_a().public_key(), public_a());
        assert_eq!(private_b().public_key(), public_b());
        assert_eq!(hex::encode(public_a().to_octets()), PROFILE_A_PUB);
        // The compressed form of the point that Annex C.4.4 writes whole
        assert_eq!(
            hex::encode(public_b().to_octets()),
            "0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1"
        );
    }

    /// TS 24.501 Figure 9.11.3.4.3: the MSIN of the null scheme in BCD,
    /// the first digit of each pair in the low four bits, and the filler
    /// 0xF after an odd number of digits.
    #[test]
    fn the_null_scheme_writes_the_msin_in_bcd() {
        for (msin, bcd) in [
            ("00007487", &[0x00, 0x00, 0x47, 0x78][..]),
            ("001002086", &[0x00, 0x01, 0x20, 0x80, 0xf6]),
            ("0123456789", &[0x10, 0x32, 0x54, 0x76, 0x98]),
            ("0000000001", &[0x00, 0x00, 0x00, 0x00, 0x10]),
        ] {
            let suci = conceal_imsi(
                plmn("208", "93"),
                msin,
                RoutingIndicator::default(),
                Protection::Null,
            )
            .unwrap();
            let Suci::Imsi(clear) = &suci else {
                panic!("the SUCI of an IMSI");
            };
            assert_eq!(clear.msin(), Some(msin));
            let nas = suci.to_nas_octets().unwrap();
            assert_eq!(nas, identity(0, 0, bcd), "{msin}");
            let read = read_suci(&nas).unwrap();
            assert_eq!(read, suci);
            assert_eq!(
                read.deconceal(None).unwrap().to_string(),
                format!("imsi-20893{msin}")
            );
        }
    }

    /// TS 33.501 Annex C.4.2.1: with the null scheme, the scheme output of
    /// the IMSI 274012001002086 is its MSIN, 001002086.
    #[test]
    fn annex_c4_null_scheme_vector() {
        let suci = conceal_imsi(
            plmn("274", "012"),
            "001002086",
            RoutingIndicator::default(),
            Protection::Null,
        )
        .unwrap();
        assert_eq!(suci.to_string(), "suci-0-274-012-0-0-0-001002086");
        assert_eq!(
            hex::encode(&suci.to_nas_octets().unwrap()[8..]),
            "00012080f6"
        );
        assert_eq!(
            suci.deconceal(None).unwrap(),
            Supi::imsi("274012001002086").unwrap()
        );
    }

    #[test]
    fn a_suci_is_de_concealed_by_the_key_of_its_profile() {
        for msin in [
            "0010020862",
            "00007487",
            "001002086",
            "0123456789",
            "0000000001",
            "1",
        ] {
            for (public, private, scheme, key_len) in [
                (public_a(), private_a(), ProtectionScheme::PROFILE_A, 32),
                (public_b(), private_b(), ProtectionScheme::PROFILE_B, 33),
            ] {
                let suci = conceal_imsi(
                    plmn("208", "93"),
                    msin,
                    RoutingIndicator::default(),
                    ecies(7, &public),
                )
                .unwrap();
                assert_eq!(suci.supi_type(), SupiType::Imsi);
                let Suci::Imsi(concealed) = &suci else {
                    panic!("the SUCI of an IMSI");
                };
                assert_eq!(concealed.plmn(), plmn("208", "93"));
                assert_eq!(suci.protection_scheme(), scheme);
                assert_eq!(suci.home_network_public_key_identifier(), 7);
                // The ephemeral public key, the ciphertext and the MAC tag
                let output = concealed.concealed_output().unwrap();
                assert_eq!(output.len(), key_len + msin.len().div_ceil(2) + 8);

                let received = read_suci(&suci.to_nas_octets().unwrap()).unwrap();
                assert_eq!(received, suci);
                assert_eq!(
                    received.deconceal(Some(&private)).unwrap().to_string(),
                    format!("imsi-20893{msin}"),
                );
            }
        }
        // Each concealment draws a key of its own
        let conceal = || {
            conceal_imsi(
                plmn("208", "93"),
                "0000000001",
                RoutingIndicator::default(),
                ecies(1, &public_a()),
            )
            .unwrap()
        };
        assert_ne!(conceal(), conceal());
    }

    /// From TS 33.501 Annex C.4.3.1 and C.4.4.1, and one from another
    /// implementation.
    #[test]
    fn known_scheme_outputs_are_de_concealed() {
        let profile_a = hex::decode(
            "b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457d\
             cb02352410\
             cddd9e730ef3fa87",
        )
        .unwrap();
        let mut nas = vec![0x01, 0x72, 0x24, 0x10, 0xf0, 0xff, 0x01, 27];
        nas.extend_from_slice(&profile_a);
        let suci = read_suci(&nas).unwrap();
        let Suci::Imsi(imsi) = &suci else {
            panic!("the SUCI of an IMSI");
        };
        assert_eq!(imsi.plmn(), plmn("274", "012"));
        assert_eq!(
            suci.to_string(),
            format!("suci-0-274-012-0-1-27-{}", hex::encode(&profile_a))
        );
        assert_eq!(
            suci.deconceal(Some(&private_a())).unwrap().to_string(),
            "imsi-274012001002086"
        );

        let profile_b = hex::decode(
            "039aab8376597021e855679a9778ea0b67396e68c66df32c0f41e9acca2da9b9d1\
             46a33fc271\
             6ac7dae96aa30a4d",
        )
        .unwrap();
        let mut nas = vec![0x01, 0x72, 0x24, 0x10, 0xf0, 0xff, 0x02, 27];
        nas.extend_from_slice(&profile_b);
        assert_eq!(
            read_suci(&nas)
                .unwrap()
                .deconceal(Some(&private_b()))
                .unwrap()
                .to_string(),
            "imsi-274012001002086"
        );

        // 33 octets of key, 5 of ciphertext and 8 of tag
        let ten_digits = hex::decode(
            "03a7b1db2a9db9d44112b59d03d8243dc6089fd91d2ecb78f5d16298634682e94\
             373888b22bdc9293d1681922e17",
        )
        .unwrap();
        let mut nas = vec![0x01, 0x00, 0xf1, 0x10, 0xf0, 0xff, 0x02, 2];
        nas.extend_from_slice(&ten_digits);
        assert_eq!(
            read_suci(&nas)
                .unwrap()
                .deconceal(Some(&private_b()))
                .unwrap()
                .to_string(),
            "imsi-001010123456789"
        );
    }

    /// Each step of a de-concealment has its error.
    #[test]
    fn a_de_concealment_says_which_step_failed() {
        let suci = conceal_imsi(
            plmn("208", "93"),
            "001002086",
            RoutingIndicator::default(),
            ecies(1, &public_a()),
        )
        .unwrap();
        let nas = suci.to_nas_octets().unwrap();

        // The key: none, and one of the other profile
        assert_eq!(suci.deconceal(None), Err(SuciError::MissingKey));
        assert_eq!(
            suci.deconceal(Some(&private_b())),
            Err(SuciError::WrongKeyType {
                suci: ProtectionScheme::PROFILE_A,
                key: ProtectionScheme::PROFILE_B
            })
        );
        // Another key of the same profile: the tag is not the one it gives
        let other = HomeNetworkPrivateKey::profile_a(&[0x42; 32]);
        assert_eq!(suci.deconceal(Some(&other)), Err(SuciError::MacMismatch));

        // A tag and a ciphertext that were changed
        for changed in [nas.len() - 1, nas.len() - 8, nas.len() - 9] {
            let mut nas = nas.clone();
            nas[changed] ^= 0x01;
            assert_eq!(
                read_suci(&nas).unwrap().deconceal(Some(&private_a())),
                Err(SuciError::MacMismatch)
            );
        }
        // An ephemeral public key of small order: the point of order 1,
        // whose shared secret is zero whatever the private key
        let mut small_order = nas.clone();
        small_order[8..40].fill(0);
        small_order[8] = 1;
        assert_eq!(
            read_suci(&small_order)
                .unwrap()
                .deconceal(Some(&private_a())),
            Err(SuciError::MalformedPoint)
        );
        // Too few octets for a key, one octet of ciphertext and a tag: the
        // SUCI is read, as a receiver passes it on, and not de-concealed
        let truncated = read_suci(&nas[..8 + 32 + 8]).unwrap();
        assert_eq!(
            truncated.deconceal(Some(&private_a())),
            Err(SuciError::Truncated)
        );
        assert_eq!(
            read_suci(&nas[..8 + 32 + 1 + 8])
                .unwrap()
                .deconceal(Some(&private_a())),
            Err(SuciError::MacMismatch)
        );

        // A plaintext that is no MSIN, under a tag that is right
        let not_digits = super::ecies::conceal(&public_a(), None, &[0xab, 0xcd]).unwrap();
        assert_eq!(
            read_suci(&identity(1, 1, &not_digits))
                .unwrap()
                .deconceal(Some(&private_a())),
            Err(SuciError::Plaintext)
        );
        // An MSIN that makes an IMSI of more than fifteen digits
        let too_long =
            super::ecies::conceal(&public_a(), None, &[0x21, 0x43, 0x65, 0x87, 0x09, 0xf1]);
        assert_eq!(
            read_suci(&identity(1, 1, &too_long.unwrap()))
                .unwrap()
                .deconceal(Some(&private_a())),
            Err(SuciError::Plaintext)
        );

        // A scheme of the operator is read, and not de-concealed
        let proprietary = read_suci(&identity(12, 1, &[0xaa, 0xbb])).unwrap();
        assert_eq!(
            proprietary.protection_scheme(),
            ProtectionScheme::new(12).unwrap()
        );
        let Suci::Imsi(imsi) = &proprietary else {
            panic!("the SUCI of an IMSI");
        };
        assert_eq!(imsi.concealed_output(), Some(&[0xaa, 0xbb][..]));
        // The scheme is one hexadecimal digit in the text of the service
        // based interfaces (the pattern of `SupiOrSuci`, TS 29.571 §5.3.2)
        assert_eq!(proprietary.to_string(), "suci-0-208-93-0-c-1-aabb");
        assert_eq!(
            proprietary.deconceal(Some(&private_a())),
            Err(SuciError::ProprietaryScheme(12))
        );
    }

    /// TS 33.514 §4.2.1.3: an uncompressed ephemeral point is refused,
    /// even with a ciphertext and a tag that are right for it. The one of
    /// Annex C.4.4.1 is used.
    #[test]
    fn profile_b_takes_a_compressed_ephemeral_key_alone() {
        let scheme_output = hex::decode(
            "049AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D1\
             D1F44EA1C87AA7478B954537BDE79951E748A43294A4F4CF86EAFF1789C9C81F\
             46A33FC2716AC7DAE96AA30A4D",
        )
        .unwrap();
        let suci = read_suci(&identity(2, 2, &scheme_output)).unwrap();
        assert_eq!(
            suci.deconceal(Some(&private_b())),
            Err(SuciError::MalformedPoint)
        );
        // The x of the point under the tag of the encoding that leaves the
        // choice of y to the reader, which is no compressed point
        let mut x_only = hex::decode(
            "039aab8376597021e855679a9778ea0b67396e68c66df32c0f41e9acca2da9b9d1\
             46a33fc271\
             6ac7dae96aa30a4d",
        )
        .unwrap();
        assert!(
            read_suci(&identity(2, 2, &x_only))
                .unwrap()
                .deconceal(Some(&private_b()))
                .is_ok()
        );
        x_only[0] = 0x05;
        assert_eq!(
            read_suci(&identity(2, 2, &x_only))
                .unwrap()
                .deconceal(Some(&private_b())),
            Err(SuciError::MalformedPoint)
        );
        // 33 octets that begin as a compressed point, with an x that no
        // point of the curve has
        let mut no_point = scheme_output[..33 + 5 + 8].to_vec();
        no_point[0] = 0x02;
        no_point[1..33].fill(0x01);
        assert_eq!(
            read_suci(&identity(2, 2, &no_point))
                .unwrap()
                .deconceal(Some(&private_b())),
            Err(SuciError::MalformedPoint)
        );
    }

    /// TS 24.501 §9.11.3.4: what a mobile identity has to have.
    #[test]
    fn a_mobile_identity_that_is_no_suci_is_refused_with_its_reason() {
        let read = |octets: &[u8]| read_suci(octets).unwrap_err();
        let null = identity(0, 0, &[0x00, 0x00, 0x00, 0x00, 0x10]);
        assert!(read_suci(&null).is_ok());

        assert_eq!(read(&[]), SuciError::Truncated);
        assert_eq!(read(&null[..8]), SuciError::Truncated);
        // A 5G-GUTI and an IMEI
        assert_eq!(read(&[0xf2; 11]), SuciError::NotASuci);
        assert_eq!(read(&[0x03; 9]), SuciError::NotASuci);

        let with = |index: usize, octet: u8| {
            let mut identity = null.clone();
            identity[index] = octet;
            read(&identity)
        };
        // An MCC digit above 9, and the filler in the place of a digit
        assert_eq!(with(1, 0x0a), SuciError::HomeNetwork);
        assert_eq!(with(3, 0xf9), SuciError::HomeNetwork);
        // A routing indicator without a digit, with a filler before a
        // digit, and with a digit above 9
        assert_eq!(with(4, 0xff), SuciError::RoutingIndicator);
        assert_eq!(with(4, 0x0f), SuciError::RoutingIndicator);
        assert_eq!(with(4, 0xfa), SuciError::RoutingIndicator);
        // A digit after the filler of a shorter one, and after a
        // character that is no digit
        assert_eq!(with(5, 0xf2), SuciError::RoutingIndicator);
        assert_eq!(with(5, 0x2f), SuciError::RoutingIndicator);
        assert_eq!(with(4, 0xa0), SuciError::RoutingIndicator);
        // The schemes 3 to 11 are reserved
        for scheme in 3..=11 {
            assert_eq!(with(6, scheme), SuciError::UnknownScheme(scheme));
        }
        // The null scheme has the key identifier 0, and no other has it,
        // nor 255
        assert_eq!(with(7, 1), SuciError::KeyIdentifier(1));
        for key_id in [0, 255] {
            let mut identity = identity(1, key_id, &[0x42; 32 + 5 + 8]);
            assert_eq!(read(&identity), SuciError::KeyIdentifier(key_id));
            identity[6] = 12;
            assert_eq!(read(&identity), SuciError::KeyIdentifier(key_id));
        }
        // An MSIN with a character that is no digit, with a filler before
        // its end, and of more digits than an IMSI of 208 93 has
        assert_eq!(with(8, 0x0a), SuciError::SchemeOutput);
        assert_eq!(with(8, 0xf0), SuciError::SchemeOutput);
        let long = identity(0, 0, &[0x00, 0x00, 0x00, 0x00, 0x00, 0xf1]);
        assert_eq!(read(&long), SuciError::SchemeOutput);
    }

    /// TS 24.501 §9.11.3.4.
    #[test]
    fn a_receiver_ignores_the_spare_bits_and_reads_a_spare_format_as_imsi() {
        let canonical = [0x01, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0x00, 0x00, 0x00];
        let expected = read_suci(&canonical).unwrap();
        assert_eq!(expected.to_string(), "suci-0-208-93-0-0-0-00");
        assert_eq!(expected.to_nas_octets().unwrap(), canonical);
        for received in [
            [0x81, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0x00, 0x00, 0x00],
            [0x09, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0x00, 0x00, 0x00],
            [0x41, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0x00, 0x00, 0x00],
            [0x71, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0x00, 0x00, 0x00],
            [0x01, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0xf0, 0x00, 0x00],
        ] {
            assert_eq!(read_suci(&received), Ok(expected.clone()));
        }
    }

    /// The strict reader refuses what a receiver accepts, and says what it
    /// found.
    #[test]
    fn the_strict_reader_gives_the_true_reason() {
        let suci = conceal_imsi(
            plmn("208", "93"),
            "0000000001",
            RoutingIndicator::default(),
            ecies(27, &public_a()),
        );
        let octets = suci.unwrap().to_nas_octets().unwrap();
        let strict = |octets: &[u8]| SuciError::from(Suci::from_nas_octets(octets).unwrap_err());
        for (index, octet, text) in [
            (0, 0x81, "invalid suci: spare bit set in the octet 0x81"),
            (
                0,
                0x41,
                "invalid supi-format: expected 0 for an IMSI, found 4",
            ),
            (
                6,
                0xf1,
                "invalid protection-scheme: spare bit set in the octet 0xf1",
            ),
        ] {
            let mut changed = octets.clone();
            changed[index] = octet;
            let error = strict(&changed);
            assert!(matches!(error, SuciError::Identity(_)), "{error:?}");
            assert_eq!(error.to_string(), text);
            // A receiver accepts it
            let supi = read_suci(&changed).unwrap().deconceal(Some(&private_a()));
            assert_eq!(supi.unwrap().to_string(), "imsi-208930000000001");
        }

        // A scheme output of Profile A that is too short, and one that is too long
        assert_eq!(strict(&octets[..8 + 20]), SuciError::Truncated);
        let long = strict(&[&octets[..], &[0; 12]].concat());
        assert_eq!(
            long.to_string(),
            "invalid scheme-output: expected 41 to 45 octets, found 57"
        );

        // The text of a SUCI, which is what a UDM gets
        let text = |text: &str| SuciError::from(text.parse::<ImsiSuci>().unwrap_err());
        assert_eq!(text("suci-0-208-93-0-1-27-6141"), SuciError::Truncated);
        let long = format!("suci-0-208-93-0-1-27-{}", "00".repeat(57));
        assert_eq!(
            text(&long).to_string(),
            "invalid scheme-output: expected 41 to 45 octets, found 57"
        );
        assert_eq!(
            text("suci").to_string(),
            "invalid suci: expected the form of suci-0-208-93-0-0-0-0000000001"
        );

        // A SUCI of an IMSI in NAI format has no mobile identity
        let nai = "type0.rid0.schid0.userid0000000001@5gc.mnc093.mcc208.3gppnetwork.org";
        let nai: NaiSuci = nai.parse().unwrap();
        assert_eq!(
            SuciError::from(nai.to_nas_octets().unwrap_err()).to_string(),
            "invalid supi-type: expected 1, 2 or 3 (an IMSI needs ImsiSuci), found 0"
        );
    }

    /// TS 24.501 Table 9.11.3.4.1, NOTE 2.
    #[test]
    fn a_routing_indicator_keeps_each_of_its_digits() {
        for (digits, octets) in [
            ("567", [0x65, 0xf7]),
            ("0", [0xf0, 0xff]),
            ("012", [0x10, 0xf2]),
            ("12", [0x21, 0xff]),
            ("0000", [0x00, 0x00]),
            ("9876", [0x89, 0x67]),
        ] {
            let routing = RoutingIndicator::new(digits).unwrap();
            let suci =
                conceal_imsi(plmn("208", "93"), "0000000001", routing, Protection::Null).unwrap();
            assert_eq!(suci.routing_indicator().as_str(), digits);
            let nas = suci.to_nas_octets().unwrap();
            assert_eq!(nas[4..6], octets, "{digits}");
            let read = read_suci(&nas).unwrap();
            assert_eq!(read.routing_indicator().as_str(), digits);
        }
        // What is no routing indicator is refused with the variant of its member
        for digits in ["", "12345", "1a", "-1", " 1"] {
            let error = SuciError::from(RoutingIndicator::new(digits).unwrap_err());
            assert_eq!(error, SuciError::RoutingIndicator, "{digits:?}");
        }
    }

    #[test]
    fn what_cannot_be_concealed_is_refused_with_its_reason() {
        fn conceal(msin: &str, protection: Protection<'_>) -> Result<Suci, SuciError> {
            conceal_imsi(
                Plmn::new("208", "93").unwrap(),
                msin,
                RoutingIndicator::default(),
                protection,
            )
        }
        // No MSIN, one that is not digits, and one too long for 208 93
        let reason = |result: Result<Suci, SuciError>| match result {
            Err(error @ SuciError::Identity(_)) => error.to_string(),
            other => panic!("{other:?}"),
        };
        for (msin, text) in [
            ("", "invalid msin: expected 1 to 10 digits, found 0"),
            ("12a4", "invalid msin: expected decimal digits, found 'a'"),
            (
                "12345678901",
                "invalid msin: expected 1 to 10 digits, found 11",
            ),
            (" 1", "invalid msin: expected decimal digits, found ' '"),
        ] {
            assert_eq!(reason(conceal(msin, Protection::Null)), text);
            assert_eq!(reason(conceal(msin, ecies(1, &public_a()))), text);
        }
        assert!(conceal("1234567890", Protection::Null).is_ok());
        // An MNC of three digits leaves nine for the MSIN
        let three = |msin| {
            conceal_imsi(
                plmn("274", "012"),
                msin,
                RoutingIndicator::default(),
                Protection::Null,
            )
        };
        assert!(three("123456789").is_ok());
        assert_eq!(
            reason(three("1234567890")),
            "invalid msin: expected 1 to 9 digits, found 10"
        );

        // The key identifiers that no key has
        for key_id in [0, 255] {
            assert_eq!(
                conceal("1", ecies(key_id, &public_a())),
                Err(SuciError::KeyIdentifier(key_id))
            );
        }
        // A public key of small order of Curve25519
        let mut small_order = [0u8; 32];
        small_order[0] = 1;
        let key = HomeNetworkPublicKey::profile_a(&small_order);
        assert_eq!(conceal("1", ecies(1, &key)), Err(SuciError::InvalidKey));
        assert_eq!(
            conceal("1", ecies(1, &HomeNetworkPublicKey::profile_a(&[0; 32]))),
            Err(SuciError::InvalidKey)
        );
    }

    #[test]
    fn each_error_says_what_failed() {
        for (error, text) in [
            (SuciError::Truncated, "truncated SUCI"),
            (SuciError::UnknownScheme(3), "unknown protection scheme 3"),
            (
                SuciError::KeyIdentifier(255),
                "invalid home network public key identifier for the scheme: 255",
            ),
            (
                SuciError::WrongKeyType {
                    suci: ProtectionScheme::PROFILE_A,
                    key: ProtectionScheme::PROFILE_B,
                },
                "expected a key of Profile A, found a key of Profile B",
            ),
            (SuciError::MacMismatch, "wrong MAC tag"),
        ] {
            assert_eq!(error.to_string(), text);
        }
        // A field of the NAI format, with what oxirush-utils says of it
        assert_eq!(
            SuciError::from(
                "type1.rid0.schid1.hnkey1.ecckey00@a.b"
                    .parse::<NaiSuci>()
                    .unwrap_err()
            )
            .to_string(),
            "invalid ecckey: expected 32 octets for profile A or 33 for profile B"
        );
        fn is_an_error<T: core::error::Error + Send + Sync + Copy + 'static>() {}
        is_an_error::<SuciError>();
        // The identifiers of the schemes, and what a reserved one is refused with
        for identifier in 0..=255u8 {
            match ProtectionScheme::new(identifier) {
                Ok(scheme) => assert_eq!(scheme.identifier(), identifier),
                Err(error) => {
                    assert_eq!(SuciError::from(error), SuciError::UnknownScheme(identifier))
                }
            }
        }
        assert!(ProtectionScheme::new(15).is_ok());
        assert!(ProtectionScheme::new(16).is_err());
        // The null scheme where one that conceals was to be
        let plmn = Plmn::new("208", "93").unwrap();
        let null = ProtectionScheme::NULL;
        let error = ImsiSuci::concealed(plmn, RoutingIndicator::default(), null, 1, vec![1]);
        assert_eq!(
            SuciError::from(error.unwrap_err()).to_string(),
            "invalid protection-scheme: expected 1, 2 or 12 to 15 for a scheme that conceals, \
             found 0"
        );
    }

    /// One data set of TS 33.501 Annex C.4 step by step on the UE side:
    /// the keying data of a shared secret as an encryption key, an ICB
    /// and a MAC key, then the ciphertext and the MAC tag.
    fn check_annex_c4(
        shared_secret: &[u8],
        ephemeral_public_key: &[u8],
        [encryption_key, icb, mac_key, plaintext, ciphertext, mac_tag]: [&str; 6],
    ) {
        let plaintext = hex::decode(plaintext).unwrap();
        let steps = super::ecies::tests::steps(shared_secret, ephemeral_public_key, &plaintext);
        assert_eq!(
            hex::encode(steps.encryption_key),
            encryption_key.to_lowercase()
        );
        // Annex C.4 gives the ICB of the IMSI-based data sets
        if !icb.is_empty() {
            assert_eq!(hex::encode(steps.icb), icb.to_lowercase());
        }
        assert_eq!(hex::encode(steps.mac_key), mac_key.to_lowercase());
        assert_eq!(hex::encode(&steps.ciphertext), ciphertext.to_lowercase());
        assert_eq!(hex::encode(steps.mac_tag), mac_tag.to_lowercase());
    }

    /// Checks one data set of Annex C.4 with the public functions: the
    /// ephemeral public key, the shared secret and the keying data. For an
    /// IMSI, it also checks the scheme output of the concealment with that
    /// ephemeral key.
    fn check_annex_c4_set(
        home: &HomeNetworkPublicKey,
        ephemeral: &EphemeralPrivateKey,
        [ephemeral_public_key, shared_key]: [&str; 2],
        steps: [&str; 6],
    ) {
        let public = ephemeral.public_key();
        assert_eq!(hex::encode(&public), ephemeral_public_key.to_lowercase());
        let shared = ephemeral.shared_secret(home).unwrap();
        assert_eq!(hex::encode(shared.as_octets()), shared_key.to_lowercase());
        check_annex_c4(shared.as_octets(), &public, steps);
        // The IMSI-based sets conceal the MSIN 001002086
        if steps[3] == "00012080f6" || steps[3] == "00012080F6" {
            let protection = Protection::EciesWithEphemeral {
                key_id: 27,
                key: home,
                ephemeral,
            };
            let routing = RoutingIndicator::default();
            let suci = conceal_imsi(plmn("274", "012"), "001002086", routing, protection).unwrap();
            let Suci::Imsi(suci) = suci else {
                panic!("an IMSI is concealed as an IMSI")
            };
            let expected = [ephemeral_public_key, steps[4], steps[5]]
                .concat()
                .to_lowercase();
            assert_eq!(hex::encode(suci.concealed_output().unwrap()), expected);
        }
    }

    #[test]
    fn annex_c4_profile_a_intermediate_values() {
        let home = HomeNetworkPublicKey::profile_a(
            &<[u8; 32]>::try_from(hex::decode(PROFILE_A_PUB).unwrap()).unwrap(),
        );
        for (ephemeral_private_key, ephemeral_public_key, shared_key, steps) in [
            // C.4.3.1, IMSI-based SUPI.
            (
                "c80949f13ebe61af4ebdbd293ea4f942696b9e815d7e8f0096bbf6ed7de62256",
                "b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457d",
                "028ddf890ec83cdf163947ce45f6ec1a0e3070ea5fe57e2b1f05139f3e82422a",
                [
                    "2ba342cabd2b3b1e5e4e890da11b65f6",
                    "e2622cb0cdd08204e721c8ea9b95a7c6",
                    "d9846966fb7cf5fcf11266c5957dea60b83fff2b7c940690a4bfe57b1eb52bd2",
                    "00012080f6",
                    "cb02352410",
                    "cddd9e730ef3fa87",
                ],
            ),
            // C.4.3.2, network specific identifier-based SUPI; the
            // 17-octet plaintext spans two counter blocks.
            (
                "BE9EFF3E9F22A4B42A3D236E7A6C500B3F2E7E0C7449988BA800D664BF4FCD97",
                "977D8B2FDAA7B64AA700D04227D5B440630EA4EC50F9082273A26BB678C92222",
                "511C1DF473BB88317F923501F8BA944FD3B667D25699DCB552DBCEF60BBDC56D",
                [
                    "FE77B87D87F40428EDD71BCA69D79059",
                    "",
                    "D87B69F4FE8CD6B211264EA5E69F682F151A82252684CDB15A047E6EF0595028",
                    "766572796C6F6E67757365726E616D6531",
                    "8E358A1582ADB15322C10E515141D2039A",
                    "12E1D7783A97F1AC",
                ],
            ),
        ] {
            let octets = <[u8; 32]>::try_from(hex::decode(ephemeral_private_key).unwrap()).unwrap();
            let ephemeral = EphemeralPrivateKey::profile_a(&octets);
            check_annex_c4_set(&home, &ephemeral, [ephemeral_public_key, shared_key], steps);
        }
    }

    #[test]
    fn annex_c4_profile_b_intermediate_values() {
        let home = HomeNetworkPublicKey::profile_b(&hex::decode(PROFILE_B_PUB).unwrap()).unwrap();
        for (ephemeral_private_key, ephemeral_public_key, shared_key, steps) in [
            // C.4.4.1, IMSI-based SUPI.
            (
                "99798858A1DC6A2C68637149A4B1DBFD1FDFF5ADDD62A2142F06699ED7602529",
                "039AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D1",
                "6C7E6518980025B982FBB2FF746E3C2E85A196D252099A7AD23EA7B4C0959CAE",
                [
                    "8A65C3AED80295C12BD55087E965702A",
                    "EF285B4061C3BAEE858AB6EC68487DAE",
                    "A5EBAC0BC48D9CF7AE5CE39CD840AC6C761AEC04078FAB954D634F923E901C64",
                    "00012080F6",
                    "46A33FC271",
                    "6AC7DAE96AA30A4D",
                ],
            ),
            // C.4.4.2, network specific identifier-based SUPI.
            (
                "90A5898BD29FFA3F261E00E980067C70A2B1B992A21F5B4FEF6D4DF69FE804AD",
                "03759BB22C563D9F4A6B3C1419E543FC2F39D6823F02A9D71162B39399218B244B",
                "BC3529ED79541CF8C007CE9806330F4A5FF15064D7CF4B16943EF8F007597872",
                [
                    "84F9A78995D39E6968047547ECC12C4F",
                    "",
                    "39D5517E965F8E1252B61345ED45226C5F1A8C69F03D6C91437591F0B8E48FA0",
                    "766572796C6F6E67757365726E616D6531",
                    "BE22D8B9F856A52ED381CD7EAF4CF2D525",
                    "3CDDC61A0A7882EB",
                ],
            ),
        ] {
            let octets = <[u8; 32]>::try_from(hex::decode(ephemeral_private_key).unwrap()).unwrap();
            // Profile B compresses the ephemeral public key, and that octet
            // string is SharedInfo1 of the KDF
            let ephemeral = EphemeralPrivateKey::profile_b(&octets).unwrap();
            check_annex_c4_set(&home, &ephemeral, [ephemeral_public_key, shared_key], steps);
        }
    }

    #[test]
    fn an_ephemeral_key_of_another_profile_is_refused() {
        let home = public_a();
        let ephemeral = EphemeralPrivateKey::profile_b(&[7; 32]).unwrap();
        let wrong = SuciError::WrongKeyType {
            suci: ProtectionScheme::PROFILE_A,
            key: ProtectionScheme::PROFILE_B,
        };
        assert_eq!(ephemeral.shared_secret(&home).unwrap_err(), wrong);
        let protection = Protection::EciesWithEphemeral {
            key_id: 1,
            key: &home,
            ephemeral: &ephemeral,
        };
        let routing = RoutingIndicator::default();
        assert_eq!(
            conceal_imsi(plmn("208", "93"), "0000000001", routing, protection),
            Err(wrong)
        );
        assert_eq!(
            format!("{ephemeral:?}"),
            "EphemeralPrivateKey(ProtectionScheme(2: profile B), ..)"
        );
    }

    #[test]
    fn the_concealment_with_a_given_ephemeral_key_is_de_concealed_and_repeats() {
        for (private, ephemeral) in [
            (private_a(), EphemeralPrivateKey::profile_a(&[9; 32])),
            (
                private_b(),
                EphemeralPrivateKey::profile_b(&[9; 32]).unwrap(),
            ),
        ] {
            let home = private.public_key();
            let protection = Protection::EciesWithEphemeral {
                key_id: 5,
                key: &home,
                ephemeral: &ephemeral,
            };
            let routing = RoutingIndicator::default();
            let first = conceal_imsi(plmn("208", "93"), "0000000001", routing, protection).unwrap();
            let again = conceal_imsi(plmn("208", "93"), "0000000001", routing, protection).unwrap();
            assert_eq!(first, again);
            assert_eq!(
                deconceal(&first, Some(&private)).unwrap().to_string(),
                "imsi-208930000000001"
            );
            // A NAI too
            let supi = Supi::network_specific("sensor-17@example.net").unwrap();
            let suci = conceal_nai(&supi, routing, protection).unwrap();
            assert_eq!(deconceal(&suci, Some(&private)).unwrap(), supi);
        }
    }
}
