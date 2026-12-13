//! The SUCI, the concealed form of a SUPI (TS 33.501 §6.12.2 and Annex C,
//! TS 23.003 §2.2B).
//!
//! A SUCI is the [`Suci`] of oxirush-utils, that of an IMSI or one in the
//! form of a NAI, with its parts, its octets and its text. This module
//! conceals a SUPI as one and reads the SUPI back:
//!
//! - A UE makes one with [`conceal_imsi`] or [`conceal_nai`]: the null
//!   scheme, which conceals nothing, or ECIES with a
//!   [`HomeNetworkPublicKey`] of Profile A (X25519) or Profile B
//!   (secp256r1).
//! - A SIDF reads the SUCI of a mobile identity with
//!   [`Suci::from_nas_octets_tolerant`], takes the [`HomeNetworkPrivateKey`]
//!   that its scheme and its key identifier name, and has the [`Supi`] from
//!   [`deconceal`], or a [`SuciError`] that says which step failed.
//!
//! This module is the `suci` feature.

mod ecies;

pub use ecies::{EphemeralPrivateKey, HomeNetworkPrivateKey, HomeNetworkPublicKey, SharedSecret};

use crate::common::wipe;
use alloc::{format, vec::Vec};
use core::fmt;
use ecies::{PROFILE_A_PUBLIC_KEY_LEN, PROFILE_B_PUBLIC_KEY_LEN};
use oxirush_utils::identity::{
    self, Fault, ImsiSuci, NaiSuci, Plmn, ProtectionScheme, RoutingIndicator, Suci, Supi, SupiType,
    tbcd,
};

/// How a UE conceals its SUPI.
#[non_exhaustive]
#[derive(Clone, Copy, Debug)]
pub enum Protection<'a> {
    /// With the null scheme: not at all.
    Null,
    /// With ECIES, by the profile of the key.
    Ecies {
        /// The home network public key identifier that the home network
        /// gave the key, 1 to 254.
        key_id: u8,
        /// The home network public key.
        key: &'a HomeNetworkPublicKey,
    },
    /// With ECIES, by the profile of the key, and with the ephemeral key
    /// that the caller gives in place of a fresh one: the SUCI that the
    /// caller knows in advance, for a test. A UE draws a fresh key for each
    /// SUCI. An ephemeral key of another profile than the home network
    /// public key is [`SuciError::WrongKeyType`].
    EciesWithEphemeral {
        /// The home network public key identifier that the home network
        /// gave the key, 1 to 254.
        key_id: u8,
        /// The home network public key.
        key: &'a HomeNetworkPublicKey,
        /// The ephemeral private key of this concealment.
        ephemeral: &'a EphemeralPrivateKey,
    },
}

impl<'a> Protection<'a> {
    /// The key identifier, the home network public key and the ephemeral
    /// key, if one is given, of a protection by ECIES; `None` for the null
    /// scheme.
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
/// # What a SIDF tells its peers
///
/// The variant is for the log of the network function that de-conceals.
/// The network function that asked gets one of three causes
/// (TS 29.503 §6.3.7.3):
///
/// - `UNSUPPORTED_PROTECTION_SCHEME` for [`UnknownScheme`](Self::UnknownScheme)
///   and [`ProprietaryScheme`](Self::ProprietaryScheme);
/// - `INVALID_HN_PUBLIC_KEY_IDENTIFIER` for
///   [`KeyIdentifier`](Self::KeyIdentifier), [`MissingKey`](Self::MissingKey)
///   and [`WrongKeyType`](Self::WrongKeyType);
/// - `INVALID_SCHEME_OUTPUT` for every other one.
///
/// [`MalformedPoint`](Self::MalformedPoint),
/// [`MacMismatch`](Self::MacMismatch) and [`Plaintext`](Self::Plaintext)
/// must not be told apart outside the SIDF, to the UE least of all: they
/// say how far a forged SUCI went, which is what its sender wants to
/// learn. The UE is told that its registration is rejected, and no more.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuciError {
    /// Fewer octets than the SUCI has to have: of the mobile identity, or
    /// of a scheme output of ECIES, which is an ephemeral public key, at
    /// least one octet of ciphertext and a MAC tag.
    Truncated,
    /// A mobile identity whose type of identity is not SUCI.
    NotASuci,
    /// A home network identifier that is not an MCC and an MNC of decimal
    /// digits.
    HomeNetwork,
    /// A routing indicator that is not 1 to 4 decimal digits, or that is
    /// not 0 with a GCI or a GLI.
    RoutingIndicator,
    /// A protection scheme identifier that names no scheme: 3 to 11,
    /// which are reserved, or a number above 15.
    UnknownScheme(u8),
    /// A home network public key identifier that the scheme cannot have:
    /// another than 0 with the null scheme, and 0 or 255 with any other.
    KeyIdentifier(u8),
    /// A scheme output of the null scheme that is not an identity of the
    /// SUPI type: an MSIN of decimal digits, a username, a GCI or a GLI.
    SchemeOutput,
    /// A SUPI type that is not defined: 4 to 7 in the NAI format.
    SupiType(u8),
    /// A SUCI in the NAI format whose SUPI type is not the one that the
    /// SUPI format of its mobile identity says.
    SupiTypeMismatch,
    /// A GCI or a GLI with another scheme than the null scheme, the only
    /// one that they have.
    NullSchemeRequired,
    /// A SUCI in the NAI format, or the NAI of a SUPI, that is not one:
    /// the field at fault, and why (TS 23.003 §28.7.3, RFC 7542 §2.2).
    Nai(identity::Error),
    /// An IMSI of a SUCI that came in the NAI format: its realm writes the
    /// MNC with three digits, of which an MNC of two has one in front, so
    /// the IMSI is not known from it. Its home network, which knows its
    /// own MNC, reads the SUCI in the form of the mobile identity.
    MncLengthUnknown,
    /// A SUCI of Profile A or of Profile B, and no private key.
    MissingKey,
    /// A private key of another profile than the SUCI.
    WrongKeyType {
        /// The protection scheme of the SUCI.
        suci: ProtectionScheme,
        /// The profile of the key.
        key: ProtectionScheme,
    },
    /// A SUCI of a scheme of the home operator, with its identifier: the
    /// crate does not know how it is de-concealed.
    ProprietaryScheme(u8),
    /// An ephemeral public key that the profile does not accept: octets
    /// that are not a compressed point of secp256r1, or a point of small
    /// order of Curve25519.
    MalformedPoint,
    /// A MAC tag that is not the one of the ciphertext: the SUCI was not
    /// concealed for this key, or was changed.
    MacMismatch,
    /// A plaintext, under a MAC tag that is right, that is not an
    /// identity of the SUPI type.
    Plaintext,
    /// A home network key that is not one of its profile: octets that are
    /// not a point of secp256r1 in its compressed or uncompressed form, a
    /// private key that is zero or not below the order of that curve, or
    /// a public key of small order of Curve25519.
    InvalidKey,
    /// An identity that cannot be concealed: an MSIN that is not decimal
    /// digits or is too long for its IMSI, an anonymous network specific
    /// identifier under a scheme that conceals, or a SUPI of another type
    /// than the function takes.
    Identity,
    /// The random number generator of the system failed, and no ephemeral
    /// key was drawn.
    RandomSource,
}

impl fmt::Display for SuciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("the SUCI is truncated"),
            Self::NotASuci => f.write_str("the mobile identity is not a SUCI"),
            Self::HomeNetwork => {
                f.write_str("the home network identifier is not an MCC and an MNC")
            }
            Self::RoutingIndicator => f.write_str("invalid routing indicator"),
            Self::UnknownScheme(identifier) => {
                write!(f, "unknown protection scheme identifier {identifier}")
            }
            Self::KeyIdentifier(identifier) => write!(
                f,
                "home network public key identifier {identifier} is not one of the scheme"
            ),
            Self::SchemeOutput => f.write_str("the scheme output is not an identity in clear"),
            Self::SupiType(kind) => write!(f, "undefined SUPI type {kind}"),
            Self::SupiTypeMismatch => {
                f.write_str("the SUPI type of the NAI is not that of the mobile identity")
            }
            Self::NullSchemeRequired => {
                f.write_str("a GCI or a GLI has the null scheme and no other")
            }
            Self::Nai(error) => write!(f, "the NAI is not one: {error}"),
            Self::MncLengthUnknown => {
                f.write_str("the realm of an IMSI does not say how many digits its MNC has")
            }
            Self::MissingKey => f.write_str("no home network private key for the SUCI"),
            Self::WrongKeyType { suci, key } => write!(
                f,
                "a home network private key of {key:?} for a SUCI of {suci:?}"
            ),
            Self::ProprietaryScheme(identifier) => write!(
                f,
                "protection scheme {identifier} is one of the home operator"
            ),
            Self::MalformedPoint => f.write_str("malformed ephemeral public key"),
            Self::MacMismatch => f.write_str("MAC verification failed"),
            Self::Plaintext => f.write_str("the de-concealed plaintext is not an identity"),
            Self::InvalidKey => f.write_str("invalid home network key"),
            Self::Identity => f.write_str("the identity cannot be concealed"),
            Self::RandomSource => f.write_str("the system random number generator failed"),
        }
    }
}

impl core::error::Error for SuciError {}

/// What a part of a SUCI that oxirush-utils refuses is here: the variant
/// of the member at fault, and [`SuciError::Nai`] for a field of the NAI
/// format.
impl From<identity::Error> for SuciError {
    fn from(error: identity::Error) -> Self {
        let given = match error.fault {
            Fault::Value { given, .. } | Fault::Range { given, .. } => u8::try_from(given).ok(),
            _ => None,
        };
        match (error.member, error.fault) {
            ("suci", Fault::Length { .. }) => Self::Truncated,
            ("suci" | "supi-format", _) => Self::NotASuci,
            ("plmn" | "mcc" | "mnc", _) => Self::HomeNetwork,
            ("routing-indicator", _) => Self::RoutingIndicator,
            // The schemes that are reserved, and one that a GCI or a GLI
            // cannot have
            ("protection-scheme", _) => match given {
                Some(scheme @ 0..=2 | scheme @ 12..=15) if scheme != 0 => Self::NullSchemeRequired,
                Some(scheme) => Self::UnknownScheme(scheme),
                None => Self::UnknownScheme(u8::MAX),
            },
            ("home-network-public-key-identifier", _) => {
                Self::KeyIdentifier(given.unwrap_or(u8::MAX))
            }
            ("msin" | "scheme-output" | "username", _) => Self::SchemeOutput,
            ("supi-type", Fault::Range { .. }) => Self::SupiType(given.unwrap_or(u8::MAX)),
            ("supi-type", _) => Self::SupiTypeMismatch,
            _ => Self::Nai(error),
        }
    }
}

/// Octets of the ephemeral public key of a profile of ECIES.
fn public_key_len(scheme: ProtectionScheme) -> Option<usize> {
    match scheme {
        ProtectionScheme::PROFILE_A => Some(PROFILE_A_PUBLIC_KEY_LEN),
        ProtectionScheme::PROFILE_B => Some(PROFILE_B_PUBLIC_KEY_LEN),
        _ => None,
    }
}

/// Conceal an IMSI: the PLMN of its home network, then its MSIN.
///
/// The routing indicator is the default one, `0`, when the USIM has none
/// (TS 23.003 §2.2B). With [`Protection::Ecies`], a fresh ephemeral key is
/// drawn from the random number generator of the system, so two SUCIs of
/// one IMSI are not alike.
///
/// An `msin` that is not decimal digits, or that makes an IMSI of more
/// than 15, is [`SuciError::Identity`].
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
/// // The SIDF reads the mobile identity and chooses its key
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
        let clear =
            ImsiSuci::null(plmn, routing_indicator, msin).map_err(|_| SuciError::Identity)?;
        match protection.ecies() {
            None => Ok(Suci::Imsi(clear)),
            Some((key_id, key, ephemeral)) => {
                // The MSIN in BCD is the plaintext (TS 33.501 Annex C.3.1)
                let bcd = tbcd::encode(msin).map_err(|_| SuciError::Identity)?;
                let output = protect(key_id, key, ephemeral, &bcd)?;
                let routing = routing_indicator;
                let suci = ImsiSuci::concealed(plmn, routing, key.scheme(), key_id, output)?;
                Ok(Suci::Imsi(suci))
            }
        }
    })
}

/// Conceal a SUPI that has the form of a NAI: a network specific
/// identifier, a GCI or a GLI.
///
/// The username is what is concealed, and the realm stays in clear. A GCI
/// and a GLI have the null scheme and the routing indicator `0` (TS 23.003
/// §28.15.5 and §28.16.5). An IMSI is [`SuciError::Identity`]:
/// [`conceal_imsi`] takes it with its PLMN, and so is the anonymous
/// identifier, which has no username, under a scheme that conceals.
pub fn conceal_nai(
    supi: &Supi,
    routing_indicator: RoutingIndicator,
    protection: Protection<'_>,
) -> Result<Suci, SuciError> {
    wipe::suci(|| {
        let kind = supi.supi_type();
        if kind == SupiType::Imsi {
            return Err(SuciError::Identity);
        }
        let (username, realm) = supi
            .identity()
            .rsplit_once('@')
            .ok_or(SuciError::Identity)?;
        // What the SUPI is, as the SUCI of the null scheme has it: a realm
        // and a username of its type
        let refused = |error: identity::Error| match error.member {
            "routing-indicator" => SuciError::RoutingIndicator,
            _ => SuciError::Nai(error),
        };
        let clear = NaiSuci::null(kind, routing_indicator, username, realm).map_err(refused)?;
        match protection.ecies() {
            None => Ok(Suci::Nai(clear)),
            Some(_) if kind != SupiType::NetworkSpecific => Err(SuciError::NullSchemeRequired),
            // A scheme output without ciphertext is none
            Some(_) if username.is_empty() => Err(SuciError::Identity),
            Some((key_id, key, ephemeral)) => {
                let output = protect(key_id, key, ephemeral, username.as_bytes())?;
                let (routing, scheme) = (routing_indicator, key.scheme());
                let suci = NaiSuci::concealed(kind, routing, scheme, key_id, output, realm)?;
                Ok(Suci::Nai(suci))
            }
        }
    })
}

/// The scheme output of a plaintext under a key and its identifier.
fn protect(
    key_id: u8,
    key: &HomeNetworkPublicKey,
    ephemeral: Option<&EphemeralPrivateKey>,
    plaintext: &[u8],
) -> Result<Vec<u8>, SuciError> {
    // Before a key is drawn for an identifier that no SUCI has
    if matches!(key_id, 0 | 255) {
        return Err(SuciError::KeyIdentifier(key_id));
    }
    ecies::conceal(key, ephemeral, plaintext)
}

/// The SUPI of what the protection scheme of `suci` concealed.
fn deconcealed(suci: &Suci, plaintext: &[u8]) -> Option<Supi> {
    match suci {
        Suci::Imsi(suci) => {
            // The MSIN in BCD, decimal digits alone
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

/// De-conceal a SUCI: the SUPI of the subscriber.
///
/// `key` is the private key that the protection scheme and the home
/// network public key identifier of the SUCI name. The null scheme needs
/// none, and ignores one.
///
/// The checks follow TS 33.501 Annex C.3.3 in this order, and the error
/// says which one failed: the key ([`SuciError::MissingKey`],
/// [`SuciError::WrongKeyType`]), the length of the scheme output
/// ([`SuciError::Truncated`]), the ephemeral public key
/// ([`SuciError::MalformedPoint`]), the MAC tag ([`SuciError::MacMismatch`]),
/// which is compared in a time that does not depend on where it differs,
/// and then the plaintext, which is decrypted only under a tag that is
/// right ([`SuciError::Plaintext`]). See [`SuciError`] for what a peer may
/// be told of them.
///
/// An IMSI that came in the form of a NAI is [`SuciError::MncLengthUnknown`].
/// The SUPI is what [`derive_kamf`](crate::nas_5gs::derive_kamf) takes, by
/// its [`identity`](Supi::identity).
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

/// The SUPI of a type that is a NAI.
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

    /// The scheme outputs of TS 33.501 Annex C.4.3.1 and C.4.4.1, of the
    /// IMSI 274012001002086, and one that another implementation made for
    /// the MSIN 0123456789 of 001 01 with the key of Profile B.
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

    /// TS 24.501 §9.11.3.4: bits 8 and 4 of the first octet and bits 8 to
    /// 5 of the octet of the protection scheme are spare, and the SUPI
    /// formats 4 to 7 are read as IMSI by a receiver.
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

    /// TS 24.501 Table 9.11.3.4.1, NOTE 2: the routing indicator 567 has
    /// 5 in bits 1 to 4 of its first octet, 6 in bits 5 to 8, 7 in bits 1
    /// to 4 of its second, and "1111" in bits 5 to 8. Each digit counts
    /// (TS 23.003 §2.2B).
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
        for msin in ["", "12a4", "12345678901", " 1"] {
            assert_eq!(conceal(msin, Protection::Null), Err(SuciError::Identity));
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
        assert_eq!(three("1234567890"), Err(SuciError::Identity));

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
            (SuciError::Truncated, "the SUCI is truncated"),
            (
                SuciError::UnknownScheme(3),
                "unknown protection scheme identifier 3",
            ),
            (
                SuciError::KeyIdentifier(255),
                "home network public key identifier 255 is not one of the scheme",
            ),
            (
                SuciError::WrongKeyType {
                    suci: ProtectionScheme::PROFILE_A,
                    key: ProtectionScheme::PROFILE_B,
                },
                "a home network private key of ProtectionScheme(2: profile B) for a SUCI of \
                 ProtectionScheme(1: profile A)",
            ),
            (SuciError::MacMismatch, "MAC verification failed"),
        ] {
            assert_eq!(error.to_string(), text);
        }
        // A field of the NAI format, with what oxirush-utils says of it
        assert_eq!(
            SuciError::from(NaiSuci::parse("type1.rid0.schid1.hnkey1.ecckey00@a.b").unwrap_err())
                .to_string(),
            "the NAI is not one: `ecckey` is written as the octets of the ephemeral public key \
             of its profile"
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
        // The null scheme where one that conceals was to be is a scheme of no
        // use there, and not one of the schemes that only the null one replaces
        let plmn = Plmn::new("208", "93").unwrap();
        let null = ProtectionScheme::NULL;
        let error = ImsiSuci::concealed(plmn, RoutingIndicator::default(), null, 1, vec![1]);
        assert_eq!(
            SuciError::from(error.unwrap_err()),
            SuciError::UnknownScheme(0)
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

    /// One data set of Annex C.4 through the public forms: the ephemeral
    /// public key and the shared secret of the ephemeral private key, the
    /// keying data step by step, and, for an IMSI, the scheme output of the
    /// concealment with that ephemeral key.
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
