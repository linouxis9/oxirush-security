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

//! The inputs and the outputs of MILENAGE, each with its own type.

use crate::common::error::SecurityError;
use crate::common::keys::{key, public_value};

key! {
    /// K, the 128-bit key that a USIM shares with its home network.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_security::milenage::K;
    ///
    /// // The K of TS 35.208 test set 1, as a subscriber database keeps it
    /// let octets = hex::decode("465b5ce8b199b49faa5f0a2ee238a6bc").unwrap();
    /// let k = K::from_slice(&octets).unwrap();
    /// assert_eq!(k.as_octets()[..2], [0x46, 0x5b]);
    ///
    /// // A key is never printed, and a K of another length is refused
    /// assert_eq!(format!("{k:?}"), "K(..)");
    /// let error = K::from_slice(&octets[..15]).unwrap_err();
    /// assert_eq!(error.to_string(), "invalid K: expected 16 octets, found 15");
    /// ```
    K, 16
}
key! {
    /// OP, a value that an operator shares among its subscribers.
    ///
    /// [`Opc::from_op`] derives the OPc of one subscriber from it.
    Op, 16
}
key! {
    /// OPc, the OP of one subscriber: OP ⊕ E\[OP\]K.
    Opc, 16
}
key! {
    /// AK, which hides the SQN of an AUTN.
    Ak, 6
}
key! {
    /// AK\*, which hides the SQN of an AUTS.
    AkStar, 6
}
key! {
    /// XRES, the response that the home network expects.
    Xres, 8
}

public_value! {
    /// SQN, a 48-bit sequence number that makes every challenge new.
    ///
    /// It is that of an AUTN, or the highest that a USIM has accepted.
    ///
    /// `<` compares the numbers. A USIM with an array of SQN compares
    /// [`seq`](Self::seq) with that of the same [`ind`](Self::ind) (TS 33.102
    /// Annex C.2.2).
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_security::milenage::Sqn;
    ///
    /// // The SQN of TS 35.208 test set 1, from its number
    /// let sqn = Sqn::try_from(0xff9b_b4d0_b607).unwrap();
    /// assert_eq!(format!("{sqn:?}"), "Sqn(ff9bb4d0b607)");
    /// assert_eq!(sqn.get(), 0xff9b_b4d0_b607);
    ///
    /// // A number above 2^48 - 1 is no SQN
    /// assert!(Sqn::try_from(Sqn::MAX + 1).is_err());
    /// ```
    #[derive(PartialOrd, Ord)]
    Sqn, 6
}
public_value! {
    /// AMF, the Authentication Management Field of an AUTN.
    ///
    /// This is not the AMF of the 5G core.
    Amf, 2
}
public_value! {
    /// MAC-A, the MAC of an AUTN.
    MacA, 8
}
public_value! {
    /// MAC-S, the MAC of an AUTS.
    MacS, 8
}
key! {
    /// RES, the response of a USIM.
    ///
    /// It is a secret: whoever has it can answer the challenge.
    Res, 8
}
public_value! {
    /// AUTS, with which a USIM asks for a re-synchronisation: SQN ⊕ AK\*, then
    /// MAC-S.
    Auts, 14
}

impl Opc {
    /// Derives OPc from K and OP.
    pub fn from_op(k: &K, op: &Op) -> Self {
        super::kernel::opc_of(k, op)
    }
}

impl Xres {
    /// Returns `true` if `res` is the expected response.
    ///
    /// The comparison takes constant time.
    pub fn accepts(&self, res: &Res) -> bool {
        crate::common::ct::constant_time_eq(self.as_octets(), res.as_octets())
    }
}

impl Sqn {
    /// The largest SQN, 2^48 - 1.
    pub const MAX: u64 = (1 << 48) - 1;

    /// Returns the number, 0 to 2^48 - 1.
    pub fn get(&self) -> u64 {
        let mut octets = [0; 8];
        octets[2..].copy_from_slice(&self.0);
        u64::from_be_bytes(octets)
    }

    /// Creates a SQN from SEQ and IND, with IND in the low `ind_bits` bits.
    ///
    /// The profiles of TS 33.102 Annex C.3 use 5 bits. An `ind_bits` above 48
    /// counts as 48.
    ///
    /// # Errors
    ///
    /// [`OutOfRange`](SecurityError::OutOfRange) if SEQ or IND does not fit its
    /// bits.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_security::milenage::Sqn;
    ///
    /// // The SQN after 0x420 of a home network with 5 bits of IND, IND 0
    /// let sqn = Sqn::try_from(0x420).unwrap();
    /// assert_eq!((sqn.seq(5), sqn.ind(5)), (0x21, 0));
    /// let next = Sqn::from_seq_ind(sqn.seq(5) + 1, 0, 5).unwrap();
    /// assert_eq!(next.get(), 0x440);
    /// ```
    pub fn from_seq_ind(seq: u64, ind: u64, ind_bits: u32) -> Result<Self, SecurityError> {
        let ind_bits = ind_bits.min(48);
        let ind_max = (1 << ind_bits) - 1;
        if ind > ind_max {
            return Err(SecurityError::OutOfRange {
                field: "IND",
                maximum: ind_max,
                got: ind,
            });
        }
        let seq_max = Self::MAX >> ind_bits;
        if seq > seq_max {
            return Err(SecurityError::OutOfRange {
                field: "SEQ",
                maximum: seq_max,
                got: seq,
            });
        }
        Self::try_from(seq << ind_bits | ind)
    }

    /// Returns SEQ, the bits above the low `ind_bits` bits.
    pub fn seq(&self, ind_bits: u32) -> u64 {
        self.get().checked_shr(ind_bits).unwrap_or(0)
    }

    /// Returns IND, the low `ind_bits` bits.
    pub fn ind(&self, ind_bits: u32) -> u64 {
        self.get() & 1u64.checked_shl(ind_bits).map_or(u64::MAX, |bit| bit - 1)
    }
}

impl TryFrom<u64> for Sqn {
    type Error = SecurityError;

    /// Converts a number.
    ///
    /// # Errors
    ///
    /// [`OutOfRange`](SecurityError::OutOfRange) above 2^48 - 1.
    fn try_from(value: u64) -> Result<Self, SecurityError> {
        if value > Self::MAX {
            return Err(SecurityError::OutOfRange {
                field: "SQN",
                maximum: Self::MAX,
                got: value,
            });
        }
        let octets = value.to_be_bytes();
        Ok(Self(*octets.last_chunk().expect("eight octets")))
    }
}

impl Amf {
    /// Returns `true` if the separation bit is set, the high bit of the first
    /// octet.
    ///
    /// A UE in EPS or 5GS refuses an AUTN without it.
    pub fn separation_bit(&self) -> bool {
        self.0[0] & 0x80 != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_sqn_is_compared_as_its_number() {
        let numbers = [0, 0x40, 0xff, 0x0100, 0x0001_0000, Sqn::MAX];
        let sqns = numbers.map(|number| Sqn::try_from(number).unwrap());
        assert!(sqns.is_sorted());
        assert_eq!(sqns.iter().max(), Some(&sqns[5]));
        assert!(sqns[2] < sqns[3]);
    }

    #[test]
    fn keys_print_their_name_and_values_their_octets() {
        assert_eq!(format!("{:?}", K::new(&[0x5a; 16])), "K(..)");
        assert_eq!(format!("{:?}", Op::new(&[0x5a; 16])), "Op(..)");
        assert_eq!(format!("{:?}", Opc::new(&[0x5a; 16])), "Opc(..)");
        assert_eq!(format!("{:?}", Ak::new(&[0x5a; 6])), "Ak(..)");
        assert_eq!(format!("{:?}", AkStar::new(&[0x5a; 6])), "AkStar(..)");
        assert_eq!(format!("{:?}", Xres::new(&[0x5a; 8])), "Xres(..)");
        assert_eq!(format!("{:?}", Res::new(&[0x5a; 8])), "Res(..)");

        let sqn = Sqn::new(&[0xff, 0x9b, 0xb4, 0xd0, 0xb6, 0x07]);
        assert_eq!(format!("{sqn:?}"), "Sqn(ff9bb4d0b607)");
        assert_eq!(format!("{:?}", Amf::new(&[0xb9, 0xb9])), "Amf(b9b9)");
        let mac = [0x4a, 0x9f, 0xfa, 0xc3, 0x54, 0xdf, 0xaf, 0xb3];
        assert_eq!(format!("{:?}", MacA::new(&mac)), "MacA(4a9ffac354dfafb3)");
        assert_eq!(format!("{:?}", MacS::new(&mac)), "MacS(4a9ffac354dfafb3)");
        assert_eq!(
            format!("{:?}", Auts::new(&[0x11; 14])),
            "Auts(1111111111111111111111111111)"
        );
    }

    #[test]
    fn a_sqn_is_a_number_of_48_bits() {
        let sqn = Sqn::new(&[0xff, 0x9b, 0xb4, 0xd0, 0xb6, 0x07]);
        assert_eq!(sqn.get(), 0xff9b_b4d0_b607);
        assert_eq!(Sqn::try_from(0xff9b_b4d0_b607), Ok(sqn));
        assert_eq!(Sqn::try_from(0).map(|sqn| sqn.get()), Ok(0));
        assert_eq!(Sqn::try_from(Sqn::MAX).map(|sqn| sqn.get()), Ok(Sqn::MAX));
        assert_eq!(
            Sqn::try_from(1 << 48),
            Err(SecurityError::OutOfRange {
                field: "SQN",
                maximum: Sqn::MAX,
                got: 1 << 48,
            })
        );
    }

    /// TS 33.102 Annex C.1.1.1 (1): SQN = SEQ || IND, IND the least
    /// significant bits.
    #[test]
    fn a_sqn_is_seq_then_ind() {
        let sqn = Sqn::from_seq_ind(0x8000, 3, 5).unwrap();
        assert_eq!(sqn.get(), 0x8000 << 5 | 3);
        assert_eq!((sqn.seq(5), sqn.ind(5)), (0x8000, 3));
        // Without IND, SEQ is the whole SQN; with 48 bits of it, IND is.
        assert_eq!(Sqn::from_seq_ind(7, 0, 0).unwrap().get(), 7);
        assert_eq!((sqn.seq(0), sqn.ind(0)), (sqn.get(), 0));
        assert_eq!((sqn.seq(48), sqn.ind(48)), (0, sqn.get()));
        assert_eq!((sqn.seq(64), sqn.ind(64)), (0, sqn.get()));
        let max = Sqn::from_seq_ind(Sqn::MAX >> 5, 31, 5).unwrap();
        assert_eq!(max.get(), Sqn::MAX);
        assert_eq!(
            Sqn::from_seq_ind(0, 32, 5),
            Err(SecurityError::OutOfRange {
                field: "IND",
                maximum: 31,
                got: 32,
            })
        );
        assert_eq!(
            Sqn::from_seq_ind(1 << 43, 0, 5),
            Err(SecurityError::OutOfRange {
                field: "SEQ",
                maximum: (1 << 43) - 1,
                got: 1 << 43,
            })
        );
        assert_eq!(Sqn::from_seq_ind(0, Sqn::MAX, 64).unwrap().get(), Sqn::MAX);
    }

    #[test]
    fn the_separation_bit_is_the_high_bit_of_the_amf() {
        assert!(Amf::new(&[0x80, 0x00]).separation_bit());
        assert!(Amf::new(&[0xb9, 0xb9]).separation_bit());
        assert!(!Amf::new(&[0x7f, 0xff]).separation_bit());
    }

    #[test]
    fn xres_accepts_its_res_alone() {
        let xres = Xres::new(&[0xa5, 0x42, 0x11, 0xd5, 0xe3, 0xba, 0x50, 0xbf]);
        assert!(xres.accepts(&Res::new(&[0xa5, 0x42, 0x11, 0xd5, 0xe3, 0xba, 0x50, 0xbf])));
        assert!(!xres.accepts(&Res::new(&[0xa5, 0x42, 0x11, 0xd5, 0xe3, 0xba, 0x50, 0xbe])));
    }
}
