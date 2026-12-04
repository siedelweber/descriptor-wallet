use std::fmt;

const DESCRIPTOR_TYPE_BYTES: &[u8; 13] = b"single-key/v1";
const FULL_KEY_BYTES: &[u8; 17] = b"secp256k1-full/v1";
const XONLY_KEY_BYTES: &[u8; 18] = b"secp256k1-xonly/v1";
const ECDSA_BYTES: &[u8; 2] = &[0x01, 0x01];
const BIP340_BYTES: &[u8; 2] = &[0x01, 0x02];
// Each cap is the longest admitted spelling of its field (´bound:wdguide:fields´).
const FIELD_CAPS: [usize; 4] = [
    DESCRIPTOR_TYPE_BYTES.len(),
    XONLY_KEY_BYTES.len(),
    ECDSA_BYTES.len(),
    33,
];

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DescriptorType {
    SingleKeyV1,
}

impl DescriptorType {
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::SingleKeyV1 => DESCRIPTOR_TYPE_BYTES,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum KeyType {
    FullV1,
    XOnlyV1,
}

impl KeyType {
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::FullV1 => FULL_KEY_BYTES,
            Self::XOnlyV1 => XONLY_KEY_BYTES,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Program {
    EcdsaV1,
    Bip340V1,
}

impl Program {
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::EcdsaV1 => ECDSA_BYTES,
            Self::Bip340V1 => BIP340_BYTES,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PublicData {
    FullPoint33([u8; 33]),
    XOnly32([u8; 32]),
}

impl PublicData {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::FullPoint33(bytes) => bytes,
            Self::XOnly32(bytes) => bytes,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DecodeError {
    Oversize,
    UnknownDescriptorType,
    UnknownKeyType,
    UnknownProgram,
    IncompatibleCombination,
    MalformedPublicForm,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Oversize => "Oversize",
            Self::UnknownDescriptorType => "UnknownDescriptorType",
            Self::UnknownKeyType => "UnknownKeyType",
            Self::UnknownProgram => "UnknownProgram",
            Self::IncompatibleCombination => "IncompatibleCombination",
            Self::MalformedPublicForm => "MalformedPublicForm",
        })
    }
}

impl std::error::Error for DecodeError {}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Descriptor {
    descriptor_type: DescriptorType,
    key_type: KeyType,
    program: Program,
    public_data: PublicData,
}

impl Descriptor {
    // The refusal order is part of the decoder contract (´alg:wdguide:decode´).
    pub fn decode(
        descriptor_type: &[u8],
        key_type: &[u8],
        signing_program: &[u8],
        public_data: &[u8],
    ) -> Result<Self, DecodeError> {
        let lengths = [
            descriptor_type.len(),
            key_type.len(),
            signing_program.len(),
            public_data.len(),
        ];
        if lengths[0] > FIELD_CAPS[0]
            || lengths[1] > FIELD_CAPS[1]
            || lengths[2] > FIELD_CAPS[2]
            || lengths[3] > FIELD_CAPS[3]
        {
            return Err(DecodeError::Oversize);
        }
        checked_total(lengths[0], lengths[1], lengths[2], lengths[3])?;

        let descriptor_type = match descriptor_type {
            bytes if bytes == DESCRIPTOR_TYPE_BYTES => DescriptorType::SingleKeyV1,
            _ => return Err(DecodeError::UnknownDescriptorType),
        };
        let key_type = match key_type {
            bytes if bytes == FULL_KEY_BYTES => KeyType::FullV1,
            bytes if bytes == XONLY_KEY_BYTES => KeyType::XOnlyV1,
            _ => return Err(DecodeError::UnknownKeyType),
        };
        let program = match signing_program {
            bytes if bytes == ECDSA_BYTES => Program::EcdsaV1,
            bytes if bytes == BIP340_BYTES => Program::Bip340V1,
            _ => return Err(DecodeError::UnknownProgram),
        };
        if !matches!(
            (key_type, program),
            (KeyType::FullV1, Program::EcdsaV1) | (KeyType::XOnlyV1, Program::Bip340V1)
        ) {
            return Err(DecodeError::IncompatibleCombination);
        }

        let public_data = match key_type {
            KeyType::FullV1 => {
                if public_data.len() != 33 || !matches!(public_data[0], 0x02 | 0x03) {
                    return Err(DecodeError::MalformedPublicForm);
                }
                let mut bytes = [0; 33];
                bytes.copy_from_slice(public_data);
                PublicData::FullPoint33(bytes)
            }
            KeyType::XOnlyV1 => {
                if public_data.len() != 32 {
                    return Err(DecodeError::MalformedPublicForm);
                }
                let mut bytes = [0; 32];
                bytes.copy_from_slice(public_data);
                PublicData::XOnly32(bytes)
            }
        };
        Ok(Self {
            descriptor_type,
            key_type,
            program,
            public_data,
        })
    }

    pub fn descriptor_type(&self) -> DescriptorType {
        self.descriptor_type
    }

    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    pub fn program(&self) -> Program {
        self.program
    }

    pub fn public_data(&self) -> &PublicData {
        &self.public_data
    }

    pub fn fields(&self) -> DescriptorFields<'_> {
        DescriptorFields { descriptor: self }
    }

    pub fn matches_type(&self, ty: DescriptorType) -> bool {
        self.descriptor_type == ty
    }
}

pub struct DescriptorFields<'a> {
    descriptor: &'a Descriptor,
}

impl<'a> DescriptorFields<'a> {
    pub fn descriptor_type(&self) -> &'a [u8] {
        self.descriptor.descriptor_type.as_bytes()
    }

    pub fn key_type(&self) -> &'a [u8] {
        self.descriptor.key_type.as_bytes()
    }

    pub fn signing_program(&self) -> &'a [u8] {
        self.descriptor.program.as_bytes()
    }

    pub fn public_data(&self) -> &'a [u8] {
        self.descriptor.public_data.as_bytes()
    }
}

// The aggregate remains checked even though current field caps cannot reach it (´verif:wdguide:lengths´).
fn checked_total(a: usize, b: usize, c: usize, d: usize) -> Result<usize, DecodeError> {
    let total = a
        .checked_add(b)
        .and_then(|sum| sum.checked_add(c))
        .and_then(|sum| sum.checked_add(d))
        .ok_or(DecodeError::Oversize)?;
    if total > 1024 {
        Err(DecodeError::Oversize)
    } else {
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: [u8; 33] = [
        0x02, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
        0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
        0x1d, 0x1e, 0x1f,
    ];
    const X: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];

    /// ´test:unit:decode-refusals-follow-order´
    #[test]
    fn decode_refusals_follow_order() {
        let check = |dt, kt, program, public, error| {
            assert_eq!(Descriptor::decode(dt, kt, program, public), Err(error));
        };
        type Case<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a [u8], DecodeError);
        let cases: &[Case<'_>] = &[
            (
                b"Single-key/v1",
                b"secp256k1-full/v1",
                &[1, 1],
                &[0; 34],
                DecodeError::Oversize,
            ),
            (
                b"Single-key/v1",
                b"secp256k1-full/v2",
                &[1, 1],
                &F,
                DecodeError::UnknownDescriptorType,
            ),
            (
                b"single-key/v1",
                b"secp256k1-full/v2",
                &[1, 3],
                &F,
                DecodeError::UnknownKeyType,
            ),
            (
                b"single-key/v1",
                b"secp256k1-full/v1",
                &[1, 3],
                &[],
                DecodeError::UnknownProgram,
            ),
            (
                b"single-key/v1",
                b"secp256k1-full/v1",
                &[1, 2],
                &[],
                DecodeError::IncompatibleCombination,
            ),
            (
                b"single-key/v1",
                b"secp256k1-full/v1",
                &[1, 1],
                &[
                    0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0,
                ],
                DecodeError::MalformedPublicForm,
            ),
            (
                b"single-key/v1",
                b"secp256k1-full/v1",
                &[1, 1],
                &[0; 32],
                DecodeError::MalformedPublicForm,
            ),
            (
                b"single-key/v1",
                b"secp256k1-xonly/v1",
                &[1, 2],
                &[0; 33],
                DecodeError::MalformedPublicForm,
            ),
            (
                b"single-key/v1",
                b"secp256k1-full/v1",
                &[1, 1, 0],
                &F,
                DecodeError::Oversize,
            ),
            (
                b"single-key/v1 ",
                b"secp256k1-full/v1",
                &[1, 1],
                &F,
                DecodeError::Oversize,
            ),
        ];
        for &(dt, kt, program, public, error) in cases {
            check(dt, kt, program, public, error);
        }
        check(
            b"single-key/v1",
            b"secp256k1-xonly/v2!",
            &[1, 1],
            &F,
            DecodeError::Oversize,
        );
        check(
            b"single-key/v1",
            b"secp256k1-full/v1",
            &[1, 1],
            &[0; 34],
            DecodeError::Oversize,
        );
        check(
            b"",
            b"secp256k1-full/v1",
            &[1, 1],
            &F,
            DecodeError::UnknownDescriptorType,
        );
        check(
            b"single-key/v1",
            b"",
            &[1, 1],
            &F,
            DecodeError::UnknownKeyType,
        );
        check(
            b"single-key/v1",
            b"secp256k1-full/v1",
            &[],
            &F,
            DecodeError::UnknownProgram,
        );
        check(
            b"single-key/v1",
            b"secp256k1-full/v1",
            &[1],
            &F,
            DecodeError::UnknownProgram,
        );
        check(
            b"single-key/v1",
            b"secp256k1-full/v1",
            &[1, 1],
            &[],
            DecodeError::MalformedPublicForm,
        );
        let mut other_prefix = F;
        other_prefix[0] = 0x03;
        assert!(Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &F).is_ok());
        assert!(
            Descriptor::decode(
                b"single-key/v1",
                b"secp256k1-full/v1",
                &[1, 1],
                &other_prefix
            )
            .is_ok()
        );
    }

    /// ´test:unit:checked-total-bounds´
    #[test]
    fn checked_total_bounds() {
        assert_eq!(checked_total(13, 18, 2, 33), Ok(66));
        assert_eq!(checked_total(1024, 0, 0, 0), Ok(1024));
        assert_eq!(checked_total(1025, 0, 0, 0), Err(DecodeError::Oversize));
        assert_eq!(
            checked_total(usize::MAX, 1, 0, 0),
            Err(DecodeError::Oversize)
        );
    }

    /// ´test:unit:canonical-fields-and-identity´
    #[test]
    fn canonical_fields_and_identity() {
        let f = Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &F).unwrap();
        let x = Descriptor::decode(b"single-key/v1", b"secp256k1-xonly/v1", &[1, 2], &X).unwrap();
        assert_eq!(f.descriptor_type(), DescriptorType::SingleKeyV1);
        assert_eq!(f.key_type(), KeyType::FullV1);
        assert_eq!(f.program(), Program::EcdsaV1);
        assert_eq!(f.public_data(), &PublicData::FullPoint33(F));
        assert_eq!(x.key_type(), KeyType::XOnlyV1);
        assert_eq!(x.program(), Program::Bip340V1);
        assert_eq!(x.public_data(), &PublicData::XOnly32(X));
        for (descriptor, key, program, public) in [
            (f, &b"secp256k1-full/v1"[..], &[1, 1][..], &F[..]),
            (x, &b"secp256k1-xonly/v1"[..], &[1, 2][..], &X[..]),
        ] {
            let fields = descriptor.fields();
            assert_eq!(fields.descriptor_type(), b"single-key/v1");
            assert_eq!(fields.key_type(), key);
            assert_eq!(fields.signing_program(), program);
            assert_eq!(fields.public_data(), public);
            assert_eq!(
                Descriptor::decode(
                    fields.descriptor_type(),
                    fields.key_type(),
                    fields.signing_program(),
                    fields.public_data()
                ),
                Ok(descriptor)
            );
            assert!(descriptor.matches_type(DescriptorType::SingleKeyV1));
        }
        let copied = f;
        assert_eq!(f, copied);
        assert_ne!(f, x);
        let mut changed = F;
        changed[32] ^= 1;
        let different =
            Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &changed).unwrap();
        assert_ne!(f, different);
        let xonly_ff = [0xff; 32];
        let mut full = [0xff; 33];
        full[0] = 0x02;
        assert!(Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &full).is_ok());
        assert!(
            Descriptor::decode(b"single-key/v1", b"secp256k1-xonly/v1", &[1, 2], &xonly_ff).is_ok()
        );
    }
}
