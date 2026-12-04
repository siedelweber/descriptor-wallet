use crate::{SigningPermit, SigningRefusal};
use wallet_descriptor_types::Descriptor;

#[derive(Copy, Clone, PartialEq, Eq)]
enum OperandState {
    Empty,
    Written,
    Rejected,
}

pub struct Operand {
    bytes: [u8; 32],
    state: OperandState,
}

impl Operand {
    pub(crate) fn new() -> Self {
        Self {
            bytes: [0; 32],
            state: OperandState::Empty,
        }
    }

    pub fn write(&mut self, bytes: &[u8]) {
        if self.state != OperandState::Empty || bytes.len() != 32 {
            self.state = OperandState::Rejected;
        } else {
            self.bytes.copy_from_slice(bytes);
            self.state = OperandState::Written;
        }
    }

    pub(crate) fn freeze(self) -> Result<[u8; 32], SigningRefusal> {
        if self.state == OperandState::Written {
            Ok(self.bytes)
        } else {
            Err(SigningRefusal::MessageShapeMismatch)
        }
    }
}

pub trait SigningRequest {
    fn descriptor(&self) -> &Descriptor;
    fn permit(&self) -> &SigningPermit;
    fn write_operand(&self, out: &mut Operand);
}
