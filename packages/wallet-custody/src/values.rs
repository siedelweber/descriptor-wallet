use wallet_descriptor_types::{Descriptor, DescriptorType, KeyType, Program};

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct GenerationSpec {
    descriptor_type: DescriptorType,
    key_type: KeyType,
    program: Program,
}

impl GenerationSpec {
    pub fn new(
        descriptor_type: DescriptorType,
        key_type: KeyType,
        program: Program,
    ) -> Result<Self, CustodyCause> {
        // Only the two admitted expressions can request generation (´def:wdguide:custody-generation´).
        if !matches!(
            (descriptor_type, key_type, program),
            (
                DescriptorType::SingleKeyV1,
                KeyType::FullV1,
                Program::EcdsaV1
            ) | (
                DescriptorType::SingleKeyV1,
                KeyType::XOnlyV1,
                Program::Bip340V1
            )
        ) {
            return Err(CustodyCause::Unsupported);
        }
        Ok(Self {
            descriptor_type,
            key_type,
            program,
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
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CustodyOperation {
    Generate(GenerationSpec),
    Restore(Descriptor),
    ResolveCreation(Descriptor),
    Retire(Descriptor),
    ResolveRetirement(Descriptor),
    RenewUse(Descriptor),
    Stop,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CustodyPhase {
    Candidate,
    Creating,
    CreationUnknown,
    StoredNotLive,
    Live,
    Retiring,
    RetirementHeld,
    Retired,
    Burned,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RetirementDisposition {
    EstablishedNotRetired,
    NotSubmitted,
    ConfirmedFailure,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CustodyCause {
    Unsupported,
    InvalidScalar,
    PublicMismatch,
    InvalidStoredState,
    Entropy,
    Protection,
    Allowance,
    StaleOperation,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CustodyAnswer {
    Ready(Descriptor),
    NotLive,
    Retired,
    RetirementHeld(RetirementDisposition),
    Stopped,
    Refused(CustodyCause),
    Unresolved(Descriptor, CustodyPhase),
    CompletionUnconfirmed(CustodyCause),
}
