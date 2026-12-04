#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Signature {
    Ecdsa([u8; 64]),
    Bip340([u8; 64]),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SigningRefusal {
    UnknownDescriptor,
    RetiredDescriptor,
    ProgramNotAdmitted,
    MessageShapeMismatch,
    SigningHeld,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SigningCause {
    InvalidPermit,
    StaleReference,
    CounterExhausted,
    CustodyStateUnknown,
    Protection,
    Entropy,
    Primitive,
    ObservationBoundary,
    CompletionUnconfirmed,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Retirement {
    Settled(Signature),
    RefusedWithoutSignature,
    QuiescentOutcomeUnknown,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Admission {
    Admitted,
    Held,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum AdmissionRefusal {
    InvalidDescriptor,
    Held,
    Busy,
    Allowance,
    CounterExhausted,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RetirementControl {
    Requested,
    AlreadyRequested,
    TooLateToRequestRetirement,
    Reentry,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum IngressRefusal {
    InvalidPermit,
    Busy,
    Allowance,
    OwnerStopped,
    Reentry,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct WalletLimits {
    pub live_key_slots: u32,
    pub candidate_slots: u32,
    pub signing_request_slots: u32,
    pub durable_operation_slots: u32,
    pub queued_envelopes: u32,
    pub enumeration_rows: u32,
    pub retained_public_bytes: u64,
    pub protected_mapping_bytes: u64,
    pub selection_bytes: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum OpenStatus {
    Ready,
    Configuration,
    Allowance,
    Protection,
    Integration,
    CleanupUnconfirmed { cause: StartupCause },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum StartupCause {
    Configuration,
    Allowance,
    Protection,
    Integration,
}
