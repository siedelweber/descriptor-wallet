use wallet_custody::{
    CustodyAnswer, CustodyCause, CustodyOperation, CustodyPhase, GenerationSpec,
    RetirementDisposition,
};
use wallet_descriptor_types::{Descriptor, DescriptorType, KeyType, Program};

fn descriptor() -> Descriptor {
    let mut public = [0; 33];
    public[0] = 2;
    Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &public).unwrap()
}

/// ´test:integration:custody-public-values´
#[test]
fn custody_public_values() {
    let ty = DescriptorType::SingleKeyV1;
    for (key, program) in [
        (KeyType::FullV1, Program::EcdsaV1),
        (KeyType::XOnlyV1, Program::Bip340V1),
    ] {
        let spec = GenerationSpec::new(ty, key, program).unwrap();
        assert_eq!(spec.descriptor_type(), ty);
        assert_eq!(spec.key_type(), key);
        assert_eq!(spec.program(), program);
    }
    for (key, program) in [
        (KeyType::FullV1, Program::Bip340V1),
        (KeyType::XOnlyV1, Program::EcdsaV1),
    ] {
        assert_eq!(
            GenerationSpec::new(ty, key, program),
            Err(CustodyCause::Unsupported)
        );
    }
    let d = descriptor();
    let spec = GenerationSpec::new(ty, KeyType::FullV1, Program::EcdsaV1).unwrap();
    for operation in [
        CustodyOperation::Generate(spec),
        CustodyOperation::Restore(d),
        CustodyOperation::ResolveCreation(d),
        CustodyOperation::Retire(d),
        CustodyOperation::ResolveRetirement(d),
        CustodyOperation::RenewUse(d),
        CustodyOperation::Stop,
    ] {
        match operation {
            CustodyOperation::Generate(value) => assert_eq!(value, spec),
            CustodyOperation::Restore(value)
            | CustodyOperation::ResolveCreation(value)
            | CustodyOperation::Retire(value)
            | CustodyOperation::ResolveRetirement(value)
            | CustodyOperation::RenewUse(value) => assert_eq!(value, d),
            CustodyOperation::Stop => {}
        }
    }
    for phase in [
        CustodyPhase::Candidate,
        CustodyPhase::Creating,
        CustodyPhase::CreationUnknown,
        CustodyPhase::StoredNotLive,
        CustodyPhase::Live,
        CustodyPhase::Retiring,
        CustodyPhase::RetirementHeld,
        CustodyPhase::Retired,
        CustodyPhase::Burned,
    ] {
        match phase {
            CustodyPhase::Candidate
            | CustodyPhase::Creating
            | CustodyPhase::CreationUnknown
            | CustodyPhase::StoredNotLive
            | CustodyPhase::Live
            | CustodyPhase::Retiring
            | CustodyPhase::RetirementHeld
            | CustodyPhase::Retired
            | CustodyPhase::Burned => {}
        }
    }
    for disposition in [
        RetirementDisposition::EstablishedNotRetired,
        RetirementDisposition::NotSubmitted,
        RetirementDisposition::ConfirmedFailure,
    ] {
        match disposition {
            RetirementDisposition::EstablishedNotRetired
            | RetirementDisposition::NotSubmitted
            | RetirementDisposition::ConfirmedFailure => {}
        }
    }
    for cause in [
        CustodyCause::Unsupported,
        CustodyCause::InvalidScalar,
        CustodyCause::PublicMismatch,
        CustodyCause::InvalidStoredState,
        CustodyCause::Entropy,
        CustodyCause::Protection,
        CustodyCause::Allowance,
        CustodyCause::StaleOperation,
    ] {
        match cause {
            CustodyCause::Unsupported
            | CustodyCause::InvalidScalar
            | CustodyCause::PublicMismatch
            | CustodyCause::InvalidStoredState
            | CustodyCause::Entropy
            | CustodyCause::Protection
            | CustodyCause::Allowance
            | CustodyCause::StaleOperation => {}
        }
    }
    for answer in [
        CustodyAnswer::Ready(d),
        CustodyAnswer::NotLive,
        CustodyAnswer::Retired,
        CustodyAnswer::RetirementHeld(RetirementDisposition::ConfirmedFailure),
        CustodyAnswer::Stopped,
        CustodyAnswer::Refused(CustodyCause::Protection),
        CustodyAnswer::Unresolved(d, CustodyPhase::CreationUnknown),
        CustodyAnswer::CompletionUnconfirmed(CustodyCause::Protection),
    ] {
        match answer {
            CustodyAnswer::Ready(value) => assert_eq!(value, d),
            CustodyAnswer::NotLive | CustodyAnswer::Retired | CustodyAnswer::Stopped => {}
            CustodyAnswer::RetirementHeld(value) => {
                assert_eq!(value, RetirementDisposition::ConfirmedFailure)
            }
            CustodyAnswer::Refused(value) | CustodyAnswer::CompletionUnconfirmed(value) => {
                assert_eq!(value, CustodyCause::Protection)
            }
            CustodyAnswer::Unresolved(value, phase) => {
                assert_eq!(value, d);
                assert_eq!(phase, CustodyPhase::CreationUnknown);
            }
        }
    }
}
