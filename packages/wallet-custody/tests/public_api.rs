use std::{cell::Cell, rc::Rc};
use wallet_custody::{
    CustodyAnswer, CustodyCause, CustodyCompletion, CustodyOperation, CustodyPhase, CustodyRequest,
    FrozenCustodyRequest, GenerationSpec, RetirementDisposition,
};
use wallet_descriptor_types::{Descriptor, DescriptorType, KeyType, Program};
use wallet_rest_types::RestAllowance;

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

struct GenerationAuth(u8, Rc<Cell<u32>>);
struct RetirementAuth(u8, Rc<Cell<u32>>);
struct RenewAuth(u8, Rc<Cell<u32>>);
impl Drop for GenerationAuth {
    fn drop(&mut self) {
        self.1.set(self.1.get() + 1);
    }
}
impl Drop for RetirementAuth {
    fn drop(&mut self) {
        self.1.set(self.1.get() + 1);
    }
}
impl Drop for RenewAuth {
    fn drop(&mut self) {
        self.1.set(self.1.get() + 1);
    }
}

type Frozen = FrozenCustodyRequest<u8, GenerationAuth, RetirementAuth, RenewAuth>;
struct ExternalRequest(Frozen);
impl CustodyRequest for ExternalRequest {
    type Selection = u8;
    type GenerationAuthorization = GenerationAuth;
    type RetirementAuthorization = RetirementAuth;
    type RenewUseAuthorization = RenewAuth;

    fn freeze(self) -> Frozen {
        self.0
    }
}
struct ExternalCompletion(Rc<Cell<Option<CustodyAnswer>>>);
impl CustodyCompletion for ExternalCompletion {
    fn completed(self, answer: CustodyAnswer) {
        self.0.set(Some(answer));
    }
}

/// ´test:integration:custody-request-contract´
#[test]
fn custody_request_contract() {
    let d = descriptor();
    let spec = GenerationSpec::new(
        DescriptorType::SingleKeyV1,
        KeyType::FullV1,
        Program::EcdsaV1,
    )
    .unwrap();
    let drops = Rc::new(Cell::new(0));
    let requests = [
        Frozen::Generate {
            spec,
            selection: 7,
            authorization: GenerationAuth(11, Rc::clone(&drops)),
            allowance: RestAllowance::new(1, 10),
        },
        Frozen::Restore {
            descriptor: d,
            allowance: RestAllowance::new(2, 20),
        },
        Frozen::ResolveCreation {
            descriptor: d,
            selection: 7,
            allowance: RestAllowance::new(3, 30),
        },
        Frozen::Retire {
            descriptor: d,
            authorization: RetirementAuth(12, Rc::clone(&drops)),
            allowance: RestAllowance::new(4, 40),
        },
        Frozen::ResolveRetirement {
            descriptor: d,
            allowance: RestAllowance::new(5, 50),
        },
        Frozen::RenewUse {
            descriptor: d,
            authorization: RenewAuth(13, Rc::clone(&drops)),
            allowance: RestAllowance::new(6, 60),
        },
        Frozen::Stop {
            allowance: RestAllowance::new(7, 70),
        },
    ];
    for (index, request) in requests.into_iter().enumerate() {
        let frozen = ExternalRequest(request).freeze();
        let allowance = match frozen {
            Frozen::Generate {
                spec: actual,
                selection,
                authorization,
                allowance,
            } => {
                assert_eq!(actual, spec);
                assert_eq!(selection, 7);
                assert_eq!(authorization.0, 11);
                allowance
            }
            Frozen::Restore {
                descriptor,
                allowance,
            } => {
                assert_eq!(descriptor, d);
                allowance
            }
            Frozen::ResolveCreation {
                descriptor,
                selection,
                allowance,
            } => {
                assert_eq!(descriptor, d);
                assert_eq!(selection, 7);
                allowance
            }
            Frozen::Retire {
                descriptor,
                authorization,
                allowance,
            } => {
                assert_eq!(descriptor, d);
                assert_eq!(authorization.0, 12);
                allowance
            }
            Frozen::ResolveRetirement {
                descriptor,
                allowance,
            } => {
                assert_eq!(descriptor, d);
                allowance
            }
            Frozen::RenewUse {
                descriptor,
                authorization,
                allowance,
            } => {
                assert_eq!(descriptor, d);
                assert_eq!(authorization.0, 13);
                allowance
            }
            Frozen::Stop { allowance } => allowance,
        };
        let n = u32::try_from(index + 1).unwrap();
        assert_eq!(allowance, RestAllowance::new(n, u64::from(n) * 10));
    }
    assert_eq!(drops.get(), 3);
    let answer = Rc::new(Cell::new(None));
    ExternalCompletion(Rc::clone(&answer)).completed(CustodyAnswer::Stopped);
    assert_eq!(answer.get(), Some(CustodyAnswer::Stopped));
}
