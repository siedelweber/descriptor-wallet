use wallet_descriptor_types::Descriptor;
use wallet_rest_types::RestAllowance;

use crate::{CustodyAnswer, CustodyOperation, GenerationSpec};

pub trait CustodyRequest: Sized {
    type Selection: Copy + Send + 'static;
    type GenerationAuthorization;
    type RetirementAuthorization;
    type RenewUseAuthorization;

    fn freeze(
        self,
    ) -> FrozenCustodyRequest<
        Self::Selection,
        Self::GenerationAuthorization,
        Self::RetirementAuthorization,
        Self::RenewUseAuthorization,
    >;
}

pub trait CustodyCompletion: Sized {
    fn completed(self, answer: CustodyAnswer);
}

pub enum FrozenCustodyRequest<S: Copy + Send + 'static, G, R, U> {
    Generate {
        spec: GenerationSpec,
        selection: S,
        authorization: G,
        allowance: RestAllowance,
    },
    Restore {
        descriptor: Descriptor,
        allowance: RestAllowance,
    },
    ResolveCreation {
        descriptor: Descriptor,
        selection: S,
        allowance: RestAllowance,
    },
    Retire {
        descriptor: Descriptor,
        authorization: R,
        allowance: RestAllowance,
    },
    ResolveRetirement {
        descriptor: Descriptor,
        allowance: RestAllowance,
    },
    RenewUse {
        descriptor: Descriptor,
        authorization: U,
        allowance: RestAllowance,
    },
    Stop {
        allowance: RestAllowance,
    },
}

// Frozen values select the existing transition vocabulary without interpreting authorization (´gate:wdguide:custody-connection-control´).
pub(crate) fn operation<S: Copy + Send + 'static, G, R, U>(
    request: &FrozenCustodyRequest<S, G, R, U>,
) -> CustodyOperation {
    match request {
        FrozenCustodyRequest::Generate { spec, .. } => CustodyOperation::Generate(*spec),
        FrozenCustodyRequest::Restore { descriptor, .. } => CustodyOperation::Restore(*descriptor),
        FrozenCustodyRequest::ResolveCreation { descriptor, .. } => {
            CustodyOperation::ResolveCreation(*descriptor)
        }
        FrozenCustodyRequest::Retire { descriptor, .. } => CustodyOperation::Retire(*descriptor),
        FrozenCustodyRequest::ResolveRetirement { descriptor, .. } => {
            CustodyOperation::ResolveRetirement(*descriptor)
        }
        FrozenCustodyRequest::RenewUse { descriptor, .. } => {
            CustodyOperation::RenewUse(*descriptor)
        }
        FrozenCustodyRequest::Stop { .. } => CustodyOperation::Stop,
    }
}
