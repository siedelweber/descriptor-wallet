use std::fmt;
use wallet_descriptor_types::EnumerationFailure;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CreateAnswer {
    NotSubmitted,
    Committed,
    ConfirmedFailure,
    Unknown,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ResolveCreationAnswer {
    SelectedPair,
    AbortedOrAbsent,
    StrayRow,
    Contradictory,
    Unresolved,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RestoreAnswer {
    SelectedPair,
    Missing,
    Retired,
    InvalidStoredState,
    Unresolved,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RetireAnswer {
    NotSubmitted,
    ConfirmedFailure,
    EstablishedRetired,
    EstablishedNotRetired,
    Unresolved,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ResolveRetirementAnswer {
    EstablishedRetired,
    EstablishedNotRetired,
    Unresolved,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RestPhase {
    BeforeSubmission,
    Transfer,
    TransactionEnd,
    Resolution,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RestCause {
    Unavailable,
    Refused,
    Allowance,
    InvalidPublicData,
    TransferIncomplete,
    ProtocolMismatch,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RestFailure {
    phase: RestPhase,
    cause: RestCause,
}

impl RestFailure {
    pub fn new(phase: RestPhase, cause: RestCause) -> Self {
        Self { phase, cause }
    }

    pub fn phase(&self) -> RestPhase {
        self.phase
    }

    pub fn cause(&self) -> RestCause {
        self.cause
    }
}

impl fmt::Display for RestFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let phase = match self.phase {
            RestPhase::BeforeSubmission => "BeforeSubmission",
            RestPhase::Transfer => "Transfer",
            RestPhase::TransactionEnd => "TransactionEnd",
            RestPhase::Resolution => "Resolution",
        };
        let cause = match self.cause {
            RestCause::Unavailable => "Unavailable",
            RestCause::Refused => "Refused",
            RestCause::Allowance => "Allowance",
            RestCause::InvalidPublicData => "InvalidPublicData",
            RestCause::TransferIncomplete => "TransferIncomplete",
            RestCause::ProtocolMismatch => "ProtocolMismatch",
        };
        write!(f, "{phase}/{cause}")
    }
}

impl std::error::Error for RestFailure {}

// The answer and optional diagnostic remain separate values (´schema:wdguide:rest-report´).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RestReport<A> {
    answer: A,
    failure: Option<RestFailure>,
}

impl<A> RestReport<A> {
    pub fn new(answer: A, failure: Option<RestFailure>) -> Self {
        Self { answer, failure }
    }

    pub fn answer(&self) -> &A {
        &self.answer
    }

    pub fn failure(&self) -> Option<RestFailure> {
        self.failure
    }

    pub fn into_parts(self) -> (A, Option<RestFailure>) {
        (self.answer, self.failure)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnumerationAnswer {
    Complete,
    Failed(EnumerationFailure),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RestAllowance {
    max_rows: u32,
    max_bytes: u64,
}

impl RestAllowance {
    pub fn new(max_rows: u32, max_bytes: u64) -> Self {
        Self {
            max_rows,
            max_bytes,
        }
    }

    pub fn max_rows(&self) -> u32 {
        self.max_rows
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CollectionLimits {
    max_rows: u32,
    max_public_field_bytes: u64,
}

impl CollectionLimits {
    pub fn new(max_rows: u32, max_public_field_bytes: u64) -> Self {
        Self {
            max_rows,
            max_public_field_bytes,
        }
    }

    pub fn max_rows(&self) -> u32 {
        self.max_rows
    }

    pub fn max_public_field_bytes(&self) -> u64 {
        self.max_public_field_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    /// ´test:unit:rest-reports-keep-outcome´
    #[test]
    fn rest_reports_keep_outcome() {
        let cause = RestFailure::new(RestPhase::TransactionEnd, RestCause::Unavailable);
        let unknown = RestReport::new(CreateAnswer::Unknown, Some(cause));
        let confirmed = RestReport::new(CreateAnswer::ConfirmedFailure, Some(cause));
        assert_eq!(unknown.answer(), &CreateAnswer::Unknown);
        assert_eq!(confirmed.answer(), &CreateAnswer::ConfirmedFailure);
        assert_eq!(unknown.failure(), Some(cause));
        assert_eq!(confirmed.failure(), Some(cause));
        assert_eq!(unknown.into_parts(), (CreateAnswer::Unknown, Some(cause)));
        assert_eq!(
            confirmed.into_parts(),
            (CreateAnswer::ConfirmedFailure, Some(cause))
        );
        let committed = RestReport::new(CreateAnswer::Committed, None);
        assert_eq!(committed.answer(), &CreateAnswer::Committed);
        assert_eq!(committed.failure(), None);
        assert_eq!(committed.into_parts(), (CreateAnswer::Committed, None));
        assert!(cause.source().is_none());

        let not_submitted_cause =
            RestFailure::new(RestPhase::BeforeSubmission, RestCause::Unavailable);
        let not_submitted = RestReport::new(RetireAnswer::NotSubmitted, Some(not_submitted_cause));
        assert_eq!(not_submitted.answer(), &RetireAnswer::NotSubmitted);
        assert_eq!(not_submitted.failure(), Some(not_submitted_cause));
        assert_ne!(not_submitted.answer(), &RetireAnswer::EstablishedNotRetired);
        assert_ne!(not_submitted.answer(), &RetireAnswer::Unresolved);
        assert_eq!(
            not_submitted.into_parts(),
            (RetireAnswer::NotSubmitted, Some(not_submitted_cause))
        );

        let confirmed_cause = RestFailure::new(RestPhase::TransactionEnd, RestCause::Refused);
        let confirmed = RestReport::new(RetireAnswer::ConfirmedFailure, Some(confirmed_cause));
        assert_eq!(confirmed.answer(), &RetireAnswer::ConfirmedFailure);
        assert_eq!(confirmed.failure(), Some(confirmed_cause));
        assert_ne!(confirmed.answer(), &RetireAnswer::EstablishedNotRetired);
        assert_ne!(confirmed.answer(), &RetireAnswer::Unresolved);
        assert_eq!(
            confirmed.into_parts(),
            (RetireAnswer::ConfirmedFailure, Some(confirmed_cause))
        );

        let phases = [
            (RestPhase::BeforeSubmission, "BeforeSubmission"),
            (RestPhase::Transfer, "Transfer"),
            (RestPhase::TransactionEnd, "TransactionEnd"),
            (RestPhase::Resolution, "Resolution"),
        ];
        let causes = [
            (RestCause::Unavailable, "Unavailable"),
            (RestCause::Refused, "Refused"),
            (RestCause::Allowance, "Allowance"),
            (RestCause::InvalidPublicData, "InvalidPublicData"),
            (RestCause::TransferIncomplete, "TransferIncomplete"),
            (RestCause::ProtocolMismatch, "ProtocolMismatch"),
        ];
        for (phase, phase_name) in phases {
            for (cause, cause_name) in causes {
                let failure = RestFailure::new(phase, cause);
                assert_eq!(failure.phase(), phase);
                assert_eq!(failure.cause(), cause);
                assert_eq!(failure.to_string(), format!("{phase_name}/{cause_name}"));
                assert!(failure.source().is_none());
            }
        }
    }
}
