use crate::Descriptor;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnumerationFailure {
    StorageUnavailable,
    CompletionUnknown,
    LimitExceeded,
    InvalidStoredDescriptor,
    WrongType,
    DuplicateIdentity,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnumerationResult {
    Complete,
    InvalidQuery,
    Failed(EnumerationFailure),
}

// Delivery and terminal accounting belong to the wallet coordinator (´recall:wdguide:owners´).
pub trait DescriptorVisitor: Sized {
    fn visit(&mut self, descriptor: &Descriptor);
    fn finished(self, result: EnumerationResult);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ´test:unit:enumeration-result-values´
    #[test]
    fn enumeration_result_values() {
        assert_eq!(EnumerationResult::Complete, EnumerationResult::Complete);
        assert_ne!(EnumerationResult::InvalidQuery, EnumerationResult::Complete);
        for failure in [
            EnumerationFailure::StorageUnavailable,
            EnumerationFailure::CompletionUnknown,
            EnumerationFailure::LimitExceeded,
            EnumerationFailure::InvalidStoredDescriptor,
            EnumerationFailure::WrongType,
            EnumerationFailure::DuplicateIdentity,
        ] {
            assert_ne!(
                EnumerationResult::Failed(failure),
                EnumerationResult::Complete
            );
        }
    }
}
