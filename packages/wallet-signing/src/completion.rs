use crate::{Retirement, Signature, SigningCause, SigningRefusal};

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RetirementReport {
    retirement: Retirement,
    cause: Option<SigningCause>,
}

impl RetirementReport {
    pub fn new(retirement: Retirement, cause: Option<SigningCause>) -> Self {
        Self { retirement, cause }
    }
    pub fn retirement(&self) -> Retirement {
        self.retirement
    }
    pub fn cause(&self) -> Option<SigningCause> {
        self.cause
    }
}

pub trait SigningCompletion: Sized {
    fn signed(self, signature: Signature);
    fn refused(self, why: SigningRefusal);
    fn unavailable(self);
    fn retired(self, report: RetirementReport);
}
