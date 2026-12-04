//! Public custody control values and private transitions (´guide:wdguide:custody´).

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "The closed custody executor is not implemented")
)]
mod request;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "The closed custody executor is not implemented")
)]
mod transitions;
mod values;

pub use request::{CustodyCompletion, CustodyRequest, FrozenCustodyRequest};
pub use values::{
    CustodyAnswer, CustodyCause, CustodyOperation, CustodyPhase, GenerationSpec,
    RetirementDisposition,
};
