//! Public signing values and private, secret-free coordination (´guide:wdguide:signing´).

mod admission;
mod completion;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "The closed signing executor is not implemented")
)]
mod control;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "The closed signing executor is not implemented")
)]
mod coordinator;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "The closed signing executor is not implemented")
)]
mod guard;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "The closed signing executor is not implemented")
)]
mod permit;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "The closed signing executor is not implemented")
)]
mod request;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "The closed signing executor is not implemented")
)]
mod startup;
mod values;

pub use admission::{AdmissionCompletion, AdmissionRequest, AdmissionSource};
pub use completion::{RetirementReport, SigningCompletion};
pub use control::{Rejected, RetireHandle};
pub use permit::SigningPermit;
pub use request::{Operand, SigningRequest};
pub use startup::{ConsumerClose, InitializationFailure, WalletLifecycle};
pub use values::{
    Admission, AdmissionRefusal, IngressRefusal, OpenStatus, Retirement, RetirementControl,
    Signature, SigningCause, SigningRefusal, StartupCause, WalletLimits,
};
