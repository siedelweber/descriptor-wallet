//! Closed operations credential roles. (´sig:wdguide:memory-credential´)

pub use super::delivery::{
    AcquisitionError, DeliveryError, DeliveryFailure, PasswordReceiver, VerifierReceiver,
    acquire_receivers,
};
pub use super::{CredentialError, OperationsCredential, OperationsProtection};
