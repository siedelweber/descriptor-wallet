//! A private owning mapping; no byte export apart from AgreementResultLoan's complete digest view, and no signing operation, is admitted.
//! (´def:wdguide:memory-owner´)
//!
//! The operations route has one typed protection and credential pair:
//!
//! ```
//! use wallet_secret_memory::credential::{CredentialError, OperationsCredential, OperationsProtection, PasswordReceiver, VerifierReceiver};
//! fn construct() -> Result<OperationsCredential, CredentialError> {
//!     OperationsProtection::for_credential().map_err(CredentialError::Home)?.credential()
//! }
//! fn deliver(credential: &mut OperationsCredential, password: PasswordReceiver, verifier: VerifierReceiver) {
//!     let _ = credential.deliver_password(password);
//!     let _ = credential.deliver_verifier(verifier);
//! }
//! fn finish(credential: OperationsCredential) { let _ = credential.complete(); }
//! ```
//!
//! The generic mechanism and its former entry points are private:
//!
//! ```compile_fail,E0432
//! use wallet_secret_memory::Protection;
//! ```
//!
//! ```compile_fail,E0432
//! use wallet_secret_memory::Home;
//! ```
//!
//! ```compile_fail,E0432
//! use wallet_secret_memory::Staging;
//! ```
//!
//! ```compile_fail,E0432
//! use wallet_secret_memory::CompletionError;
//! ```
//!
//! ```compile_fail,E0599
//! use wallet_secret_memory::credential::OperationsProtection;
//! fn arbitrary() { let _ = OperationsProtection::establish(4096); }
//! ```
//!
//! ```compile_fail,E0599
//! use wallet_secret_memory::credential::OperationsProtection;
//! fn arbitrary(protection: &OperationsProtection) { let _ = protection.generate(32); }
//! ```
//!
//! ```compile_fail,E0599
//! use wallet_secret_memory::credential::OperationsProtection;
//! fn arbitrary(protection: &OperationsProtection) { let _ = protection.import(&mut [0_u8; 32]); }
//! ```
//!
//! ```compile_fail,E0423
//! use wallet_secret_memory::credential::OperationsProtection;
//! fn forge(protection: OperationsProtection) -> OperationsProtection { OperationsProtection(protection.0) }
//! ```
//!
//! Receiver types cannot be exchanged or converted to each other:
//!
//! ```compile_fail,E0308
//! use wallet_secret_memory::credential::{OperationsCredential, VerifierReceiver};
//! fn wrong(credential: &mut OperationsCredential, verifier: VerifierReceiver) { let _ = credential.deliver_password(verifier); }
//! ```
//!
//! ```compile_fail,E0308
//! use wallet_secret_memory::credential::{OperationsCredential, PasswordReceiver};
//! fn wrong(credential: &mut OperationsCredential, password: PasswordReceiver) { let _ = credential.deliver_verifier(password); }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_secret_memory::credential::{OperationsCredential, VerifierReceiver};
//! fn wrong(credential: &mut OperationsCredential, verifier: VerifierReceiver) { let _ = credential.deliver_password(verifier.into()); }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_secret_memory::credential::{OperationsCredential, PasswordReceiver};
//! fn wrong(credential: &mut OperationsCredential, password: PasswordReceiver) { let _ = credential.deliver_verifier(password.into()); }
//! ```
#![deny(unsafe_op_in_unsafe_fn)]

mod home;
pub use home::{Error, credential};
pub mod socket;
pub mod wallet_key;
