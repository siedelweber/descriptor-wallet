//! Closed scalar ownership for wallet custody.
//! (´conv:wdguide:memory-key-types´)
//!
//! The scalar owners admit only closed construction and borrowed loans:
//!
//! ```compile_fail,E0599
//! use wallet_secret_memory::wallet_key::KeyProtection;
//! fn forge() { let _ = KeyProtection::new(); }
//! ```
//!
//! ```compile_fail,E0616
//! use wallet_secret_memory::wallet_key::KeyProtection;
//! fn inspect(value: &KeyProtection) { let _ = &value.home; }
//! ```
//!
//! ```compile_fail,E0423
//! use wallet_secret_memory::wallet_key::FullScalar;
//! fn forge() -> FullScalar { FullScalar(todo!()) }
//! ```
//!
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::ScalarIn;
//! fn forge<'a>() -> ScalarIn<'a> { ScalarIn { pointer: std::ptr::null(), marker: std::marker::PhantomData } }
//! ```
//!
//! ```compile_fail,E0382
//! use wallet_secret_memory::wallet_key::FullScalar;
//! fn copy(value: FullScalar) { let first = value; let second = value; drop((first, second)); }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::FullScalar;
//! fn clone(value: &FullScalar) { let _ = <FullScalar as Clone>::clone(value); }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::FullScalar;
//! fn transfer(value: FullScalar) { std::thread::spawn(move || drop(value)); }
//! ```
//!
//! ```compile_fail,E0599
//! use wallet_secret_memory::wallet_key::FullScalar;
//! fn bytes(value: &FullScalar) { let _ = value.bytes(); }
//! ```
//!
//! ```compile_fail,E0599
//! use wallet_secret_memory::wallet_key::FullScalar;
//! fn pointer(value: &FullScalar) { let _ = value.as_ptr(); }
//! ```
//!
//! ```compile_fail,E0599
//! use wallet_secret_memory::wallet_key::FullScalar;
//! fn callback(value: &FullScalar) { let _ = value.with_bytes(|_| ()); }
//! ```
//!
//! ```compile_fail,E0499
//! use wallet_secret_memory::wallet_key::FullScalar;
//! fn overlap(value: &mut FullScalar) { let one = value.outbound(); let two = value.outbound(); drop((one, two)); }
//! ```

use crate::Error;
use crate::home::{Home, Protection, WalletFailure};
use std::ffi::{c_int, c_uchar};
use std::marker::PhantomData;
use std::rc::Rc;

// Element shapes are declarations only; their fields never allocate native storage.
// (´conv:wdguide:memory-key-types´)
#[repr(C)]
#[expect(dead_code, reason = "native context operation is held")]
struct Context(c_int);

#[repr(C)]
#[expect(dead_code, reason = "native keypair operation is held")]
struct Keypair([c_uchar; 96]);

/// Verification of protection established earlier by the hosting process.
/// (´spec:wdguide:memory-key-protection´)
pub struct KeyProtection {
    home: Protection,
    non_thread_safe: PhantomData<Rc<()>>,
}

impl KeyProtection {
    /// Verify the existing process protection and exact declared budget.
    /// # Errors
    /// Refuses an absent or different budget or failed process protection.
    pub fn verify(budget: usize) -> Result<Self, Error> {
        Ok(Self {
            home: Protection::verify_wallet(budget)?,
            non_thread_safe: PhantomData,
        })
    }
}

/// Confirmation of one release operation.
/// (´def:wdguide:memory-key-completion´)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    Confirmed,
    Unconfirmed,
}

/// Accounted ending of an owned mapping.
/// (´def:wdguide:memory-key-completion´)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completion {
    NoResources,
    OwnershipRefused,
    Erased { unlock: Release, unmap: Release },
}

/// Exact identity of two complete scalars of the same role.
/// (´alg:wdguide:memory-key-compare´)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalarComparison {
    Equal,
    Different,
}

/// A refused acquisition retaining every mapping it acquired.
/// (´sig:wdguide:memory-key-acquire´)
pub struct AcquisitionFailure(WalletFailure);

impl AcquisitionFailure {
    pub fn cause(&self) -> Error {
        self.0.cause
    }

    pub fn complete(self) -> Completion {
        self.0
            .home
            .map_or(Completion::NoResources, Home::wallet_complete)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScalarState {
    Fresh,
    Restoration,
}

struct ScalarOwner {
    home: Home,
    state: ScalarState,
    received: usize,
    lent: bool,
    non_thread_safe: PhantomData<Rc<()>>,
}

impl ScalarOwner {
    fn generate_with(
        protection: &KeyProtection,
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Self, AcquisitionFailure> {
        let mut home = protection
            .home
            .acquire_wallet()
            .map_err(AcquisitionFailure)?;
        if let Err(cause) = home.scalar_mut().and_then(fill) {
            return Err(AcquisitionFailure(WalletFailure::new(cause, Some(home))));
        }
        Ok(Self {
            home,
            state: ScalarState::Fresh,
            received: 32,
            lent: false,
            non_thread_safe: PhantomData,
        })
    }

    fn generate(protection: &KeyProtection) -> Result<Self, AcquisitionFailure> {
        Self::generate_with(protection, |bytes| {
            getrandom::fill(bytes).map_err(|_| Error::Entropy)
        })
    }

    fn restoration_destination(protection: &KeyProtection) -> Result<Self, AcquisitionFailure> {
        Ok(Self {
            home: protection
                .home
                .acquire_wallet()
                .map_err(AcquisitionFailure)?,
            state: ScalarState::Restoration,
            received: 0,
            lent: false,
            non_thread_safe: PhantomData,
        })
    }

    fn outbound(&mut self) -> Result<ScalarOutbound<'_>, Error> {
        if self.state != ScalarState::Fresh || self.lent {
            return Err(Error::Size);
        }
        self.home.scalar_mut()?;
        self.lent = true;
        Ok(ScalarOutbound { _owner: self })
    }

    fn inbound(&mut self) -> Result<ScalarInbound<'_>, Error> {
        if self.state != ScalarState::Restoration || self.lent {
            return Err(Error::Size);
        }
        self.home.scalar_mut()?;
        self.lent = true;
        Ok(ScalarInbound { _owner: self })
    }
}

/// A complete, immutable scalar operand whose address is never exposed.
/// (´schema:wdguide:memory-key-operands´)
#[repr(transparent)]
pub struct ScalarIn<'a> {
    pointer: *const c_uchar,
    marker: PhantomData<(&'a [u8; 32], Rc<()>)>,
}

/// The single-use outbound loan of a fresh candidate.
/// (´sig:wdguide:memory-key-scalars´)
pub struct ScalarOutbound<'a> {
    _owner: &'a mut ScalarOwner,
}

/// The owner-retained inbound loan of a restoration destination.
/// (´sig:wdguide:memory-key-scalars´)
pub struct ScalarInbound<'a> {
    _owner: &'a mut ScalarOwner,
}

/// A full scalar acquired for wallet custody.
/// (´conv:wdguide:memory-key-types´)
pub struct FullScalar(ScalarOwner);

/// An x-only scalar acquired for wallet custody.
/// (´conv:wdguide:memory-key-types´)
pub struct XOnlyScalar(ScalarOwner);

macro_rules! scalar_role {
    ($name:ident) => {
        impl $name {
            /// Acquire exactly 32 random bytes directly into protected memory.
            /// # Errors
            /// Returns an owned failure when acquisition or entropy refuses.
            pub fn generate(protection: &KeyProtection) -> Result<Self, AcquisitionFailure> {
                ScalarOwner::generate(protection).map(Self)
            }

            /// Acquire an initially unfilled protected destination.
            /// # Errors
            /// Returns an owned failure when acquisition refuses.
            pub fn restoration_destination(
                protection: &KeyProtection,
            ) -> Result<Self, AcquisitionFailure> {
                ScalarOwner::restoration_destination(protection).map(Self)
            }

            /// Account for erasure and release of the mapping.
            pub fn complete(self) -> Completion {
                self.0.home.wallet_complete()
            }

            /// Lend only a complete scalar's const operand address.
            /// # Errors
            /// Refuses incomplete fields or an invalid mapping owner.
            pub fn scalar_in(&self) -> Result<ScalarIn<'_>, Error> {
                let region = self.0.home.scalar_region(self.0.received == 32)?;
                Ok(ScalarIn {
                    pointer: region.as_ptr(),
                    marker: PhantomData,
                })
            }

            /// Lend a fresh candidate for one outbound transfer.
            /// # Errors
            /// Refuses a previously lent or restoration scalar.
            pub fn outbound(&mut self) -> Result<ScalarOutbound<'_>, Error> {
                self.0.outbound()
            }

            /// Lend an unfilled destination for one inbound transfer.
            /// # Errors
            /// Refuses a generated or previously lent scalar.
            pub fn inbound(&mut self) -> Result<ScalarInbound<'_>, Error> {
                self.0.inbound()
            }

            /// Compare all 32 bytes of two complete same-role scalars.
            /// # Errors
            /// Refuses incomplete fields or an invalid mapping owner.
            pub fn scalar_equal(&self, other: &Self) -> Result<ScalarComparison, Error> {
                let left = self.0.home.scalar_region(self.0.received == 32)?;
                let right = other.0.home.scalar_region(other.0.received == 32)?;
                let difference = left
                    .iter()
                    .zip(right)
                    .fold(0_u8, |acc, (a, b)| acc | (a ^ b));
                Ok(if difference == 0 {
                    ScalarComparison::Equal
                } else {
                    ScalarComparison::Different
                })
            }
        }
    };
}

scalar_role!(FullScalar);
scalar_role!(XOnlyScalar);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::home::{
        establish_wallet_test, wallet_fault_test, wallet_reserved_test, wallet_unmap_attempts_test,
    };

    fn protection() -> KeyProtection {
        establish_wallet_test(65_536).unwrap();
        KeyProtection::verify(65_536).unwrap()
    }

    fn full(protection: &KeyProtection) -> FullScalar {
        FullScalar::generate(protection)
            .unwrap_or_else(|failure| panic!("scalar acquisition: {:?}", failure.cause()))
    }

    fn filled(protection: &KeyProtection, bytes: [u8; 32]) -> FullScalar {
        let mut scalar = FullScalar::restoration_destination(protection)
            .unwrap_or_else(|failure| panic!("destination: {:?}", failure.cause()));
        scalar.0.home.scalar_mut().unwrap().copy_from_slice(&bytes);
        scalar.0.received = 32;
        scalar
    }

    fn filled_xonly(protection: &KeyProtection, bytes: [u8; 32]) -> XOnlyScalar {
        let mut scalar = XOnlyScalar::restoration_destination(protection)
            .unwrap_or_else(|failure| panic!("destination: {:?}", failure.cause()));
        scalar.0.home.scalar_mut().unwrap().copy_from_slice(&bytes);
        scalar.0.received = 32;
        scalar
    }

    /// Actual mapping, retained failure and comparison controls run in isolated processes.
    /// (´verif:wdguide:memory-key-surface´)
    /// ´test:unit:wallet-key-cases´
    #[test]
    fn wallet_key_cases() {
        const CASES: &[&str] = &[
            "preallocation",
            "noresources",
            "budget-mismatch",
            "partial-entropy",
            "advice",
            "complete",
            "ownership",
            "readonly-ownership",
            "unlock",
            "unmap",
            "both",
            "partial-inbound",
            "outbound-once",
            "comparison",
        ];
        if let Ok(case) = std::env::var("WALLET_KEY_CASE") {
            run_case(&case);
            return;
        }
        for case in CASES {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "wallet_key::tests::wallet_key_cases",
                    "--nocapture",
                ])
                .env("WALLET_KEY_CASE", case)
                .output()
                .unwrap();
            assert!(result.status.success(), "{case}: {result:?}");
        }
    }

    fn run_case(case: &str) {
        if case == "preallocation" {
            assert!(matches!(KeyProtection::verify(65_536), Err(Error::Budget)));
            return;
        }
        let protection = protection();
        let before = wallet_reserved_test();
        match case {
            "budget-mismatch" => {
                assert!(matches!(KeyProtection::verify(8192), Err(Error::Budget)));
                assert_eq!(wallet_reserved_test(), before);
            }
            "noresources" => {
                let mut owners = Vec::new();
                for _ in 0..16 {
                    owners.push(full(&protection));
                }
                let failure = FullScalar::generate(&protection).err().unwrap();
                assert_eq!(failure.cause(), Error::Budget);
                assert!(failure.0.home.is_none());
                assert_eq!(failure.complete(), Completion::NoResources);
                for owner in owners {
                    assert_eq!(owner.complete().unmap(), Release::Confirmed);
                }
                assert_eq!(wallet_reserved_test(), before);
            }
            "partial-entropy" => {
                let failure = ScalarOwner::generate_with(&protection, |bytes| {
                    bytes[..7].fill(0x5a);
                    Err(Error::Entropy)
                })
                .err()
                .unwrap();
                assert_eq!(failure.cause(), Error::Entropy);
                assert!(failure.0.home.is_some());
                assert!(wallet_reserved_test() > before);
                assert_eq!(
                    failure.complete(),
                    Completion::Erased {
                        unlock: Release::Confirmed,
                        unmap: Release::Confirmed
                    }
                );
                assert_eq!(wallet_reserved_test(), before);
            }
            "advice" => {
                wallet_fault_test("advice");
                let failure = FullScalar::generate(&protection).err().unwrap();
                assert_eq!(failure.cause(), Error::Advice);
                assert!(wallet_reserved_test() > before);
                assert_eq!(
                    failure.complete(),
                    Completion::Erased {
                        unlock: Release::Confirmed,
                        unmap: Release::Confirmed
                    }
                );
                assert_eq!(wallet_reserved_test(), before);
            }
            "complete" => {
                assert_eq!(
                    full(&protection).complete(),
                    Completion::Erased {
                        unlock: Release::Confirmed,
                        unmap: Release::Confirmed
                    }
                );
                assert_eq!(wallet_reserved_test(), before);
            }
            "ownership" | "unlock" | "unmap" | "both" => {
                let scalar = full(&protection);
                wallet_fault_test(case);
                let answer = scalar.complete();
                let expected = match case {
                    "ownership" => Completion::OwnershipRefused,
                    "unlock" => Completion::Erased {
                        unlock: Release::Unconfirmed,
                        unmap: Release::Confirmed,
                    },
                    "unmap" => Completion::Erased {
                        unlock: Release::Confirmed,
                        unmap: Release::Unconfirmed,
                    },
                    _ => Completion::Erased {
                        unlock: Release::Unconfirmed,
                        unmap: Release::Unconfirmed,
                    },
                };
                assert_eq!(answer, expected);
                assert_eq!(wallet_reserved_test() > before, case != "unlock");
                assert_eq!(
                    wallet_unmap_attempts_test(),
                    usize::from(case != "ownership")
                );
            }
            "readonly-ownership" => {
                let scalar = full(&protection);
                wallet_fault_test("ownership");
                assert!(matches!(scalar.scalar_in(), Err(Error::Process)));
                assert_eq!(scalar.complete(), Completion::OwnershipRefused);
                assert!(wallet_reserved_test() > before);
            }
            "partial-inbound" => {
                let mut scalar = FullScalar::restoration_destination(&protection)
                    .unwrap_or_else(|failure| panic!("destination: {:?}", failure.cause()));
                {
                    let loan = scalar.inbound().unwrap();
                    loan._owner.home.scalar_mut().unwrap()[..7].fill(0x5a);
                    loan._owner.received = 7;
                }
                assert!(matches!(scalar.scalar_in(), Err(Error::Size)));
                assert!(matches!(scalar.inbound(), Err(Error::Size)));
                scalar.0.home.scalar_mut().unwrap()[7..].fill(0x5a);
                scalar.0.received = 32;
                assert!(scalar.scalar_in().is_ok());
                assert!(matches!(scalar.outbound(), Err(Error::Size)));
                assert_eq!(
                    scalar.complete(),
                    Completion::Erased {
                        unlock: Release::Confirmed,
                        unmap: Release::Confirmed
                    }
                );
            }
            "outbound-once" => {
                let mut scalar = full(&protection);
                {
                    let _loan = scalar.outbound().unwrap();
                }
                assert!(matches!(scalar.outbound(), Err(Error::Size)));
                assert!(scalar.scalar_in().is_ok());
                assert_eq!(scalar.complete().unmap(), Release::Confirmed);
            }
            "comparison" => {
                let same = [0x5a; 32];
                let left = filled(&protection, same);
                let right = filled(&protection, same);
                assert_eq!(left.scalar_equal(&right), Ok(ScalarComparison::Equal));
                let mut first = same;
                first[0] ^= 1;
                let first = filled(&protection, first);
                assert_eq!(left.scalar_equal(&first), Ok(ScalarComparison::Different));
                let mut last = same;
                last[31] ^= 1;
                let last = filled(&protection, last);
                assert_eq!(left.scalar_equal(&last), Ok(ScalarComparison::Different));
                let xleft = filled_xonly(&protection, same);
                let xright = filled_xonly(&protection, same);
                assert_eq!(xleft.scalar_equal(&xright), Ok(ScalarComparison::Equal));
                let mut xlast = same;
                xlast[31] ^= 1;
                let xlast = filled_xonly(&protection, xlast);
                assert_eq!(xleft.scalar_equal(&xlast), Ok(ScalarComparison::Different));
                assert_eq!(left.complete().unmap(), Release::Confirmed);
                assert_eq!(right.complete().unmap(), Release::Confirmed);
                assert_eq!(first.complete().unmap(), Release::Confirmed);
                assert_eq!(last.complete().unmap(), Release::Confirmed);
                assert_eq!(xleft.complete().unmap(), Release::Confirmed);
                assert_eq!(xright.complete().unmap(), Release::Confirmed);
                assert_eq!(xlast.complete().unmap(), Release::Confirmed);
                assert_eq!(wallet_reserved_test(), before);
            }
            _ => panic!("unknown case"),
        }
    }

    trait UnmapAnswer {
        fn unmap(self) -> Release;
    }

    impl UnmapAnswer for Completion {
        fn unmap(self) -> Release {
            match self {
                Completion::Erased { unmap, .. } => unmap,
                _ => Release::Unconfirmed,
            }
        }
    }
}
