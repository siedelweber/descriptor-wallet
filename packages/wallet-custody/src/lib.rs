//! Public custody control values and private transitions (´guide:wdguide:custody´).
//!
//! The sealed carriers expose neither construction nor a byte view
//! (´verif:wdguide:custody-carrier-construction´).
//!
//! ```compile_fail,E0451
//! use wallet_custody::SealedRow;
//! fn forge() -> SealedRow<'static> {
//!     SealedRow { lease: panic!(), _descriptor: panic!(), _reference: panic!() }
//! }
//! ```
//!
//! ```compile_fail,E0451
//! use wallet_custody::ProtectedSink;
//! fn forge() -> ProtectedSink<'static> {
//!     ProtectedSink { lease: panic!(), _descriptor: panic!(), _reference: panic!() }
//! }
//! ```
//!
//! ```compile_fail,E0599
//! use wallet_custody::SealedRow;
//! fn bytes(row: &SealedRow<'_>) { let _ = row.bytes(); }
//! ```
//!
//! ```compile_fail,E0599
//! use wallet_custody::ProtectedSink;
//! fn bytes(sink: &ProtectedSink<'_>) { let _ = sink.bytes(); }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_custody::SealedRow;
//! fn copy<T: Copy>() {}
//! fn absent() { copy::<SealedRow<'static>>(); }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_custody::ProtectedSink;
//! fn copy<T: Copy>() {}
//! fn absent() { copy::<ProtectedSink<'static>>(); }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_custody::SealedRow;
//! fn clone<T: Clone>() {}
//! fn absent() { clone::<SealedRow<'static>>(); }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_custody::ProtectedSink;
//! fn clone<T: Clone>() {}
//! fn absent() { clone::<ProtectedSink<'static>>(); }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_custody::SealedRow;
//! fn send<T: Send>() {}
//! fn absent() { send::<SealedRow<'static>>(); }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_custody::ProtectedSink;
//! fn send<T: Send>() {}
//! fn absent() { send::<ProtectedSink<'static>>(); }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_custody::SealedRow;
//! fn sync<T: Sync>() {}
//! fn absent() { sync::<SealedRow<'static>>(); }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_custody::ProtectedSink;
//! fn sync<T: Sync>() {}
//! fn absent() { sync::<ProtectedSink<'static>>(); }
//! ```
//!
//! ```compile_fail,E0277
//! struct Foreign;
//! impl wallet_secret_memory::socket::SocketWriteHalf for Foreign {}
//! ```
//!
//! ```compile_fail,E0432
//! use wallet_custody::SocketWriteHalf;
//! ```
//!
//! ```compile_fail,E0432
//! use wallet_custody::TransferReport;
//! ```
//!
//! ```compile_fail,E0499
//! use wallet_secret_memory::wallet_key::FullScalar;
//! fn overlap(owner: &mut FullScalar) {
//!     let first = owner.outbound().unwrap();
//!     let second = owner.outbound().unwrap();
//!     let _ = (first, second);
//! }
//! ```
//!
//! ```compile_fail,E0505
//! use wallet_secret_memory::wallet_key::FullScalar;
//! fn finish(owner: FullScalar) {
//!     let mut owner = owner;
//!     let loan = owner.outbound().unwrap();
//!     let _ = owner.complete();
//!     let _ = loan;
//! }
//! ```
//!
//! The randomization loans cannot overlap or be consumed twice
//! (´verif:wdguide:custody-native-randomize-site´).
//!
//! ```compile_fail,E0499
//! use wallet_secret_memory::wallet_key::NativeContext;
//! fn overlap(handle: &mut NativeContext<'_>) {
//!     let first = handle.in_out();
//!     let second = handle.in_out();
//!     let _ = (first, second);
//! }
//! ```
//!
//! ```compile_fail,E0382
//! use wallet_secret_memory::wallet_key::ContextSeedIn;
//! fn consume(_: ContextSeedIn<'_>) {}
//! fn twice(seed: ContextSeedIn<'_>) { consume(seed); consume(seed); }
//! ```
//!
//! The checked scalar loan stays with its protected owner and is consumed once
//! (´verif:wdguide:custody-native-scalar-check-site´).
//!
//! ```compile_fail,E0505
//! use wallet_secret_memory::wallet_key::FullScalar;
//! fn finish(owner: FullScalar) {
//!     let loan = owner.scalar_in().unwrap();
//!     let _ = owner.complete();
//!     drop(loan);
//! }
//! ```
//!
//! ```compile_fail,E0502
//! use wallet_secret_memory::wallet_key::FullScalar;
//! fn overlap(owner: &mut FullScalar) {
//!     let shared = owner.scalar_in().unwrap();
//!     let exclusive = owner.outbound().unwrap();
//!     drop((shared, exclusive));
//! }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::ScalarIn;
//! fn transfer(loan: ScalarIn<'static>) {
//!     std::thread::spawn(move || drop(loan));
//! }
//! ```
//!
//! ```compile_fail,E0382
//! use wallet_secret_memory::wallet_key::ScalarIn;
//! fn consume(_: ScalarIn<'_>) {}
//! fn twice(loan: ScalarIn<'_>) { consume(loan); consume(loan); }
//! ```
//!
//! The protected keypair slot excludes overlapping output and input, workspace
//! completion during a loan, thread transfer, and a second use of an input
//! (´verif:wdguide:custody-native-xonly-sites´).
//!
//! ```compile_fail,E0502
//! use wallet_secret_memory::wallet_key::KeypairSlot;
//! fn overlap(slot: &mut KeypairSlot<'_>) {
//!     let output = slot.output();
//!     let input = slot.input();
//!     drop((output, input));
//! }
//! ```
//!
//! ```compile_fail,E0505
//! use wallet_secret_memory::wallet_key::WalletWorkspace;
//! fn finish(mut workspace: WalletWorkspace) {
//!     let (_, _, _, mut slot) = workspace.prepare().unwrap().into_parts();
//!     let output = slot.output();
//!     let _ = workspace.complete();
//!     drop(output);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::KeypairIn;
//! fn transfer(loan: KeypairIn<'static>) {
//!     std::thread::spawn(move || drop(loan));
//! }
//! ```
//!
//! ```compile_fail,E0382
//! use wallet_secret_memory::wallet_key::KeypairIn;
//! fn consume(_: KeypairIn<'_>) {}
//! fn twice(loan: KeypairIn<'_>) { consume(loan); consume(loan); }
//! ```
//!
//! Restoration keeps the Full and XOnly scalar roles distinct
//! (´verif:wdguide:custody-native-restoration-sites´).
//!
//! ```compile_fail,E0308
//! use wallet_secret_memory::wallet_key::{FullScalar, XOnlyScalar};
//! fn full(_: &FullScalar) {}
//! fn interchange(owner: &XOnlyScalar) { full(owner); }
//! ```
//!
//! Agreement inputs and output loans stay separate from signing and completion
//! (´verif:wdguide:agreement-construction´).
//!
//! ```compile_fail,E0308
//! use wallet_secret_memory::wallet_key::{AgreementScalar, FullScalar};
//! fn sign(_: &FullScalar) {}
//! fn interchange(owner: &AgreementScalar) { sign(owner); }
//! ```
//!
//! ```compile_fail,E0505
//! use wallet_secret_memory::wallet_key::AgreementResult;
//! fn finish(mut owner: AgreementResult) {
//!     let output = owner.output().unwrap();
//!     let _ = owner.complete();
//!     drop(output);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::AgreementOut;
//! fn transfer(loan: AgreementOut<'static>) {
//!     std::thread::spawn(move || drop(loan));
//! }
//! ```

#[allow(
    dead_code,
    reason = "The closed custody executor is not implemented and some admitted native declarations remain uncalled"
)]
mod execution;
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

pub use execution::{ProtectedSink, SealedRow};
pub use request::{CustodyCompletion, CustodyRequest, FrozenCustodyRequest};
pub use values::{
    CustodyAnswer, CustodyCause, CustodyOperation, CustodyPhase, GenerationSpec,
    RetirementDisposition,
};
