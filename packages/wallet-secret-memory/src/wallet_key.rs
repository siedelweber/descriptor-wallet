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
//! Agreement owners cannot substitute for signing owners or export their scalar.
//! (´verif:wdguide:agreement-construction´)
//! ```compile_fail,E0308
//! use wallet_secret_memory::wallet_key::{AgreementScalar, FullScalar};
//! fn substitute(value: AgreementScalar) -> FullScalar { value }
//! ```
//! ```compile_fail,E0599
//! use wallet_secret_memory::wallet_key::AgreementScalar;
//! fn export(value: &AgreementScalar) { let _ = value.bytes(); }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::AgreementOut;
//! fn forge<'a>() -> AgreementOut<'a> { AgreementOut { pointer: std::ptr::null_mut(), marker: std::marker::PhantomData } }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::AgreementResult;
//! fn transfer(value: AgreementResult) { std::thread::spawn(move || drop(value)); }
//! ```
//! ```compile_fail,E0499
//! use wallet_secret_memory::wallet_key::AgreementResult;
//! fn overlap(value: &mut AgreementResult) { let first = value.output(); let second = value.lend(|_| ()); drop((first, second)); }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::AgreementResultLoan;
//! fn forge<'a>(bytes: &'a [u8; 32]) -> AgreementResultLoan<'a> {
//!     AgreementResultLoan { bytes, non_thread_safe: std::marker::PhantomData }
//! }
//! ```
//! ```compile_fail,E0521
//! use wallet_secret_memory::wallet_key::AgreementResult;
//! fn escape(owner: &mut AgreementResult) -> &[u8; 32] {
//!     let mut escaped = None;
//!     owner.lend(|loan| escaped = Some(loan.bytes())).unwrap();
//!     escaped.unwrap()
//! }
//! ```
//! ```compile_fail,E0382
//! use wallet_secret_memory::wallet_key::AgreementScalar;
//! fn copy(value: AgreementScalar) { let second = value; drop(value); drop(second); }
//! ```
//! ```compile_fail,E0599
//! use wallet_secret_memory::wallet_key::AgreementScalar;
//! fn clone(value: &AgreementScalar) { let _ = (*value).clone(); }
//! ```
//! ```compile_fail,E0599
//! use wallet_secret_memory::wallet_key::AgreementResult;
//! fn clone(value: &AgreementResult) { let _ = (*value).clone(); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::AgreementResultLoan;
//! fn transfer(loan: AgreementResultLoan<'_>) {
//!     std::thread::scope(|scope| { scope.spawn(move || drop(loan)); });
//! }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::AgreementScalar;
//! fn forge() -> AgreementScalar { [0u8; 32].into() }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::AgreementScalar;
//! fn transfer(value: AgreementScalar) { std::thread::spawn(move || drop(value)); }
//! ```
//! ```compile_fail,E0599
//! use wallet_secret_memory::wallet_key::AgreementScalar;
//! fn pointer(value: &AgreementScalar) { let _ = value.as_ptr(); }
//! ```
//! ```compile_fail,E0061
//! use wallet_secret_memory::wallet_key::{establish_agreement_construction, NativeLayout};
//! fn budget(layout: &NativeLayout) { let _ = establish_agreement_construction(layout, 12_288); }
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
//!
//! The workspace and operand constructors are private. (´verif:wdguide:memory-key-surface´)
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::NativeLayout;
//! fn forge() -> NativeLayout { NativeLayout { accounting: todo!(), non_thread_safe: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::WalletWorkspace;
//! fn forge() -> WalletWorkspace { WalletWorkspace { home: todo!(), accounting: todo!(), non_thread_safe: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::PreparedWorkspace;
//! fn forge<'a>() -> PreparedWorkspace<'a> { PreparedWorkspace { context: todo!(), seed: todo!(), auxiliary: todo!(), keypair: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::ContextAllocation;
//! fn forge<'a>() -> ContextAllocation<'a> { ContextAllocation { pointer: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::ContextSeedIn;
//! fn forge<'a>() -> ContextSeedIn<'a> { ContextSeedIn { pointer: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::SigningAuxIn;
//! fn forge<'a>() -> SigningAuxIn<'a> { SigningAuxIn { pointer: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::EcdsaAdditionalIn;
//! fn forge<'a>() -> EcdsaAdditionalIn<'a> { EcdsaAdditionalIn { pointer: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::Bip340AuxIn;
//! fn forge<'a>() -> Bip340AuxIn<'a> { Bip340AuxIn { pointer: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::KeypairSlot;
//! fn forge<'a>() -> KeypairSlot<'a> { KeypairSlot { pointer: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::KeypairOut;
//! fn forge<'a>() -> KeypairOut<'a> { KeypairOut { pointer: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::KeypairIn;
//! fn forge<'a>() -> KeypairIn<'a> { KeypairIn { pointer: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::NativeContext;
//! fn forge<'a>() -> NativeContext<'a> { NativeContext { pointer: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::ContextIn;
//! fn forge<'a>() -> ContextIn<'a> { ContextIn { pointer: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::ContextInOut;
//! fn forge<'a>() -> ContextInOut<'a> { ContextInOut { pointer: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0599
//! use wallet_secret_memory::wallet_key::NativeLayout;
//! fn reveal(layout: &NativeLayout) { let _ = layout.context_extent(); }
//! ```
//! ```compile_fail,E0616
//! use wallet_secret_memory::wallet_key::NativeLayout;
//! fn reveal(layout: &NativeLayout) { let _ = &layout.accounting; }
//! ```
//! ```compile_fail,E0499
//! use wallet_secret_memory::wallet_key::{ContextAllocation, NativeContext, WalletWorkspace};
//! fn overlap(workspace: &mut WalletWorkspace, create: impl for<'b> FnOnce(ContextAllocation<'b>) -> NativeContext<'b>) {
//!     let (allocation, _, _, _) = workspace.prepare().unwrap().into_parts();
//!     let mut handle = create(allocation);
//!     let _again = workspace.prepare();
//!     let _ = handle.input();
//! }
//! ```
//! ```compile_fail,E0505
//! use wallet_secret_memory::wallet_key::{ContextAllocation, NativeContext, WalletWorkspace};
//! fn finish(mut workspace: WalletWorkspace, create: impl for<'b> FnOnce(ContextAllocation<'b>) -> NativeContext<'b>) {
//!     let (allocation, _, _, _) = workspace.prepare().unwrap().into_parts();
//!     let handle = create(allocation);
//!     let _ = workspace.complete();
//!     let _ = handle;
//! }
//! ```
//! ```compile_fail,E0382
//! use wallet_secret_memory::wallet_key::NativeContext;
//! fn consume(_: NativeContext<'_>) {}
//! fn twice(handle: NativeContext<'_>) { consume(handle); consume(handle); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::NativeContext;
//! fn transfer(handle: NativeContext<'static>) { std::thread::spawn(move || drop(handle)); }
//! ```
//!
//! The bridge accepts only its sealed socket halves and keeps both loans on
//! the wallet thread. (´verif:wdguide:memory-transfer´)
//! ```compile_fail,E0277
//! use std::io::Write;
//! use wallet_secret_memory::wallet_key::ScalarOutbound;
//! fn arbitrary<W: Write>(lease: &mut ScalarOutbound<'_>, writer: &mut W) { let _ = lease.write_to(writer); }
//! ```
//! ```compile_fail,E0277
//! use std::io::Read;
//! use wallet_secret_memory::wallet_key::ScalarInbound;
//! fn arbitrary<R: Read>(lease: &mut ScalarInbound<'_>, reader: &mut R) { let _ = lease.read_from(reader); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::ScalarOutbound;
//! fn require_send<T: Send>() {}
//! fn refuse() { require_send::<ScalarOutbound<'static>>(); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::ScalarOutbound;
//! fn require_sync<T: Sync>() {}
//! fn refuse() { require_sync::<ScalarOutbound<'static>>(); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::ScalarInbound;
//! fn require_send<T: Send>() {}
//! fn refuse() { require_send::<ScalarInbound<'static>>(); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::ScalarInbound;
//! fn require_sync<T: Sync>() {}
//! fn refuse() { require_sync::<ScalarInbound<'static>>(); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::socket::StdUnixWriteHalf;
//! use wallet_secret_memory::wallet_key::ScalarOutbound;
//! fn require_send<T: Send>(_: T) {}
//! fn refuse(lease: &mut ScalarOutbound<'_>, half: &mut StdUnixWriteHalf<'_>) { require_send(lease.write_to(half)); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::socket::StdUnixWriteHalf;
//! use wallet_secret_memory::wallet_key::ScalarOutbound;
//! fn require_sync<T: Sync>(_: &T) {}
//! fn refuse(lease: &mut ScalarOutbound<'_>, half: &mut StdUnixWriteHalf<'_>) { require_sync(&lease.write_to(half)); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::socket::StdUnixReadHalf;
//! use wallet_secret_memory::wallet_key::ScalarInbound;
//! fn require_send<T: Send>(_: T) {}
//! fn refuse(lease: &mut ScalarInbound<'_>, half: &mut StdUnixReadHalf<'_>) { require_send(lease.read_from(half)); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::socket::StdUnixReadHalf;
//! use wallet_secret_memory::wallet_key::ScalarInbound;
//! fn require_sync<T: Sync>(_: &T) {}
//! fn refuse(lease: &mut ScalarInbound<'_>, half: &mut StdUnixReadHalf<'_>) { require_sync(&lease.read_from(half)); }
//! ```
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::{TransferOutcome, TransferReport};
//! fn forge() -> TransferReport { TransferReport { accepted: 0, outcome: TransferOutcome::Complete } }
//! ```
//!
//! The supplied conformance role stays distinct from a fresh signing role.
//! (´verif:wdguide:memory-key-conformance´)
//! ```compile_fail,E0451
//! use wallet_secret_memory::wallet_key::SuppliedSigningAuxIn;
//! fn forge<'a>() -> SuppliedSigningAuxIn<'a> { SuppliedSigningAuxIn { pointer: todo!(), marker: todo!() } }
//! ```
//! ```compile_fail,E0382
//! use wallet_secret_memory::wallet_key::SuppliedSigningAuxIn;
//! fn copy(value: SuppliedSigningAuxIn<'_>) { let first = value; let second = value; drop((first, second)); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::SuppliedSigningAuxIn;
//! fn clone(value: &SuppliedSigningAuxIn<'_>) { let _ = <SuppliedSigningAuxIn<'_> as Clone>::clone(value); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::SuppliedSigningAuxIn;
//! fn require_send<T: Send>() {}
//! fn reject() { require_send::<SuppliedSigningAuxIn<'static>>(); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::SuppliedSigningAuxIn;
//! fn require_sync<T: Sync>() {}
//! fn reject() { require_sync::<SuppliedSigningAuxIn<'static>>(); }
//! ```
//! ```compile_fail,E0308
//! use wallet_secret_memory::wallet_key::{SigningAuxIn, SuppliedSigningAuxIn};
//! fn reject<'a>(value: SuppliedSigningAuxIn<'a>) -> SigningAuxIn<'a> { value }
//! ```
//! ```compile_fail,E0308
//! use wallet_secret_memory::wallet_key::{SigningAuxIn, SuppliedSigningAuxIn};
//! fn fresh(_: SigningAuxIn<'_>) {}
//! fn reject(value: SuppliedSigningAuxIn<'_>) { fresh(value); }
//! ```
//! ```compile_fail,E0308
//! use wallet_secret_memory::wallet_key::{SigningAuxIn, SuppliedSigningAuxIn};
//! fn fresh(_: SigningAuxIn<'_>) {}
//! fn reject(value: SuppliedSigningAuxIn<'_>) { let call: fn(SigningAuxIn<'_>) = fresh; call(value); }
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::wallet_key::{SigningAuxIn, SuppliedSigningAuxIn};
//! fn wrapper<T: Into<SigningAuxIn<'static>>>(value: T) { let _ = value.into(); }
//! fn reject(value: SuppliedSigningAuxIn<'static>) { wrapper(value); }
//! ```
//! ```compile_fail,E0382
//! use wallet_secret_memory::wallet_key::SuppliedSigningAuxIn;
//! fn reject(value: SuppliedSigningAuxIn<'_>) { let _ = value.into_ecdsa(); let _ = value.into_bip340(); }
//! ```
//! ```compile_fail,E0382
//! use wallet_secret_memory::wallet_key::SuppliedSigningAuxIn;
//! fn reject(value: SuppliedSigningAuxIn<'_>) { let _ = value.into_bip340(); let _ = value.into_ecdsa(); }
//! ```
//! ```compile_fail,E0499
//! use wallet_secret_memory::wallet_key::WalletWorkspace;
//! fn reject(workspace: &mut WalletWorkspace) { let parts = workspace.prepare_with_supplied_auxiliary(&[0; 32]).unwrap(); let _ = workspace.prepare(); drop(parts); }
//! ```
//! ```compile_fail,E0505
//! use wallet_secret_memory::wallet_key::WalletWorkspace;
//! fn reject(mut workspace: WalletWorkspace) { let parts = workspace.prepare_with_supplied_auxiliary(&[0; 32]).unwrap(); let _ = workspace.complete(); drop(parts); }
//! ```

use crate::Error;
use crate::home::{Home, Protection, WalletFailure, WalletRole};
use crate::socket::{SocketReadHalf, SocketWriteHalf, sealed};
use std::ffi::{c_int, c_uchar, c_void};
use std::future::Future;
use std::io::ErrorKind;
use std::marker::PhantomData;
use std::mem::{MaybeUninit, align_of, size_of};
use std::pin::Pin;
use std::ptr::NonNull;
use std::rc::Rc;
use std::task::{Context as TaskContext, Poll};
use zeroize::Zeroize;

// Element shapes are declarations only; their fields never allocate native storage.
// (´conv:wdguide:memory-key-types´)
#[repr(C)]
struct Context(c_int);

#[repr(C)]
struct Keypair([c_uchar; 96]);

// Only these private declarations and the unit ceiling describe this realization.
// (´dec:wdguide:memory-key-ceiling-admission´)
#[repr(align(16))]
#[expect(dead_code, reason = "native alignment element is a layout declaration")]
struct NativeAlignedUnit(MaybeUninit<[u8; 16]>);

#[repr(C)]
struct NativeContextSeed([c_uchar; 32]);

#[repr(C)]
struct NativeSigningAux([c_uchar; 32]);

trait Realization {
    type Unit;
    type Keypair;
    type Seed;
    type Aux;
    const CEILING_UNITS: usize;
}

struct NativeRealization;

impl Realization for NativeRealization {
    type Unit = NativeAlignedUnit;
    type Keypair = Keypair;
    type Seed = NativeContextSeed;
    type Aux = NativeSigningAux;
    const CEILING_UNITS: usize = 14;
}

// The private elements fit the checked workspace regions built from their own extents.
// (´spec:wdguide:custody-native-contract-checks´)
const _: () = {
    let unit = size_of::<NativeAlignedUnit>();
    assert!(unit > 0 && unit == align_of::<NativeAlignedUnit>());
    let Some(context_max) = NativeRealization::CEILING_UNITS.checked_mul(unit) else {
        panic!("native context ceiling overflows");
    };
    assert!(unit <= context_max && context_max <= isize::MAX as usize);
    assert!(size_of::<Keypair>() > 0);
    assert!(size_of::<NativeContextSeed>() > 0);
    assert!(size_of::<NativeSigningAux>() > 0);
};

#[cfg(test)]
mod target_relations {
    use super::{Keypair, NativeAlignedUnit, NativeRealization, Realization};
    use std::mem::{align_of, size_of};

    // Compare the actual private mirrors with the selected binding in each target test build.
    // (´spec:wdguide:custody-native-target-relations´)
    const _: () = {
        assert!(size_of::<Keypair>() == size_of::<secp256k1_sys::Keypair>());
        assert!(align_of::<Keypair>() == align_of::<secp256k1_sys::Keypair>());

        let binding_unit = size_of::<secp256k1_sys::types::AlignedType>();
        let binding_alignment = align_of::<secp256k1_sys::types::AlignedType>();
        assert!(size_of::<NativeAlignedUnit>() == binding_unit);
        assert!(align_of::<NativeAlignedUnit>() == binding_alignment);
        assert!(size_of::<<NativeRealization as Realization>::Unit>() == binding_unit);
        assert!(align_of::<<NativeRealization as Realization>::Unit>() == binding_alignment);
        assert!(binding_unit == binding_alignment);
        assert!(binding_alignment >= align_of::<u64>());
        assert!(binding_alignment >= align_of::<u128>());
        assert!(binding_alignment >= align_of::<f64>());
        assert!(binding_alignment >= align_of::<usize>());
        assert!(binding_alignment >= align_of::<*const ()>());

        let Some(ceiling_bytes) =
            NativeRealization::CEILING_UNITS.checked_mul(size_of::<NativeAlignedUnit>())
        else {
            panic!("native context ceiling overflows");
        };
        assert!(ceiling_bytes > 0);
        assert!(ceiling_bytes % binding_unit == 0);
        assert!(ceiling_bytes % binding_alignment == 0);
        assert!(align_of::<NativeAlignedUnit>() >= binding_alignment);
    };
}

#[derive(Clone, Copy)]
struct Accounting {
    context_extent: usize,
    keypair_offset: usize,
    keypair_size: usize,
    seed_offset: usize,
    seed_size: usize,
    auxiliary_offset: usize,
    auxiliary_size: usize,
    total: usize,
    alignments: [usize; 4],
}

impl Accounting {
    // The same checked unit and region arithmetic applies to every realization.
    // (´dec:wdguide:memory-key-ceiling-admission´)
    fn for_realization<R: Realization>(bytes: usize) -> Result<Self, Error> {
        let unit = size_of::<R::Unit>();
        let alignment = align_of::<R::Unit>();
        if bytes == 0 || unit == 0 || unit != alignment {
            return Err(Error::Size);
        }
        let count = bytes.checked_add(unit - 1).ok_or(Error::Size)? / unit;
        if count == 0 || count > R::CEILING_UNITS {
            return Err(Error::Size);
        }
        let context_extent = count.checked_mul(unit).ok_or(Error::Size)?;
        let keypair_size = size_of::<R::Keypair>();
        let seed_size = size_of::<R::Seed>();
        let auxiliary_size = size_of::<R::Aux>();
        if keypair_size == 0 || seed_size == 0 || auxiliary_size == 0 {
            return Err(Error::Size);
        }
        let keypair_alignment = align_of::<R::Keypair>();
        let seed_alignment = align_of::<R::Seed>();
        let auxiliary_alignment = align_of::<R::Aux>();
        let keypair_offset = Self::round(context_extent, keypair_alignment)?;
        let keypair_end = keypair_offset
            .checked_add(keypair_size)
            .ok_or(Error::Size)?;
        let seed_offset = Self::round(keypair_end, seed_alignment)?;
        let seed_end = seed_offset.checked_add(seed_size).ok_or(Error::Size)?;
        let auxiliary_offset = Self::round(seed_end, auxiliary_alignment)?;
        let total = auxiliary_offset
            .checked_add(auxiliary_size)
            .ok_or(Error::Size)?;
        if total > isize::MAX as usize {
            return Err(Error::Size);
        }
        Ok(Self {
            context_extent,
            keypair_offset,
            keypair_size,
            seed_offset,
            seed_size,
            auxiliary_offset,
            auxiliary_size,
            total,
            alignments: [
                alignment,
                keypair_alignment,
                seed_alignment,
                auxiliary_alignment,
            ],
        })
    }

    fn round(value: usize, alignment: usize) -> Result<usize, Error> {
        if alignment == 0 {
            return Err(Error::Size);
        }
        let remainder = value % alignment;
        value
            .checked_add(if remainder == 0 {
                0
            } else {
                alignment - remainder
            })
            .ok_or(Error::Size)
    }

    fn page_charge(self, page: usize) -> Result<usize, Error> {
        page_charge(self.total, page)
    }

    fn aligned(self, base: usize) -> bool {
        [
            0,
            self.keypair_offset,
            self.seed_offset,
            self.auxiliary_offset,
        ]
        .into_iter()
        .zip(self.alignments)
        .all(|(offset, alignment)| {
            base.checked_add(offset)
                .is_some_and(|address| address % alignment == 0)
        })
    }
}

pub(crate) fn page_charge(extent: usize, page: usize) -> Result<usize, Error> {
    if extent == 0 || page == 0 {
        return Err(Error::Size);
    }
    extent
        .checked_add(page - 1)
        .and_then(|n| n.checked_div(page))
        .and_then(|n| n.checked_mul(page))
        .ok_or(Error::Size)
}

/// A checked construction layout with no public geometry projection.
/// (´sig:wdguide:memory-key-workspace´)
pub struct NativeLayout {
    accounting: Accounting,
    non_thread_safe: PhantomData<Rc<()>>,
}

impl NativeLayout {
    /// Accept only a positive query that fits the admitted unit ceiling.
    /// # Errors
    /// Returns Size for a definition or arithmetic disagreement.
    pub fn from_preallocated_size(bytes: usize) -> Result<Self, Error> {
        Ok(Self {
            accounting: Accounting::for_realization::<NativeRealization>(bytes)?,
            non_thread_safe: PhantomData,
        })
    }

    pub(crate) fn charge(&self, page: usize) -> Result<usize, Error> {
        self.accounting.page_charge(page)
    }
}

fn agreement_budget_from_charges(charges: [usize; 3], page: usize) -> Result<usize, Error> {
    if page == 0 || charges.into_iter().any(|charge| charge != page) {
        return Err(Error::Size);
    }
    let sum = charges
        .into_iter()
        .try_fold(0usize, |total, charge| total.checked_add(charge))
        .ok_or(Error::Size)?;
    let expected = page.checked_mul(3).ok_or(Error::Size)?;
    if sum != expected {
        return Err(Error::Size);
    }
    Ok(sum)
}

pub(crate) fn agreement_role_extent() -> usize {
    std::mem::size_of::<[u8; 32]>()
}

pub(crate) fn agreement_construction_budget(
    layout: &NativeLayout,
    page: usize,
) -> Result<usize, Error> {
    agreement_budget_from_charges(
        [
            layout.charge(page)?,
            page_charge(agreement_role_extent(), page)?,
            page_charge(agreement_role_extent(), page)?,
        ],
        page,
    )
}

/// Establish only the three protected homes of one agreement construction child.
/// (´dec:wdguide:agreement-construction-protection-admission´)
/// # Errors
/// Returns Size for a changed page relation or arithmetic defect; preserves an
/// establishment refusal's Error without substitution.
pub fn establish_agreement_construction(layout: &NativeLayout) -> Result<(), Error> {
    crate::home::establish_agreement_construction(layout)
}

/// One private protected workspace for the fixed native roles.
/// (´sig:wdguide:memory-key-workspace´)
pub struct WalletWorkspace {
    home: Home,
    accounting: Accounting,
    non_thread_safe: PhantomData<Rc<()>>,
}

impl WalletWorkspace {
    /// Acquire the checked extent through the one owned mapping path.
    /// # Errors
    /// Returns an owned failure on reservation, mapping or protection refusal.
    pub fn acquire(
        protection: &KeyProtection,
        layout: &NativeLayout,
    ) -> Result<Self, AcquisitionFailure> {
        let mut home = protection
            .home
            .acquire_wallet(WalletRole::Workspace(layout))
            .map_err(AcquisitionFailure)?;
        let valid = match home.workspace_mut() {
            Ok(bytes) => {
                bytes.len() >= layout.accounting.total
                    && layout.accounting.aligned(bytes.as_ptr() as usize)
            }
            Err(cause) => {
                return Err(AcquisitionFailure(WalletFailure::new(cause, Some(home))));
            }
        };
        if !valid {
            return Err(AcquisitionFailure(WalletFailure::new(
                Error::Size,
                Some(home),
            )));
        }
        Ok(Self {
            home,
            accounting: layout.accounting,
            non_thread_safe: PhantomData,
        })
    }

    /// Erase reusable regions and fill fresh seed and auxiliary inputs.
    /// # Errors
    /// Refuses ownership, geometry or entropy failure without lending parts.
    pub fn prepare(&mut self) -> Result<PreparedWorkspace<'_>, Error> {
        self.prepare_with(
            |bytes| getrandom::fill(bytes).map_err(|_| Error::Entropy),
            |bytes| getrandom::fill(bytes).map_err(|_| Error::Entropy),
        )
    }

    /// Prepare a fresh context seed with a public conformance auxiliary value.
    /// # Errors
    /// Refuses ownership, geometry or entropy failure without lending parts.
    pub fn prepare_with_supplied_auxiliary<'a>(
        &'a mut self,
        input: &[u8; 32],
    ) -> Result<
        (
            ContextAllocation<'a>,
            ContextSeedIn<'a>,
            SuppliedSigningAuxIn<'a>,
            KeypairSlot<'a>,
        ),
        Error,
    > {
        self.prepare_with_supplied_auxiliary_from(input, |bytes| {
            getrandom::fill(bytes).map_err(|_| Error::Entropy)
        })
    }

    fn prepare_with_supplied_auxiliary_from<'a>(
        &'a mut self,
        input: &[u8; 32],
        seed_fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<
        (
            ContextAllocation<'a>,
            ContextSeedIn<'a>,
            SuppliedSigningAuxIn<'a>,
            KeypairSlot<'a>,
        ),
        Error,
    > {
        let prepared = self.prepare_with(seed_fill, |bytes| {
            bytes.copy_from_slice(input);
            Ok(())
        })?;
        let (context, seed, auxiliary, keypair) = prepared.into_parts();
        Ok((
            context,
            seed,
            SuppliedSigningAuxIn {
                pointer: auxiliary.pointer,
                marker: PhantomData,
            },
            keypair,
        ))
    }

    fn prepare_with(
        &mut self,
        seed_fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
        auxiliary_fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<PreparedWorkspace<'_>, Error> {
        let layout = self.accounting;
        let bytes = self.home.workspace_mut()?;
        if !layout.aligned(bytes.as_ptr() as usize) {
            return Err(Error::Size);
        }
        let region = bytes.get_mut(..layout.total).ok_or(Error::Size)?;
        region.zeroize();
        let (context, rest) = region.split_at_mut(layout.context_extent);
        let keypair_gap = layout
            .keypair_offset
            .checked_sub(layout.context_extent)
            .ok_or(Error::Size)?;
        let (_, rest) = rest.split_at_mut(keypair_gap);
        let (keypair, rest) = rest.split_at_mut(layout.keypair_size);
        let keypair_end = layout
            .keypair_offset
            .checked_add(layout.keypair_size)
            .ok_or(Error::Size)?;
        let seed_gap = layout
            .seed_offset
            .checked_sub(keypair_end)
            .ok_or(Error::Size)?;
        let (_, rest) = rest.split_at_mut(seed_gap);
        let (seed, rest) = rest.split_at_mut(layout.seed_size);
        let seed_end = layout
            .seed_offset
            .checked_add(layout.seed_size)
            .ok_or(Error::Size)?;
        let auxiliary_gap = layout
            .auxiliary_offset
            .checked_sub(seed_end)
            .ok_or(Error::Size)?;
        let (_, rest) = rest.split_at_mut(auxiliary_gap);
        let (auxiliary, _) = rest.split_at_mut(layout.auxiliary_size);
        seed_fill(seed)?;
        auxiliary_fill(auxiliary)?;
        Ok(PreparedWorkspace {
            context: ContextAllocation {
                pointer: NonNull::new(context.as_mut_ptr().cast()).ok_or(Error::Size)?,
                marker: PhantomData,
            },
            seed: ContextSeedIn {
                pointer: seed.as_ptr(),
                marker: PhantomData,
            },
            auxiliary: SigningAuxIn {
                pointer: auxiliary.as_ptr(),
                marker: PhantomData,
            },
            keypair: KeypairSlot {
                pointer: NonNull::new(keypair.as_mut_ptr().cast()).ok_or(Error::Size)?,
                marker: PhantomData,
            },
            marker: PhantomData,
        })
    }

    /// End the mapping only after custody has ended every native lifetime.
    pub fn complete(self) -> Completion {
        self.home.wallet_complete()
    }
}

/// Disjoint loans of one prepared protected workspace.
/// (´sig:wdguide:memory-key-parts´)
pub struct PreparedWorkspace<'a> {
    context: ContextAllocation<'a>,
    seed: ContextSeedIn<'a>,
    auxiliary: SigningAuxIn<'a>,
    keypair: KeypairSlot<'a>,
    marker: PhantomData<&'a mut WalletWorkspace>,
}

impl<'a> PreparedWorkspace<'a> {
    pub fn into_parts(
        self,
    ) -> (
        ContextAllocation<'a>,
        ContextSeedIn<'a>,
        SigningAuxIn<'a>,
        KeypairSlot<'a>,
    ) {
        (self.context, self.seed, self.auxiliary, self.keypair)
    }
}

/// Context allocation address borrowed from an owned workspace.
/// (´schema:wdguide:memory-key-operands´)
#[repr(transparent)]
pub struct ContextAllocation<'a> {
    pointer: NonNull<c_void>,
    marker: PhantomData<(&'a mut NativeAlignedUnit, Rc<()>)>,
}

/// Fresh context randomization input.
/// (´schema:wdguide:memory-key-operands´)
#[repr(transparent)]
pub struct ContextSeedIn<'a> {
    pointer: *const c_uchar,
    marker: PhantomData<(&'a NativeContextSeed, Rc<()>)>,
}

/// One auxiliary region before its native role is chosen.
/// (´sig:wdguide:memory-key-parts´)
pub struct SigningAuxIn<'a> {
    pointer: *const c_uchar,
    marker: PhantomData<(&'a NativeSigningAux, Rc<()>)>,
}

impl<'a> SigningAuxIn<'a> {
    pub fn into_ecdsa(self) -> EcdsaAdditionalIn<'a> {
        EcdsaAdditionalIn {
            pointer: self.pointer.cast(),
            marker: PhantomData,
        }
    }

    pub fn into_bip340(self) -> Bip340AuxIn<'a> {
        Bip340AuxIn {
            pointer: self.pointer,
            marker: PhantomData,
        }
    }
}

/// A public conformance input held in the existing protected auxiliary region.
/// (´sig:wdguide:memory-key-conformance´)
pub struct SuppliedSigningAuxIn<'a> {
    pointer: *const c_uchar,
    marker: PhantomData<(&'a NativeSigningAux, Rc<()>)>,
}

impl<'a> SuppliedSigningAuxIn<'a> {
    pub fn into_ecdsa(self) -> EcdsaAdditionalIn<'a> {
        EcdsaAdditionalIn {
            pointer: self.pointer.cast(),
            marker: PhantomData,
        }
    }

    pub fn into_bip340(self) -> Bip340AuxIn<'a> {
        Bip340AuxIn {
            pointer: self.pointer,
            marker: PhantomData,
        }
    }
}

/// RFC6979 additional input.
/// (´schema:wdguide:memory-key-operands´)
#[repr(transparent)]
pub struct EcdsaAdditionalIn<'a> {
    pointer: *const c_void,
    marker: PhantomData<(&'a NativeSigningAux, Rc<()>)>,
}

/// BIP340 auxiliary input.
/// (´schema:wdguide:memory-key-operands´)
#[repr(transparent)]
pub struct Bip340AuxIn<'a> {
    pointer: *const c_uchar,
    marker: PhantomData<(&'a NativeSigningAux, Rc<()>)>,
}

/// One protected keypair region, with no initialization claim.
/// (´proto:wdguide:memory-key-keypair´)
pub struct KeypairSlot<'a> {
    pointer: NonNull<Keypair>,
    marker: PhantomData<(&'a mut Keypair, Rc<()>)>,
}

impl KeypairSlot<'_> {
    pub fn output(&mut self) -> KeypairOut<'_> {
        KeypairOut {
            pointer: self.pointer.as_ptr(),
            marker: PhantomData,
        }
    }

    pub fn input(&self) -> KeypairIn<'_> {
        KeypairIn {
            pointer: self.pointer.as_ptr(),
            marker: PhantomData,
        }
    }
}

/// Mutable native keypair output address.
/// (´schema:wdguide:memory-key-operands´)
#[repr(transparent)]
pub struct KeypairOut<'a> {
    pointer: *mut Keypair,
    marker: PhantomData<(&'a mut Keypair, Rc<()>)>,
}

/// Const native keypair input address.
/// (´schema:wdguide:memory-key-operands´)
#[repr(transparent)]
pub struct KeypairIn<'a> {
    pointer: *const Keypair,
    marker: PhantomData<(&'a Keypair, Rc<()>)>,
}

/// Native context handle whose origin is only a foreign creation result.
/// (´proto:wdguide:memory-key-context´)
#[repr(transparent)]
pub struct NativeContext<'a> {
    pointer: NonNull<Context>,
    marker: PhantomData<(&'a mut Context, Rc<()>)>,
}

impl NativeContext<'_> {
    pub fn input(&mut self) -> ContextIn<'_> {
        ContextIn {
            pointer: self.pointer.as_ptr(),
            marker: PhantomData,
        }
    }

    pub fn in_out(&mut self) -> ContextInOut<'_> {
        ContextInOut {
            pointer: self.pointer,
            marker: PhantomData,
        }
    }
}

/// Const native context input address.
/// (´schema:wdguide:memory-key-operands´)
#[repr(transparent)]
pub struct ContextIn<'a> {
    pointer: *const Context,
    marker: PhantomData<(&'a Context, Rc<()>)>,
}

/// Mutable native context input-output address.
/// (´schema:wdguide:memory-key-operands´)
#[repr(transparent)]
pub struct ContextInOut<'a> {
    pointer: NonNull<Context>,
    marker: PhantomData<(&'a mut Context, Rc<()>)>,
}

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

/// Closed progress classification for one scalar transfer invocation.
/// (´def:wdguide:memory-key-transfer-report´)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferOutcome {
    Complete,
    ProtocolMismatch,
    OwnershipRefused,
    Incomplete,
}

/// Public control report without a byte or socket view.
/// (´def:wdguide:memory-key-transfer-report´)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferReport {
    accepted: u8,
    outcome: TransferOutcome,
}

impl TransferReport {
    pub fn accepted(&self) -> u8 {
        self.accepted
    }

    pub fn outcome(&self) -> TransferOutcome {
        self.outcome
    }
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
            .acquire_wallet(WalletRole::Scalar)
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
                .acquire_wallet(WalletRole::Scalar)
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
        Ok(ScalarOutbound {
            _owner: self,
            invoked: false,
            progress: 0,
        })
    }

    fn inbound(&mut self) -> Result<ScalarInbound<'_>, Error> {
        if self.state != ScalarState::Restoration || self.lent {
            return Err(Error::Size);
        }
        self.home.scalar_mut()?;
        self.lent = true;
        Ok(ScalarInbound {
            _owner: self,
            invoked: false,
            progress: 0,
        })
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
    invoked: bool,
    progress: u8,
}

/// The owner-retained inbound loan of a restoration destination.
/// (´sig:wdguide:memory-key-scalars´)
pub struct ScalarInbound<'a> {
    _owner: &'a mut ScalarOwner,
    invoked: bool,
    progress: u8,
}

impl<'a> ScalarOutbound<'a> {
    /// Begin the one whole-field transfer before returning its borrowing future.
    /// (´alg:wdguide:memory-std-poll´)
    pub fn write_to<'b, H: SocketWriteHalf>(
        &'b mut self,
        half: &'b mut H,
    ) -> impl Future<Output = TransferReport> + 'b
    where
        'a: 'b,
    {
        let valid = !self.invoked
            && self._owner.lent
            && self._owner.state == ScalarState::Fresh
            && self._owner.received == 32
            && self.progress < 32;
        self.invoked = true;
        StdWriteFuture {
            lease: self,
            half,
            valid,
            finished: None,
        }
    }
}

impl<'a> ScalarInbound<'a> {
    /// Begin the one whole-field transfer before returning its borrowing future.
    /// (´alg:wdguide:memory-std-poll´)
    pub fn read_from<'b, H: SocketReadHalf>(
        &'b mut self,
        half: &'b mut H,
    ) -> impl Future<Output = TransferReport> + 'b
    where
        'a: 'b,
    {
        let valid = !self.invoked
            && self._owner.lent
            && self._owner.state == ScalarState::Restoration
            && self._owner.received == usize::from(self.progress)
            && self.progress < 32;
        self.invoked = true;
        StdReadFuture {
            lease: self,
            half,
            valid,
            finished: None,
        }
    }
}

fn transfer_finish(
    finished: &mut Option<TransferReport>,
    progress: u8,
    outcome: TransferOutcome,
) -> Poll<TransferReport> {
    let report = TransferReport {
        accepted: progress.min(32),
        outcome,
    };
    *finished = Some(report);
    Poll::Ready(report)
}

fn access_outcome(cause: Error) -> TransferOutcome {
    match cause {
        Error::Mapping | Error::Process => TransferOutcome::OwnershipRefused,
        _ => TransferOutcome::ProtocolMismatch,
    }
}

struct StdWriteFuture<'b, 'a, H> {
    lease: &'b mut ScalarOutbound<'a>,
    half: &'b mut H,
    valid: bool,
    finished: Option<TransferReport>,
}

impl<H: SocketWriteHalf> Future for StdWriteFuture<'_, '_, H> {
    type Output = TransferReport;

    fn poll(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(report) = this.finished {
            return Poll::Ready(report);
        }
        if !this.valid {
            return transfer_finish(
                &mut this.finished,
                this.lease.progress,
                TransferOutcome::ProtocolMismatch,
            );
        }
        loop {
            let progress = usize::from(this.lease.progress);
            let bytes = match this.lease._owner.home.scalar_mut() {
                Ok(bytes) => bytes,
                Err(cause) => {
                    return transfer_finish(
                        &mut this.finished,
                        this.lease.progress,
                        access_outcome(cause),
                    );
                }
            };
            let Some(remaining) = bytes.get(progress..32) else {
                return transfer_finish(
                    &mut this.finished,
                    this.lease.progress,
                    TransferOutcome::ProtocolMismatch,
                );
            };
            let result = sealed::WriteHalf::write_once(this.half, remaining);
            match result {
                Ok(0) => {
                    return transfer_finish(
                        &mut this.finished,
                        this.lease.progress,
                        TransferOutcome::Incomplete,
                    );
                }
                Ok(count) => {
                    let Some(next) = progress.checked_add(count).filter(|next| *next <= 32) else {
                        return transfer_finish(
                            &mut this.finished,
                            this.lease.progress,
                            TransferOutcome::ProtocolMismatch,
                        );
                    };
                    this.lease.progress = u8::try_from(next).unwrap_or(32);
                    if next == 32 {
                        return transfer_finish(
                            &mut this.finished,
                            this.lease.progress,
                            TransferOutcome::Complete,
                        );
                    }
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    return transfer_finish(
                        &mut this.finished,
                        this.lease.progress,
                        TransferOutcome::Incomplete,
                    );
                }
            }
        }
    }
}

struct StdReadFuture<'b, 'a, H> {
    lease: &'b mut ScalarInbound<'a>,
    half: &'b mut H,
    valid: bool,
    finished: Option<TransferReport>,
}

impl<H: SocketReadHalf> Future for StdReadFuture<'_, '_, H> {
    type Output = TransferReport;

    fn poll(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(report) = this.finished {
            return Poll::Ready(report);
        }
        if !this.valid {
            return transfer_finish(
                &mut this.finished,
                this.lease.progress,
                TransferOutcome::ProtocolMismatch,
            );
        }
        loop {
            let progress = usize::from(this.lease.progress);
            let bytes = match this.lease._owner.home.scalar_mut() {
                Ok(bytes) => bytes,
                Err(cause) => {
                    return transfer_finish(
                        &mut this.finished,
                        this.lease.progress,
                        access_outcome(cause),
                    );
                }
            };
            let Some(remaining) = bytes.get_mut(progress..32) else {
                return transfer_finish(
                    &mut this.finished,
                    this.lease.progress,
                    TransferOutcome::ProtocolMismatch,
                );
            };
            let result = sealed::ReadHalf::read_once(this.half, remaining);
            match result {
                Ok(0) => {
                    return transfer_finish(
                        &mut this.finished,
                        this.lease.progress,
                        TransferOutcome::Incomplete,
                    );
                }
                Ok(count) => {
                    let Some(next) = progress.checked_add(count).filter(|next| *next <= 32) else {
                        return transfer_finish(
                            &mut this.finished,
                            this.lease.progress,
                            TransferOutcome::ProtocolMismatch,
                        );
                    };
                    this.lease.progress = u8::try_from(next).unwrap_or(32);
                    this.lease._owner.received = next;
                    if next == 32 {
                        return transfer_finish(
                            &mut this.finished,
                            this.lease.progress,
                            TransferOutcome::Complete,
                        );
                    }
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    return transfer_finish(
                        &mut this.finished,
                        this.lease.progress,
                        TransferOutcome::Incomplete,
                    );
                }
            }
        }
    }
}

/// A full scalar acquired for wallet custody.
/// (´conv:wdguide:memory-key-types´)
pub struct FullScalar(ScalarOwner);

/// An x-only scalar acquired for wallet custody.
/// (´conv:wdguide:memory-key-types´)
pub struct XOnlyScalar(ScalarOwner);

/// A separate complete scalar role for construction agreement.
/// (´spec:wdguide:agreement-memory´)
pub struct AgreementScalar(ScalarOwner);

/// The exclusive native output loan of a separate protected result home.
/// (´spec:wdguide:agreement-memory´)
#[repr(transparent)]
pub struct AgreementOut<'a> {
    pointer: *mut c_uchar,
    marker: PhantomData<(&'a mut [u8; 32], Rc<()>)>,
}

/// A complete digest view for one synchronous agreement visitor.
/// (´dec:wdguide:agreement-readable-result-admission´)
pub struct AgreementResultLoan<'a> {
    bytes: &'a [u8; 32],
    non_thread_safe: PhantomData<Rc<()>>,
}

impl AgreementResultLoan<'_> {
    /// Read only the complete hashed agreement result.
    pub fn bytes(&self) -> &[u8; 32] {
        self.bytes
    }
}

/// A distinct protected home for one hashed agreement result.
/// (´spec:wdguide:agreement-memory´)
pub struct AgreementResult {
    home: Home,
    output_lent: bool,
    visited: bool,
    non_thread_safe: PhantomData<Rc<()>>,
}

impl AgreementResult {
    /// Acquire a separately charged, protected result home.
    /// # Errors
    /// Returns an owned failure when acquisition refuses.
    pub fn acquire(protection: &KeyProtection) -> Result<Self, AcquisitionFailure> {
        Ok(Self {
            home: protection
                .home
                .acquire_wallet(WalletRole::AgreementResult)
                .map_err(AcquisitionFailure)?,
            output_lent: false,
            visited: false,
            non_thread_safe: PhantomData,
        })
    }

    /// Lend the one writable native result operand after erasing its extent.
    /// # Errors
    /// Refuses a second output or an invalid mapping owner.
    pub fn output(&mut self) -> Result<AgreementOut<'_>, Error> {
        if self.output_lent {
            return Err(Error::Size);
        }
        let region = self.home.agreement_result_mut()?;
        region.fill(0);
        self.output_lent = true;
        Ok(AgreementOut {
            pointer: region.as_mut_ptr(),
            marker: PhantomData,
        })
    }

    /// Visit the complete result once; custody lends it only after native result 1 and context ending.
    /// # Errors
    /// Refuses a missing output, a second visitor or an invalid mapping owner.
    pub fn lend(
        &mut self,
        visitor: impl for<'a> FnOnce(AgreementResultLoan<'a>),
    ) -> Result<(), Error> {
        if !self.output_lent || self.visited {
            return Err(Error::Size);
        }
        let region = self.home.agreement_result_mut()?;
        self.visited = true;
        visitor(AgreementResultLoan {
            bytes: region,
            non_thread_safe: PhantomData,
        });
        Ok(())
    }

    /// Account for erasure and release of the result home.
    pub fn complete(self) -> Completion {
        self.home.wallet_complete()
    }
}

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

impl AgreementScalar {
    /// Acquire a fresh complete candidate in protected storage.
    /// # Errors
    /// Returns an owned failure when acquisition or entropy refuses.
    pub fn generate(protection: &KeyProtection) -> Result<Self, AcquisitionFailure> {
        ScalarOwner::generate(protection).map(Self)
    }

    /// Acquire an unfilled protected reception destination.
    /// # Errors
    /// Returns an owned failure when acquisition refuses.
    pub fn restoration_destination(protection: &KeyProtection) -> Result<Self, AcquisitionFailure> {
        ScalarOwner::restoration_destination(protection).map(Self)
    }

    /// Lend this destination for one exact protected reception.
    /// # Errors
    /// Refuses generated, previously lent or invalid ownership.
    pub fn inbound(&mut self) -> Result<ScalarInbound<'_>, Error> {
        self.0.inbound()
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

    /// Account for erasure and release of the scalar home.
    pub fn complete(self) -> Completion {
        self.0.home.wallet_complete()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::home::{
        establish_wallet_test, wallet_fault_test, wallet_reserved_test, wallet_unmap_attempts_test,
    };
    use crate::socket::{StdTcpReadHalf, StdTcpWriteHalf, StdUnixReadHalf, StdUnixWriteHalf};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::net::UnixStream;

    /// Report private realization geometry without constructing a native value.
    /// (´verif:wdguide:custody-native-representation´)
    /// ´test:unit:wallet-native-geometry´
    #[test]
    fn wallet_native_geometry() {
        macro_rules! report {
            ($name:literal, $kind:ty) => {
                println!(
                    "geometry.memory.{}.size={} align={}",
                    $name,
                    size_of::<$kind>(),
                    align_of::<$kind>()
                );
            };
        }
        report!("Context", Context);
        report!("Keypair", Keypair);
        report!("NativeAlignedUnit", NativeAlignedUnit);
        report!("NativeContextSeed", NativeContextSeed);
        report!("NativeSigningAux", NativeSigningAux);
    }

    fn protection() -> KeyProtection {
        establish_wallet_test(65_536).unwrap();
        KeyProtection::verify(65_536).unwrap()
    }

    fn runtime_page() -> usize {
        let output = std::process::Command::new("python3")
            .args(["-c", "import os; print(os.sysconf('SC_PAGESIZE'))"])
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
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

    fn fresh_with(protection: &KeyProtection, bytes: [u8; 32]) -> FullScalar {
        ScalarOwner::generate_with(protection, |region| {
            region.copy_from_slice(&bytes);
            Ok(())
        })
        .map(FullScalar)
        .unwrap_or_else(|failure| panic!("fresh scalar: {:?}", failure.cause()))
    }

    fn filled_xonly(protection: &KeyProtection, bytes: [u8; 32]) -> XOnlyScalar {
        let mut scalar = XOnlyScalar::restoration_destination(protection)
            .unwrap_or_else(|failure| panic!("destination: {:?}", failure.cause()));
        scalar.0.home.scalar_mut().unwrap().copy_from_slice(&bytes);
        scalar.0.received = 32;
        scalar
    }

    fn ready(future: impl Future<Output = TransferReport>) -> TransferReport {
        let mut future = std::pin::pin!(future);
        let mut context = TaskContext::from_waker(std::task::Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(report) => report,
            Poll::Pending => panic!("a std socket future cannot suspend"),
        }
    }

    fn transferred(report: TransferReport) {
        assert_eq!(report.accepted(), 32);
        assert_eq!(report.outcome(), TransferOutcome::Complete);
    }

    fn assert_child_finished(output: &std::process::Output, name: &str, case: &str) {
        let marker = format!("wallet case finished: {name}:{case}");
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|line| line == marker),
            "{name} child {case} missing marker: {output:?}"
        );
    }

    /// Concrete std streams exercise the closed leases on protected mappings.
    /// (´verif:wdguide:memory-transfer´)
    /// ´test:unit:wallet-transfer-cases´
    #[test]
    fn wallet_transfer_cases() {
        const CASES: &[&str] = &[
            "unix-out",
            "unix-in",
            "tcp-out",
            "tcp-in",
            "pieces",
            "early-close",
            "closed-peer",
            "would-block",
            "unpolled",
            "direction",
            "ownership",
        ];
        if let Ok(case) = std::env::var("WALLET_TRANSFER_CASE") {
            run_transfer_case(&case);
            println!("wallet case finished: transfer:{case}");
            return;
        }
        for case in CASES {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "wallet_key::tests::wallet_transfer_cases",
                    "--nocapture",
                ])
                .env("WALLET_TRANSFER_CASE", case)
                .output()
                .unwrap();
            assert!(result.status.success(), "{case}: {result:?}");
            assert_child_finished(&result, "transfer", case);
        }
    }

    fn run_transfer_case(case: &str) {
        let protection = protection();
        let fixture = [0x5a; 32];
        match case {
            "unix-out" => {
                let (mut local, mut peer) = UnixStream::pair().unwrap();
                let mut scalar = fresh_with(&protection, fixture);
                let mut lease = scalar.outbound().unwrap();
                let mut half = StdUnixWriteHalf::new(&mut local);
                {
                    let future = lease.write_to(&mut half);
                    let mut future = std::pin::pin!(future);
                    let mut context = TaskContext::from_waker(std::task::Waker::noop());
                    let first = future.as_mut().poll(&mut context);
                    assert_eq!(
                        first,
                        Poll::Ready(TransferReport {
                            accepted: 32,
                            outcome: TransferOutcome::Complete
                        })
                    );
                    assert_eq!(future.as_mut().poll(&mut context), first);
                }
                let mut received = [0; 32];
                peer.read_exact(&mut received).unwrap();
                assert_eq!(received, fixture);
                let replay = ready(lease.write_to(&mut half));
                assert_eq!(replay.outcome(), TransferOutcome::ProtocolMismatch);
                assert_eq!(replay.accepted(), 32);
                let _ = lease;
                assert_eq!(scalar.complete().unmap(), Release::Confirmed);
            }
            "unix-in" | "pieces" => {
                let (mut local, mut peer) = UnixStream::pair().unwrap();
                if case == "pieces" {
                    peer.write_all(&fixture[..7]).unwrap();
                    peer.write_all(&fixture[7..]).unwrap();
                } else {
                    peer.write_all(&fixture).unwrap();
                }
                let mut scalar = FullScalar::restoration_destination(&protection)
                    .unwrap_or_else(|failure| panic!("destination: {:?}", failure.cause()));
                let mut lease = scalar.inbound().unwrap();
                let mut half = StdUnixReadHalf::new(&mut local);
                transferred(ready(lease.read_from(&mut half)));
                assert_eq!(lease.progress, 32);
                let replay = ready(lease.read_from(&mut half));
                assert_eq!(replay.outcome(), TransferOutcome::ProtocolMismatch);
                assert_eq!(replay.accepted(), 32);
                let _ = lease;
                assert!(scalar.scalar_in().is_ok());
                assert_eq!(scalar.0.home.scalar_region(true).unwrap(), fixture);
                assert_eq!(scalar.complete().unmap(), Release::Confirmed);
            }
            "tcp-out" | "tcp-in" => {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let mut local = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                let (mut peer, _) = listener.accept().unwrap();
                if case == "tcp-out" {
                    let mut scalar = fresh_with(&protection, fixture);
                    let mut lease = scalar.outbound().unwrap();
                    transferred(ready(lease.write_to(&mut StdTcpWriteHalf::new(&mut local))));
                    let mut received = [0; 32];
                    peer.read_exact(&mut received).unwrap();
                    assert_eq!(received, fixture);
                    let _ = lease;
                    assert_eq!(scalar.complete().unmap(), Release::Confirmed);
                } else {
                    peer.write_all(&fixture).unwrap();
                    let mut scalar = FullScalar::restoration_destination(&protection)
                        .unwrap_or_else(|failure| panic!("destination: {:?}", failure.cause()));
                    let mut lease = scalar.inbound().unwrap();
                    transferred(ready(lease.read_from(&mut StdTcpReadHalf::new(&mut local))));
                    let _ = lease;
                    assert_eq!(scalar.0.home.scalar_region(true).unwrap(), fixture);
                    assert_eq!(scalar.complete().unmap(), Release::Confirmed);
                }
            }
            "early-close" | "would-block" => {
                let (mut local, mut peer) = UnixStream::pair().unwrap();
                peer.write_all(&fixture[..7]).unwrap();
                if case == "early-close" {
                    peer.shutdown(std::net::Shutdown::Write).unwrap();
                } else {
                    local.set_nonblocking(true).unwrap();
                }
                let mut scalar = FullScalar::restoration_destination(&protection)
                    .unwrap_or_else(|failure| panic!("destination: {:?}", failure.cause()));
                let mut lease = scalar.inbound().unwrap();
                let report = ready(lease.read_from(&mut StdUnixReadHalf::new(&mut local)));
                assert_eq!(
                    report,
                    TransferReport {
                        accepted: 7,
                        outcome: TransferOutcome::Incomplete
                    }
                );
                assert_eq!(lease.progress, 7);
                assert_eq!(lease._owner.received, 7);
                let _ = lease;
                assert!(matches!(scalar.scalar_in(), Err(Error::Size)));
                assert_eq!(scalar.complete().unmap(), Release::Confirmed);
            }
            "closed-peer" => {
                let (mut local, peer) = UnixStream::pair().unwrap();
                drop(peer);
                let mut scalar = fresh_with(&protection, fixture);
                let mut lease = scalar.outbound().unwrap();
                let report = ready(lease.write_to(&mut StdUnixWriteHalf::new(&mut local)));
                assert_eq!(
                    report,
                    TransferReport {
                        accepted: 0,
                        outcome: TransferOutcome::Incomplete
                    }
                );
                assert_eq!(lease.progress, 0);
                let _ = lease;
                assert_eq!(scalar.complete().unmap(), Release::Confirmed);
            }
            "unpolled" => {
                let (mut local, mut peer) = UnixStream::pair().unwrap();
                let mut scalar = fresh_with(&protection, fixture);
                let mut lease = scalar.outbound().unwrap();
                let mut half = StdUnixWriteHalf::new(&mut local);
                let future = lease.write_to(&mut half);
                drop(future);
                assert!(lease.invoked);
                assert_eq!(lease.progress, 0);
                let replay = ready(lease.write_to(&mut half));
                assert_eq!(
                    replay,
                    TransferReport {
                        accepted: 0,
                        outcome: TransferOutcome::ProtocolMismatch
                    }
                );
                peer.set_nonblocking(true).unwrap();
                let mut received = [0; 1];
                assert_eq!(
                    peer.read(&mut received).unwrap_err().kind(),
                    ErrorKind::WouldBlock
                );
                let _ = lease;
                assert_eq!(scalar.complete().unmap(), Release::Confirmed);
            }
            "direction" => {
                let (mut local, mut peer) = UnixStream::pair().unwrap();
                let mut fresh = fresh_with(&protection, fixture);
                fresh.0.lent = true;
                let mut wrong_in = ScalarInbound {
                    _owner: &mut fresh.0,
                    invoked: false,
                    progress: 0,
                };
                assert_eq!(
                    ready(wrong_in.read_from(&mut StdUnixReadHalf::new(&mut local))).outcome(),
                    TransferOutcome::ProtocolMismatch
                );
                let mut restoration = FullScalar::restoration_destination(&protection)
                    .unwrap_or_else(|failure| panic!("destination: {:?}", failure.cause()));
                restoration.0.lent = true;
                let mut wrong_out = ScalarOutbound {
                    _owner: &mut restoration.0,
                    invoked: false,
                    progress: 0,
                };
                assert_eq!(
                    ready(wrong_out.write_to(&mut StdUnixWriteHalf::new(&mut local))).outcome(),
                    TransferOutcome::ProtocolMismatch
                );
                peer.set_nonblocking(true).unwrap();
                let mut received = [0; 1];
                assert_eq!(
                    peer.read(&mut received).unwrap_err().kind(),
                    ErrorKind::WouldBlock
                );
                let _ = (wrong_in, wrong_out);
                assert_eq!(fresh.complete().unmap(), Release::Confirmed);
                assert_eq!(restoration.complete().unmap(), Release::Confirmed);
            }
            "ownership" => {
                let (mut local, mut peer) = UnixStream::pair().unwrap();
                let mut scalar = fresh_with(&protection, fixture);
                let mut lease = scalar.outbound().unwrap();
                wallet_fault_test("ownership");
                let report = ready(lease.write_to(&mut StdUnixWriteHalf::new(&mut local)));
                assert_eq!(
                    report,
                    TransferReport {
                        accepted: 0,
                        outcome: TransferOutcome::OwnershipRefused
                    }
                );
                peer.set_nonblocking(true).unwrap();
                let mut received = [0; 1];
                assert_eq!(
                    peer.read(&mut received).unwrap_err().kind(),
                    ErrorKind::WouldBlock
                );
                let _ = lease;
                assert_eq!(scalar.complete(), Completion::OwnershipRefused);
            }
            _ => panic!("unknown case: {case}"),
        }
    }

    /// Checked arithmetic has the same meaning for distinct declared realizations.
    /// (´dec:wdguide:memory-key-ceiling-admission´)
    /// ´test:unit:wallet-workspace-accounting´
    #[test]
    fn wallet_workspace_accounting() {
        struct Synthetic;
        impl Realization for Synthetic {
            type Unit = [u64; 1];
            type Keypair = [u32; 3];
            type Seed = [u8; 5];
            type Aux = [u16; 4];
            const CEILING_UNITS: usize = 6;
        }

        let native = Accounting::for_realization::<NativeRealization>(216).unwrap();
        assert_eq!(native.context_extent, 224);
        assert_eq!(native.keypair_offset, 224);
        assert_eq!(native.seed_offset, 320);
        assert_eq!(native.auxiliary_offset, 352);
        assert_eq!(native.total, 384);
        println!(
            "accounting.memory.context_extent={} keypair_offset={} seed_offset={} auxiliary_offset={} total={} page_charge={}",
            native.context_extent,
            native.keypair_offset,
            native.seed_offset,
            native.auxiliary_offset,
            native.total,
            native.page_charge(4096).unwrap()
        );
        assert_eq!(native.page_charge(4096), Ok(4096));
        // The aggregate is checked privately; no accounting route leaves memory (´spec:wdguide:custody-native-reservation-accounting´).
        let page = runtime_page();
        let charge = native.page_charge(page).unwrap();
        assert_eq!(charge % page, 0);
        assert_eq!(page_charge(native.total, page), Ok(charge));
        assert_eq!(page_charge(usize::MAX, page), Err(Error::Size));
        assert!(native.aligned(4096));
        assert!(matches!(
            NativeLayout::from_preallocated_size(0),
            Err(Error::Size)
        ));
        assert!(matches!(
            NativeLayout::from_preallocated_size(
                NativeRealization::CEILING_UNITS * size_of::<NativeAlignedUnit>() + 1
            ),
            Err(Error::Size)
        ));
        assert!(matches!(
            NativeLayout::from_preallocated_size(usize::MAX),
            Err(Error::Size)
        ));
        assert!(NativeLayout::from_preallocated_size(1).is_ok());
        assert!(
            NativeLayout::from_preallocated_size(
                NativeRealization::CEILING_UNITS * size_of::<NativeAlignedUnit>()
            )
            .is_ok()
        );

        let synthetic = Accounting::for_realization::<Synthetic>(17).unwrap();
        assert_eq!(synthetic.context_extent, 24);
        assert_eq!(synthetic.keypair_offset, 24);
        assert_eq!(synthetic.seed_offset, 36);
        assert_eq!(synthetic.auxiliary_offset, 42);
        assert_eq!(synthetic.total, 50);
        assert_eq!(synthetic.page_charge(64), Ok(64));
        assert!(synthetic.aligned(64));
        assert!(Accounting::for_realization::<Synthetic>(48).is_ok());
        assert!(matches!(
            Accounting::for_realization::<Synthetic>(49),
            Err(Error::Size)
        ));
        assert!(matches!(
            Accounting::for_realization::<Synthetic>(usize::MAX),
            Err(Error::Size)
        ));

        // (´verif:wdguide:memory-key-surface´) The three private roles each
        // cost exactly one page before the construction-only establishment.
        let layout = NativeLayout::from_preallocated_size(216).unwrap();
        let three_pages = page.checked_mul(3).unwrap();
        assert_eq!(
            agreement_construction_budget(&layout, page),
            Ok(three_pages)
        );
        assert_eq!(agreement_budget_from_charges([64; 3], 64), Ok(192));
        assert_eq!(agreement_budget_from_charges([0; 3], 0), Err(Error::Size));
        assert_eq!(
            agreement_budget_from_charges([64, 128, 64], 64),
            Err(Error::Size)
        );
        assert_eq!(
            agreement_budget_from_charges([64, 64, 128], 64),
            Err(Error::Size)
        );
        assert_eq!(
            agreement_budget_from_charges([128, 64, 64], 64),
            Err(Error::Size)
        );
        assert_eq!(
            agreement_budget_from_charges([usize::MAX; 3], usize::MAX),
            Err(Error::Size)
        );
        assert_eq!(agreement_construction_budget(&layout, 64), Err(Error::Size));
    }

    /// Mapping and entropy controls retain the workspace for accounted ending.
    /// (´verif:wdguide:memory-key-surface´)
    /// ´test:unit:wallet-workspace-cases´
    #[test]
    fn wallet_workspace_cases() {
        const CASES: &[&str] = &[
            "normal",
            "aggregate",
            "agreement",
            "agreement-establish-conflict",
            "agreement-budget",
            "agreement-ownership",
            "agreement-unlock",
            "agreement-unmap",
            "agreement-both",
            "budget",
            "advice",
            "partial-seed",
            "partial-aux",
            "ownership",
            "unlock",
            "unmap",
            "both",
        ];
        if let Ok(case) = std::env::var("WALLET_WORKSPACE_CASE") {
            run_workspace_case(&case);
            println!("wallet case finished: workspace:{case}");
            return;
        }
        for case in CASES {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "wallet_key::tests::wallet_workspace_cases",
                    "--nocapture",
                ])
                .env("WALLET_WORKSPACE_CASE", case)
                .output()
                .unwrap();
            assert!(result.status.success(), "{case}: {result:?}");
            assert_child_finished(&result, "workspace", case);
        }
    }

    /// Supplied input uses the same protected layout and retained completion owner.
    /// (´verif:wdguide:memory-key-conformance´)
    /// ´test:unit:memory-key-conformance-preparation´
    #[test]
    fn memory_key_conformance_preparation() {
        for case in ["supplied", "supplied-partial-seed"] {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "wallet_key::tests::wallet_workspace_cases",
                    "--nocapture",
                ])
                .env("WALLET_WORKSPACE_CASE", case)
                .output()
                .unwrap();
            assert!(result.status.success(), "{case}: {result:?}");
            assert_child_finished(&result, "workspace", case);
        }
    }

    fn run_workspace_case(case: &str) {
        let protection = protection();
        let layout = NativeLayout::from_preallocated_size(216).unwrap();
        let before = wallet_reserved_test();
        let charge = layout.accounting.page_charge(runtime_page()).unwrap();
        if case == "agreement-establish-conflict" {
            assert_eq!(
                establish_agreement_construction(&layout),
                Err(Error::Budget)
            );
            assert!(KeyProtection::verify(65_536).is_ok());
            assert_eq!(wallet_reserved_test(), before);
            return;
        }
        if case == "budget" {
            let mut owners = Vec::new();
            for _ in 0..16 {
                owners.push(full(&protection));
            }
            let failure = WalletWorkspace::acquire(&protection, &layout)
                .err()
                .unwrap();
            assert_eq!(failure.cause(), Error::Budget);
            assert_eq!(failure.complete(), Completion::NoResources);
            for owner in owners {
                assert_eq!(owner.complete().unmap(), Release::Confirmed);
            }
            assert_eq!(wallet_reserved_test(), before);
            return;
        }
        if case == "advice" {
            wallet_fault_test("advice");
            let failure = WalletWorkspace::acquire(&protection, &layout)
                .err()
                .unwrap();
            assert_eq!(failure.cause(), Error::Advice);
            assert_eq!(wallet_reserved_test(), before + charge);
            assert_eq!(
                failure.complete(),
                Completion::Erased {
                    unlock: Release::Confirmed,
                    unmap: Release::Confirmed
                }
            );
            assert_eq!(wallet_reserved_test(), before);
            return;
        }
        if case == "aggregate" {
            let first = WalletWorkspace::acquire(&protection, &layout).unwrap_or_else(|failure| {
                panic!("first workspace acquisition: {:?}", failure.cause())
            });
            let second = WalletWorkspace::acquire(&protection, &layout).unwrap_or_else(|failure| {
                panic!("second workspace acquisition: {:?}", failure.cause())
            });
            let aggregate = charge.checked_mul(2).unwrap();
            assert_eq!(
                wallet_reserved_test(),
                before.checked_add(aggregate).unwrap()
            );
            for owner in [first, second] {
                assert_eq!(
                    owner.complete(),
                    Completion::Erased {
                        unlock: Release::Confirmed,
                        unmap: Release::Confirmed,
                    }
                );
            }
            assert_eq!(wallet_reserved_test(), before);
            return;
        }
        if case == "agreement" {
            let workspace = WalletWorkspace::acquire(&protection, &layout)
                .unwrap_or_else(|failure| panic!("workspace: {:?}", failure.cause()));
            let scalar = AgreementScalar::generate(&protection)
                .unwrap_or_else(|failure| panic!("scalar: {:?}", failure.cause()));
            let mut result = AgreementResult::acquire(&protection)
                .unwrap_or_else(|failure| panic!("result: {:?}", failure.cause()));
            let page = runtime_page();
            let scalar_charge = page_charge(32, page).unwrap();
            let result_charge = page_charge(32, page).unwrap();
            let aggregate = charge
                .checked_add(scalar_charge)
                .and_then(|value| value.checked_add(result_charge))
                .unwrap();
            assert_eq!(wallet_reserved_test(), before + aggregate);
            result.home.agreement_result_mut().unwrap().fill(0xa5);
            {
                let _output = result.output().unwrap();
            }
            assert!(
                result
                    .home
                    .agreement_result_mut()
                    .unwrap()
                    .iter()
                    .all(|byte| *byte == 0)
            );
            assert!(matches!(result.output(), Err(Error::Size)));
            result.home.agreement_result_mut().unwrap().fill(0x5a);
            result
                .lend(|loan| assert!(loan.bytes().iter().all(|byte| *byte == 0x5a)))
                .unwrap();
            assert!(matches!(result.lend(|_| ()), Err(Error::Size)));
            for completion in [workspace.complete(), scalar.complete(), result.complete()] {
                assert_eq!(
                    completion,
                    Completion::Erased {
                        unlock: Release::Confirmed,
                        unmap: Release::Confirmed,
                    }
                );
            }
            assert_eq!(wallet_reserved_test(), before);
            return;
        }
        if case == "agreement-budget" {
            let owners: Vec<_> = (0..16).map(|_| full(&protection)).collect();
            let failure = AgreementResult::acquire(&protection).err().unwrap();
            assert_eq!(failure.cause(), Error::Budget);
            assert_eq!(failure.complete(), Completion::NoResources);
            for owner in owners {
                assert_eq!(owner.complete().unmap(), Release::Confirmed);
            }
            assert_eq!(wallet_reserved_test(), before);
            return;
        }
        if let Some(fault) = case.strip_prefix("agreement-") {
            let mut result = AgreementResult::acquire(&protection)
                .unwrap_or_else(|failure| panic!("result: {:?}", failure.cause()));
            let result_charge = page_charge(32, runtime_page()).unwrap();
            assert_eq!(wallet_reserved_test(), before + result_charge);
            wallet_fault_test(fault);
            if fault == "ownership" {
                assert!(matches!(result.output(), Err(Error::Process)));
            }
            let completion = result.complete();
            let expected = match fault {
                "ownership" => Completion::OwnershipRefused,
                "unlock" => Completion::Erased {
                    unlock: Release::Unconfirmed,
                    unmap: Release::Confirmed,
                },
                "unmap" => Completion::Erased {
                    unlock: Release::Confirmed,
                    unmap: Release::Unconfirmed,
                },
                "both" => Completion::Erased {
                    unlock: Release::Unconfirmed,
                    unmap: Release::Unconfirmed,
                },
                _ => panic!("unknown agreement fault: {fault}"),
            };
            assert_eq!(completion, expected);
            if matches!(fault, "ownership" | "unmap" | "both") {
                assert_eq!(wallet_reserved_test(), before + result_charge);
            } else {
                assert_eq!(wallet_reserved_test(), before);
            }
            return;
        }
        let mut workspace = WalletWorkspace::acquire(&protection, &layout)
            .unwrap_or_else(|failure| panic!("workspace acquisition: {:?}", failure.cause()));
        assert_eq!(wallet_reserved_test(), before + charge);
        match case {
            "supplied" => {
                let expected = [0x5a; 32];
                workspace.home.workspace_mut().unwrap()[..layout.accounting.total].fill(0xa5);
                let (context, seed, auxiliary, keypair) = workspace
                    .prepare_with_supplied_auxiliary(&expected)
                    .unwrap();
                let base = context.pointer.as_ptr() as usize;
                assert_eq!(seed.pointer as usize - base, layout.accounting.seed_offset);
                assert_eq!(
                    auxiliary.pointer as usize - base,
                    layout.accounting.auxiliary_offset
                );
                assert_eq!(
                    keypair.pointer.as_ptr() as usize - base,
                    layout.accounting.keypair_offset
                );
                let _ = auxiliary.into_ecdsa();
                let bytes = workspace.home.workspace_mut().unwrap();
                assert!(
                    bytes[..layout.accounting.context_extent]
                        .iter()
                        .all(|byte| *byte == 0)
                );
                assert!(
                    bytes[layout.accounting.keypair_offset..layout.accounting.seed_offset]
                        .iter()
                        .all(|byte| *byte == 0)
                );
                assert!(
                    bytes[layout.accounting.seed_offset..layout.accounting.auxiliary_offset]
                        .iter()
                        .any(|byte| *byte != 0)
                );
                assert!(
                    bytes[layout.accounting.auxiliary_offset
                        ..layout.accounting.auxiliary_offset + expected.len()]
                        == expected
                );
                let (_, _, auxiliary, _) = workspace
                    .prepare_with_supplied_auxiliary(&expected)
                    .unwrap();
                let _ = auxiliary.into_bip340();
            }
            "supplied-partial-seed" => {
                let expected = [0x5a; 32];
                assert!(matches!(
                    workspace.prepare_with_supplied_auxiliary_from(&expected, |bytes| {
                        bytes[..7].fill(0x5a);
                        Err(Error::Entropy)
                    }),
                    Err(Error::Entropy)
                ));
                let bytes = workspace.home.workspace_mut().unwrap();
                assert!(
                    bytes[layout.accounting.auxiliary_offset
                        ..layout.accounting.auxiliary_offset + expected.len()]
                        .iter()
                        .all(|byte| *byte == 0)
                );
                assert!(workspace.prepare().is_ok());
            }
            "normal" => {
                workspace.home.workspace_mut().unwrap()[..layout.accounting.total].fill(0xa5);
                {
                    let parts = workspace.prepare().unwrap();
                    let (context, seed, auxiliary, mut keypair) = parts.into_parts();
                    assert_eq!(
                        context.pointer.as_ptr() as usize % align_of::<NativeAlignedUnit>(),
                        0
                    );
                    assert_eq!(
                        seed.pointer as usize - context.pointer.as_ptr() as usize,
                        layout.accounting.seed_offset
                    );
                    assert_eq!(
                        auxiliary.pointer as usize - context.pointer.as_ptr() as usize,
                        layout.accounting.auxiliary_offset
                    );
                    assert_eq!(
                        keypair.pointer.as_ptr() as usize - context.pointer.as_ptr() as usize,
                        layout.accounting.keypair_offset
                    );
                    println!(
                        "mapping.memory.context_alignment={} keypair_offset={} seed_offset={} auxiliary_offset={}",
                        context.pointer.as_ptr() as usize % align_of::<NativeAlignedUnit>(),
                        layout.accounting.keypair_offset,
                        layout.accounting.seed_offset,
                        layout.accounting.auxiliary_offset
                    );
                    let _ = keypair.output();
                    let _ = keypair.input();
                    let _ = auxiliary.into_bip340();
                }
                let bytes = workspace.home.workspace_mut().unwrap();
                assert!(
                    bytes[..layout.accounting.context_extent]
                        .iter()
                        .all(|byte| *byte == 0)
                );
                assert!(
                    bytes[layout.accounting.keypair_offset..layout.accounting.seed_offset]
                        .iter()
                        .all(|byte| *byte == 0)
                );
                let (_, _, auxiliary, _) = workspace.prepare().unwrap().into_parts();
                let _ = auxiliary.into_ecdsa();
            }
            "partial-seed" => {
                assert!(matches!(
                    workspace.prepare_with(
                        |bytes| {
                            bytes[..7].fill(0x5a);
                            Err(Error::Entropy)
                        },
                        |_| Ok(())
                    ),
                    Err(Error::Entropy)
                ));
                assert!(workspace.prepare().is_ok());
            }
            "partial-aux" => {
                assert!(matches!(
                    workspace.prepare_with(
                        |_| Ok(()),
                        |bytes| {
                            bytes[..7].fill(0x5a);
                            Err(Error::Entropy)
                        }
                    ),
                    Err(Error::Entropy)
                ));
                assert!(workspace.prepare().is_ok());
            }
            "ownership" | "unlock" | "unmap" | "both" => wallet_fault_test(case),
            _ => panic!("unknown case: {case}"),
        }
        let answer = workspace.complete();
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
            "both" => Completion::Erased {
                unlock: Release::Unconfirmed,
                unmap: Release::Unconfirmed,
            },
            _ => Completion::Erased {
                unlock: Release::Confirmed,
                unmap: Release::Confirmed,
            },
        };
        assert_eq!(answer, expected);
        if matches!(case, "ownership" | "unmap" | "both") {
            assert_eq!(wallet_reserved_test(), before + charge);
        } else {
            assert_eq!(wallet_reserved_test(), before);
        }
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
            println!("wallet case finished: key:{case}");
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
            assert_child_finished(&result, "key", case);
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
