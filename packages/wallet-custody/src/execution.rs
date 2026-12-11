use core::ffi::{c_int, c_uchar, c_uint};
use std::{alloc::Layout, future::Future, mem::MaybeUninit};

use secp256k1_sys::{NonceFn, PublicKey, Signature, XOnlyPublicKey};
use wallet_descriptor_types::{Descriptor, KeyType};
use wallet_secret_memory::{
    Error,
    socket::{SocketReadHalf, SocketWriteHalf},
    wallet_key::{
        AcquisitionFailure, Bip340AuxIn, Completion, ContextAllocation, ContextIn, ContextInOut,
        ContextSeedIn, EcdsaAdditionalIn, FullScalar, KeyProtection, KeypairIn, KeypairOut,
        NativeContext, NativeLayout, Release, ScalarIn, ScalarInbound, ScalarOutbound,
        TransferReport, WalletWorkspace, XOnlyScalar,
    },
};

use crate::transitions::{RestRef, Transition, WorkKind, carrier_associated};

// SAFETY: These declarations name only the selected closed native roster and call nothing. Their C signatures, link names, pointer element types and transparent operand argument and return representations must agree with the selected binding and headers before use. Each separately admitted caller must establish valid aligned backing, initialized inputs and valid writable output extents, the fixed lengths and flags, null exclusions except unused parity, disjoint message and signature buffers and all other required nonoverlap. Owners retain backing and exclude conflicting access throughout each loan; the returned context handle remains tied to its allocation until destruction returns, and keypair input follows successful initialization. The selected build is without VERIFY on the examined 64-bit backends. Dependency fault callbacks must not return or resume use, and their panic and termination evidence remains owed. The declared non-null context return relies on the fixed valid flags and on these callbacks not returning. This declaration supplies no call, static-read, representation or execution permission.
// (´cav:wdguide:custody-native-declaration´)
#[expect(unsafe_code, reason = "closed custody native declarations")]
unsafe extern "C" {
    #[link_name = "rustsecp256k1_v0_14_context_preallocated_size"]
    fn context_preallocated_size(flags: c_uint) -> usize;
    #[link_name = "rustsecp256k1_v0_14_context_preallocated_create"]
    fn context_preallocated_create<'a>(
        allocation: ContextAllocation<'a>,
        flags: c_uint,
    ) -> NativeContext<'a>;
    #[link_name = "rustsecp256k1_v0_14_context_randomize"]
    fn context_randomize<'a>(context: ContextInOut<'a>, seed: ContextSeedIn<'a>) -> c_int;
    #[link_name = "rustsecp256k1_v0_14_context_preallocated_destroy"]
    fn context_preallocated_destroy<'a>(context: NativeContext<'a>);
    #[link_name = "rustsecp256k1_v0_14_ec_seckey_verify"]
    fn ec_seckey_verify<'a, 'b>(context: ContextIn<'a>, scalar: ScalarIn<'b>) -> c_int;
    #[link_name = "rustsecp256k1_v0_14_ec_pubkey_parse"]
    fn ec_pubkey_parse<'a>(
        context: ContextIn<'a>,
        output: *mut PublicKey,
        input: *const c_uchar,
        input_len: usize,
    ) -> c_int;
    #[link_name = "rustsecp256k1_v0_14_ec_pubkey_create"]
    fn ec_pubkey_create<'a, 'b>(
        context: ContextIn<'a>,
        output: *mut PublicKey,
        scalar: ScalarIn<'b>,
    ) -> c_int;
    #[link_name = "rustsecp256k1_v0_14_ec_pubkey_serialize"]
    fn ec_pubkey_serialize<'a>(
        context: ContextIn<'a>,
        output: *mut c_uchar,
        output_len: *mut usize,
        input: *const PublicKey,
        flags: c_uint,
    ) -> c_int;
    #[link_name = "rustsecp256k1_v0_14_xonly_pubkey_parse"]
    fn xonly_pubkey_parse<'a>(
        context: ContextIn<'a>,
        output: *mut XOnlyPublicKey,
        input: *const c_uchar,
    ) -> c_int;
    #[link_name = "rustsecp256k1_v0_14_keypair_create"]
    fn keypair_create<'a, 'b, 'c>(
        context: ContextIn<'a>,
        output: KeypairOut<'b>,
        scalar: ScalarIn<'c>,
    ) -> c_int;
    #[link_name = "rustsecp256k1_v0_14_keypair_xonly_pub"]
    fn keypair_xonly_pub<'a, 'b>(
        context: ContextIn<'a>,
        output: *mut XOnlyPublicKey,
        parity: *mut c_int,
        keypair: KeypairIn<'b>,
    ) -> c_int;
    #[link_name = "rustsecp256k1_v0_14_xonly_pubkey_serialize"]
    fn xonly_pubkey_serialize<'a>(
        context: ContextIn<'a>,
        output: *mut c_uchar,
        input: *const XOnlyPublicKey,
    ) -> c_int;
    #[link_name = "rustsecp256k1_v0_14_ecdsa_sign"]
    fn ecdsa_sign<'a, 'b, 'c>(
        context: ContextIn<'a>,
        output: *mut Signature,
        message: *const c_uchar,
        scalar: ScalarIn<'b>,
        nonce: NonceFn,
        additional: EcdsaAdditionalIn<'c>,
    ) -> c_int;
    #[link_name = "rustsecp256k1_v0_14_nonce_function_rfc6979"]
    static nonce_function_rfc6979: NonceFn;
    #[link_name = "rustsecp256k1_v0_14_ecdsa_signature_serialize_compact"]
    fn ecdsa_signature_serialize_compact<'a>(
        context: ContextIn<'a>,
        output: *mut c_uchar,
        input: *const Signature,
    ) -> c_int;
    #[link_name = "rustsecp256k1_v0_14_schnorrsig_sign32"]
    fn schnorrsig_sign32<'a, 'b, 'c>(
        context: ContextIn<'a>,
        output: *mut c_uchar,
        message: *const c_uchar,
        keypair: KeypairIn<'b>,
        auxiliary: Bip340AuxIn<'c>,
    ) -> c_int;
}

#[expect(unsafe_code, reason = "fixed native context size query")]
#[allow(
    clippy::let_and_return,
    reason = "the admitted query site returns its named bytes binding"
)]
fn native_context_size() -> usize {
    // SAFETY: This calls only the admitted context-size declaration with the binding's fixed NONE flag, which corresponds to the header's SECP256K1_CONTEXT_NONE, and relies on the declaration's agreement with the linked archive. It receives no pointer or secret, writes no caller buffer, reads no static and creates no native context lifetime. With this flag the selected implementation takes neither flag-error branch, so no callback runs. A Rust panic from the binding's extern C callback cannot unwind into C: it aborts at that boundary under panic=unwind or directly under panic=abort. The sole production caller native_layout passes the result directly to NativeLayout::from_preallocated_size; zero or a layout disagreement is a definition defect, never a substitute size.
    // (´cav:wdguide:custody-native-query´)
    let bytes = unsafe { context_preallocated_size(secp256k1_sys::SECP256K1_START_NONE) };
    bytes
}

fn native_layout() -> Result<NativeLayout, Error> {
    NativeLayout::from_preallocated_size(native_context_size())
}

enum ReservationCause {
    Configuration,
    Allowance,
    Protection,
    Defect(Error),
}

struct WorkspaceEntry {
    slot: usize,
    context: ContextStateGuard,
    owner: WalletWorkspace,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContextState {
    Fresh,
    Creating,
    Live,
    Randomizing,
    Randomized,
    ScalarChecking,
    ScalarChecked,
    PublicCreating,
    PublicCreated,
    PublicRefused,
    PublicSerializing,
    PublicSerialized,
    Destroying,
    Ended,
}

struct ContextStateGuard {
    state: ContextState,
}

impl ContextStateGuard {
    fn new() -> Self {
        Self {
            state: ContextState::Fresh,
        }
    }

    fn require_fresh(&self) {
        if self.state != ContextState::Fresh {
            std::process::abort();
        }
    }

    fn require_ended(&self) {
        if !matches!(self.state, ContextState::Fresh | ContextState::Ended) {
            std::process::abort();
        }
    }
}

impl Drop for ContextStateGuard {
    fn drop(&mut self) {
        self.require_ended();
    }
}

struct ContextSession<'a> {
    context: Option<NativeContext<'a>>,
    state: &'a mut ContextStateGuard,
}

struct CreatedPublic {
    slot: MaybeUninit<PublicKey>,
}

fn classify_public_create(result: c_int) -> Option<bool> {
    match result {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn serialized_public_complete(result: c_int, length: usize) -> bool {
    result == 1 && length == 33
}

impl<'a> ContextSession<'a> {
    fn new(state: &'a mut ContextStateGuard) -> Self {
        if state.state != ContextState::Fresh {
            std::process::abort();
        }
        Self {
            context: None,
            state,
        }
    }

    #[expect(unsafe_code, reason = "owned preallocated context creation")]
    fn create(&mut self, allocation: ContextAllocation<'a>) {
        if self.state.state != ContextState::Fresh || self.context.is_some() {
            std::process::abort();
        }
        self.state.state = ContextState::Creating;
        let flags = secp256k1_sys::SECP256K1_START_NONE;
        // SAFETY: The fixed flags are the binding's NONE value used by the actual query for this allocation. The sole caller ReservationBatch::exercise_contexts supplied ContextAllocation from a successfully prepared, owned WalletWorkspace with live writable contiguous backing of sufficient extent and alignment. The context extent is exclusively lent, with no overlapping access, fork or invalidation. The retained workspace account and armed ContextSession guard withhold reuse and completion from creation entry until destruction of the returned handle returns. Declaration and selected archive agreement, ordinary initialization and non-returning default fault handling are required; with valid flags and backing the returned pointer is non-null. No null fallback or other context operation is supplied.
        // (´cav:wdguide:custody-native-context-create´)
        let context = unsafe { context_preallocated_create(allocation, flags) };
        self.context = Some(context);
        self.state.state = ContextState::Live;
    }

    #[expect(unsafe_code, reason = "owned context randomization")]
    fn randomize(&mut self, seed: ContextSeedIn<'_>) {
        if self.state.state != ContextState::Live {
            std::process::abort();
        }
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        self.state.state = ContextState::Randomizing;
        let context = handle.in_out();
        // SAFETY: The sole caller ReservationBatch::exercise_contexts supplies the fresh initialized seed from the same successfully prepared, owned workspace as this session's successfully created proper live context. context is the exclusive loan from the retained NativeContext::in_out; seed is a non-null ContextSeedIn covering the header's full 32-byte input in a disjoint region. Both regions remain backed in the current process throughout the call, with no overlapping access, fork, preparation, completion or other native work. The callbacks are unchanged, the account is Randomizing, and the handle and workspace remain retained until destruction returns. C reads the seed without retaining its pointer; custody extracts no pointer or byte copy. Declaration and selected archive agreement, the without-VERIFY build and non-returning default fault handling are required. Only result 1 records Randomized; no other result permits continuation or cleanup. No key use or further operation is supplied.
        // (´cav:wdguide:custody-native-randomize´)
        let result = unsafe { context_randomize(context, seed) };
        if result != 1 {
            std::process::abort();
        }
        self.state.state = ContextState::Randomized;
    }

    #[expect(unsafe_code, reason = "owned protected scalar validation")]
    fn verify_scalar(&mut self, owner: &FullScalar) -> Result<bool, Error> {
        if self.state.state != ContextState::Randomized || self.context.is_none() {
            std::process::abort();
        }
        let scalar = owner.scalar_in()?;
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        self.state.state = ContextState::ScalarChecking;
        let context = handle.input();
        // SAFETY: The sole caller ReservationBatch::exercise_contexts retains the complete generated FullScalar and this session's successfully created and randomized live context in the current process. context is borrowed through NativeContext::input with unchanged callbacks; scalar is the checked non-null ScalarIn from FullScalar::scalar_in covering the initialized readable 32-byte field. Their protected backing is disjoint and remains live with no mutation, release, fork, conflicting access or other native work throughout the call and loans. The account is ScalarChecking and retains both owners until the call returns; the context remains owned until destruction returns. C retains neither input pointer and writes no caller output buffer. Declaration and selected archive agreement, the without-VERIFY build, the all-return residue account and non-returning default fault handling are required. Only ordinary 0 or 1 records ScalarChecked; neither result supplies derivation, signing or a live wallet key.
        // (´cav:wdguide:custody-native-scalar-check´)
        let result = unsafe { ec_seckey_verify(context, scalar) };
        if result != 0 && result != 1 {
            std::process::abort();
        }
        self.state.state = ContextState::ScalarChecked;
        Ok(result == 1)
    }

    #[expect(unsafe_code, reason = "owned protected public key creation")]
    fn create_public(&mut self, owner: &FullScalar) -> Result<Option<CreatedPublic>, Error> {
        if self.state.state != ContextState::ScalarChecked || self.context.is_none() {
            std::process::abort();
        }
        let scalar = owner.scalar_in()?;
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        let mut slot = MaybeUninit::<PublicKey>::uninit();
        let output = slot.as_mut_ptr();
        let context = handle.input();
        self.state.state = ContextState::PublicCreating;
        // SAFETY: The sole caller ReservationBatch::exercise_contexts retains the same complete FullScalar that returned valid and this session's successfully created and randomized live context in the current process. context is borrowed through NativeContext::input with unchanged callbacks; scalar is the checked non-null ScalarIn from FullScalar::scalar_in covering its initialized readable 32-byte field. output comes from the private MaybeUninit<PublicKey> slot and is non-null, aligned and writable for the binding's full PublicKey extent; no initialized Rust PublicKey is assumed. The three backing regions are disjoint and remain live with no conflicting access, input mutation, fork, invalidation, completion or other native work throughout the call. The account is PublicCreating; both protected owners remain retained until actual ending and the context remains owned until destruction returns. C retains no pointer. Only result 1 permits serialization of this output; result 0 leaves no usable public object and no retry, and any other result aborts. Declaration and selected archive agreement, the without-VERIFY build, the all-return residue account and non-returning default fault handling are required. No descriptor, key use or production permission follows.
        // (´cav:wdguide:custody-native-pubkey-create´)
        let result = unsafe { ec_pubkey_create(context, output, scalar) };
        match classify_public_create(result) {
            Some(true) => {
                self.state.state = ContextState::PublicCreated;
                Ok(Some(CreatedPublic { slot }))
            }
            Some(false) => {
                self.state.state = ContextState::PublicRefused;
                Ok(None)
            }
            None => std::process::abort(),
        }
    }

    #[expect(unsafe_code, reason = "owned compressed public key serialization")]
    fn serialize_public(&mut self, created: CreatedPublic) -> [u8; 33] {
        if self.state.state != ContextState::PublicCreated {
            std::process::abort();
        }
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        let input = created.slot.as_ptr();
        let mut compressed = [0u8; 33];
        let mut length = compressed.len();
        let output = compressed.as_mut_ptr();
        let output_len = &mut length;
        let flags = secp256k1_sys::SECP256K1_SER_COMPRESSED;
        let context = handle.input();
        self.state.state = ContextState::PublicSerializing;
        // SAFETY: The sole caller ReservationBatch::exercise_contexts supplies the CreatedPublic produced only by result 1 of this path's creation and retains this session's proper live context with unchanged callbacks in the current process. context is borrowed through NativeContext::input; input is the non-null aligned pointer to that unchanged initialized PublicKey in its retained private slot. output is a distinct writable 33-byte array and output_len points to a separate aligned writable usize initialized to that exact capacity. flags is the binding's SECP256K1_SER_COMPRESSED. All extents remain backed for the call with no overlapping access, input mutation, fork, invalidation, completion or other native work. The account is PublicSerializing; C retains no pointer and the context remains owned until destruction returns. Declaration and selected archive agreement, the without-VERIFY build, the all-return account and non-returning default fault handling are required. Only result 1 and the exact output length permit inspecting the compressed public bytes; any disagreement aborts with no partial output or completion claim. No descriptor correspondence, signing or production permission follows.
        // (´cav:wdguide:custody-native-pubkey-serialize´)
        let result = unsafe { ec_pubkey_serialize(context, output, output_len, input, flags) };
        if !serialized_public_complete(result, length) {
            std::process::abort();
        }
        self.state.state = ContextState::PublicSerialized;
        compressed
    }

    #[expect(unsafe_code, reason = "owned preallocated context destruction")]
    fn destroy(mut self) {
        if !matches!(
            self.state.state,
            ContextState::Randomized
                | ContextState::ScalarChecked
                | ContextState::PublicRefused
                | ContextState::PublicSerialized
        ) {
            std::process::abort();
        }
        self.state.state = ContextState::Destroying;
        let Some(context) = self.context.take() else {
            std::process::abort();
        };
        // SAFETY: This consumes the sole NativeContext returned by this session's successful preallocated creation, with unchanged callbacks and live retained backing in the current process. The sole caller ReservationBatch::exercise_contexts has ended all other loans and native work; there is no conflicting access, fork or invalidation. The retained account is Destroying and prevents reuse, erasure or release until this call returns. The context is proper, not static, cloned, already destroyed or allocated by another constructor. Declaration and selected archive agreement and non-returning default fault handling are required. Only ordinary return records Ended; no retry or cleanup claim follows a callback, panic or non-return.
        // (´cav:wdguide:custody-native-context-destroy´)
        unsafe { context_preallocated_destroy(context) };
        self.state.state = ContextState::Ended;
    }
}

impl Drop for ContextSession<'_> {
    fn drop(&mut self) {
        if self.state.state != ContextState::Ended {
            std::process::abort();
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy)]
enum ContextFault {
    None,
    PanicAfterLive,
    ForgetAfterLive,
    PanicAfterRandomized,
    ForgetAfterRandomized,
}

#[cfg(test)]
thread_local! {
    static CONTEXT_FAULT: std::cell::Cell<ContextFault> = const { std::cell::Cell::new(ContextFault::None) };
}

#[cfg(test)]
fn select_context_fault(fault: ContextFault) {
    CONTEXT_FAULT.set(fault);
}

struct FailedEntry {
    slot: usize,
    owner: AcquisitionFailure,
}

struct CompletionAccount {
    slot: usize,
    completion: Completion,
}

struct ReservationBatch {
    workspaces: Vec<WorkspaceEntry>,
    failed: Option<FailedEntry>,
    accounts: Vec<CompletionAccount>,
    cause: Option<ReservationCause>,
    source: Option<Error>,
}

struct ReservationEnding {
    cause: Option<ReservationCause>,
    source: Option<Error>,
    accounts: Vec<CompletionAccount>,
    unconfirmed: bool,
}

enum ScalarAcquisition {
    NotAttempted,
    VerificationFailed(Error),
    Acquired(FullScalar),
    AcquisitionFailed(AcquisitionFailure),
}

// The batch drops first, so an unfinished context aborts before the scalar can fall back to Drop (´alg:wdguide:custody-native-scalar-check´).
struct ScalarConstruction {
    batch: ReservationBatch,
    scalar: ScalarAcquisition,
}

struct ScalarConstructionEnding {
    batch: ReservationEnding,
    scalar_source: Option<Error>,
    scalar_completion: Option<Completion>,
    public: Result<PublicConstruction, Error>,
}

#[derive(Default)]
struct PublicConstruction {
    validity: Option<bool>,
    created: Option<bool>,
    compressed: Option<[u8; 33]>,
}

impl ScalarConstruction {
    fn exercise(&mut self) -> Result<PublicConstruction, Error> {
        match &self.scalar {
            ScalarAcquisition::Acquired(owner) => self.batch.exercise_contexts(Some(owner)),
            _ => Ok(PublicConstruction::default()),
        }
    }

    fn complete(self, public: Result<PublicConstruction, Error>) -> ScalarConstructionEnding {
        let batch = self.batch.complete();
        let (scalar_source, scalar_completion) = match self.scalar {
            ScalarAcquisition::NotAttempted => (None, None),
            ScalarAcquisition::VerificationFailed(error) => (Some(error), None),
            ScalarAcquisition::Acquired(owner) => (None, Some(owner.complete())),
            ScalarAcquisition::AcquisitionFailed(owner) => {
                (Some(owner.cause()), Some(owner.complete()))
            }
        };
        ScalarConstructionEnding {
            batch,
            scalar_source,
            scalar_completion,
            public,
        }
    }
}

impl ReservationBatch {
    // Reserve room for every attempted owner and ending before touching protected memory (´alg:wdguide:custody-native-reservation´).
    fn acquire(signing_request_slots: u32, durable_operation_slots: u32, budget: usize) -> Self {
        let mut batch = Self {
            workspaces: Vec::new(),
            failed: None,
            accounts: Vec::new(),
            cause: None,
            source: None,
        };
        if durable_operation_slots == 0 {
            batch.cause = Some(ReservationCause::Configuration);
            return batch;
        }
        let count = signing_request_slots
            .checked_add(1)
            .and_then(|count| usize::try_from(count).ok());
        let Some(count) = count else {
            batch.cause = Some(ReservationCause::Configuration);
            return batch;
        };
        if Layout::array::<WorkspaceEntry>(count).is_err()
            || Layout::array::<CompletionAccount>(count).is_err()
        {
            batch.cause = Some(ReservationCause::Configuration);
            return batch;
        }
        if batch.workspaces.try_reserve_exact(count).is_err()
            || batch.accounts.try_reserve_exact(count).is_err()
        {
            batch.cause = Some(ReservationCause::Allowance);
            return batch;
        }
        let protection = match KeyProtection::verify(budget) {
            Ok(protection) => protection,
            Err(error) => {
                batch.cause = Some(ReservationCause::from_verification(error));
                batch.source = Some(error);
                return batch;
            }
        };
        let layout = match native_layout() {
            Ok(layout) => layout,
            Err(error) => {
                batch.cause = Some(ReservationCause::Defect(error));
                batch.source = Some(error);
                return batch;
            }
        };
        for slot in 0..count {
            match WalletWorkspace::acquire(&protection, &layout) {
                Ok(owner) => batch.workspaces.push(WorkspaceEntry {
                    slot,
                    context: ContextStateGuard::new(),
                    owner,
                }),
                Err(owner) => {
                    let error = owner.cause();
                    batch.cause = Some(ReservationCause::from_acquisition(error));
                    batch.source = Some(error);
                    batch.failed = Some(FailedEntry { slot, owner });
                    break;
                }
            }
        }
        batch
    }

    fn exercise_contexts(
        &mut self,
        scalar: Option<&FullScalar>,
    ) -> Result<PublicConstruction, Error> {
        if self.cause.is_some() {
            return Ok(PublicConstruction::default());
        }
        if scalar.is_some() && self.workspaces.len() != 1 {
            std::process::abort();
        }
        let mut report = PublicConstruction::default();
        for entry in &mut self.workspaces {
            entry.context.require_fresh();
            let prepared = entry.owner.prepare()?;
            let (allocation, seed, auxiliary, keypair) = prepared.into_parts();
            let _ = (auxiliary, keypair);
            let mut session = ContextSession::new(&mut entry.context);
            session.create(allocation);
            #[cfg(test)]
            match CONTEXT_FAULT.get() {
                ContextFault::None => {}
                ContextFault::PanicAfterLive => panic!("context fault after live"),
                ContextFault::ForgetAfterLive => {
                    std::mem::forget(session);
                    return Ok(PublicConstruction::default());
                }
                ContextFault::PanicAfterRandomized | ContextFault::ForgetAfterRandomized => {}
            }
            session.randomize(seed);
            #[cfg(test)]
            match CONTEXT_FAULT.get() {
                ContextFault::None
                | ContextFault::PanicAfterLive
                | ContextFault::ForgetAfterLive => {}
                ContextFault::PanicAfterRandomized => panic!("context fault after randomized"),
                ContextFault::ForgetAfterRandomized => {
                    std::mem::forget(session);
                    return Ok(PublicConstruction::default());
                }
            }
            let checked = match scalar {
                Some(owner) => match session.verify_scalar(owner) {
                    Ok(valid) => Some(valid),
                    Err(error) => {
                        session.destroy();
                        return Err(error);
                    }
                },
                None => None,
            };
            if let Some(valid) = checked {
                report.validity = Some(valid);
                if valid {
                    let Some(owner) = scalar else {
                        std::process::abort();
                    };
                    match session.create_public(owner) {
                        Ok(Some(created)) => {
                            report.created = Some(true);
                            report.compressed = Some(session.serialize_public(created));
                        }
                        Ok(None) => {
                            report.created = Some(false);
                        }
                        Err(error) => {
                            session.destroy();
                            return Err(error);
                        }
                    }
                }
            }
            session.destroy();
            if matches!(report.validity, Some(false)) || matches!(report.created, Some(false)) {
                break;
            }
        }
        Ok(report)
    }

    fn complete(self) -> ReservationEnding {
        let mut ending = ReservationEnding {
            cause: self.cause,
            source: self.source,
            accounts: self.accounts,
            unconfirmed: false,
        };
        for entry in self.workspaces {
            entry.context.require_ended();
            ending.record(entry.slot, entry.owner.complete());
        }
        if let Some(entry) = self.failed {
            ending.record(entry.slot, entry.owner.complete());
        }
        ending
    }
}

impl ReservationEnding {
    fn record(&mut self, slot: usize, completion: Completion) {
        self.unconfirmed |= completion_unconfirmed(completion);
        self.accounts.push(CompletionAccount { slot, completion });
    }
}

impl ReservationCause {
    fn from_verification(error: Error) -> Self {
        match error {
            Error::Size | Error::Entropy => Self::Defect(error),
            _ => Self::Protection,
        }
    }

    fn from_acquisition(error: Error) -> Self {
        match error {
            Error::Budget => Self::Allowance,
            Error::Size | Error::Entropy => Self::Defect(error),
            _ => Self::Protection,
        }
    }
}

fn completion_unconfirmed(completion: Completion) -> bool {
    match completion {
        Completion::NoResources => false,
        Completion::OwnershipRefused => true,
        Completion::Erased { unlock, unmap } => {
            unlock == Release::Unconfirmed || unmap == Release::Unconfirmed
        }
    }
}

pub(crate) enum ScalarOwnerRef<'a> {
    Full(&'a mut FullScalar),
    XOnly(&'a mut XOnlyScalar),
}

impl ScalarOwnerRef<'_> {
    fn key_type(&self) -> KeyType {
        match self {
            Self::Full(_) => KeyType::FullV1,
            Self::XOnly(_) => KeyType::XOnlyV1,
        }
    }
}

/// A sealed outbound row for one retained custody operation.
/// (´sig:wdguide:custody-native-carriers´)
pub struct SealedRow<'loan> {
    lease: ScalarOutbound<'loan>,
    _descriptor: Descriptor,
    _reference: RestRef,
}

impl<'loan> SealedRow<'loan> {
    pub(crate) fn new(
        transition: &Transition,
        reference: RestRef,
        descriptor: Descriptor,
        owner: ScalarOwnerRef<'loan>,
    ) -> Option<Self> {
        if owner.key_type() != descriptor.key_type()
            || !carrier_associated(transition, reference, descriptor, WorkKind::Insert)
        {
            return None;
        }
        let lease = match owner {
            ScalarOwnerRef::Full(owner) => owner.outbound().ok()?,
            ScalarOwnerRef::XOnly(owner) => owner.outbound().ok()?,
        };
        Some(Self {
            lease,
            _descriptor: descriptor,
            _reference: reference,
        })
    }

    /// Begin the retained row's single-use outbound transfer.
    /// (´sig:wdguide:custody-native-carriers´)
    pub fn write_to<'b, H: SocketWriteHalf>(
        &'b mut self,
        half: &'b mut H,
    ) -> impl Future<Output = TransferReport> + 'b
    where
        'loan: 'b,
    {
        self.lease.write_to(half)
    }
}

/// A protected inbound destination for one retained custody operation.
/// (´sig:wdguide:custody-native-carriers´)
pub struct ProtectedSink<'loan> {
    lease: ScalarInbound<'loan>,
    _descriptor: Descriptor,
    _reference: RestRef,
}

impl<'loan> ProtectedSink<'loan> {
    pub(crate) fn new(
        transition: &Transition,
        reference: RestRef,
        descriptor: Descriptor,
        owner: ScalarOwnerRef<'loan>,
    ) -> Option<Self> {
        if owner.key_type() != descriptor.key_type()
            || !(carrier_associated(transition, reference, descriptor, WorkKind::Load)
                || carrier_associated(transition, reference, descriptor, WorkKind::ResolveCreation))
        {
            return None;
        }
        let lease = match owner {
            ScalarOwnerRef::Full(owner) => owner.inbound().ok()?,
            ScalarOwnerRef::XOnly(owner) => owner.inbound().ok()?,
        };
        Some(Self {
            lease,
            _descriptor: descriptor,
            _reference: reference,
        })
    }

    /// Begin the retained destination's single-use inbound transfer.
    /// (´sig:wdguide:custody-native-carriers´)
    pub fn read_from<'b, H: SocketReadHalf>(
        &'b mut self,
        half: &'b mut H,
    ) -> impl Future<Output = TransferReport> + 'b
    where
        'loan: 'b,
    {
        self.lease.read_from(half)
    }
}

#[cfg(test)]
mod representation;

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use wallet_secret_memory::credential::OperationsProtection;

    /// Accept the actual fixed-flag query through the private checked layout.
    /// (´verif:wdguide:custody-native-query´)
    /// ´test:unit:custody-native-query´
    #[test]
    fn custody_native_query() {
        assert_eq!(native_layout().err(), None);
    }

    /// Real protected reservations keep every owner and its original refusal.
    /// (´verif:wdguide:custody-native-reservation´)
    /// ´test:unit:custody-native-reservation-cases´
    #[test]
    fn custody_native_reservation_cases() {
        const CASES: &[&str] = &[
            "serial",
            "signing",
            "exhausted",
            "zero-durable",
            "overflow",
            "missing-budget",
            "different-budget",
        ];
        if let Ok(case) = std::env::var("CUSTODY_RESERVATION_CASE") {
            let budget: usize = std::env::var("CUSTODY_RESERVATION_BUDGET")
                .unwrap()
                .parse()
                .unwrap();
            let marker = format!("custody reservation case finished: {case}");
            if case != "missing-budget" {
                OperationsProtection::for_credential().unwrap();
            }
            std::thread::spawn(move || run_reservation_case(&case, budget))
                .join()
                .unwrap();
            println!("{marker}");
            return;
        }
        let budget = two_page_budget();
        for case in CASES {
            let output = labelled_child(
                "execution::tests::custody_native_reservation_cases",
                "CUSTODY_RESERVATION_CASE",
                case,
                "CUSTODY_RESERVATION_BUDGET",
                budget,
            );
            assert!(output.status.success(), "{case}: {output:?}");
            let marker = format!("custody reservation case finished: {case}");
            assert!(
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .any(|line| line == marker),
                "{case}: missing child marker: {output:?}"
            );
        }
    }

    fn two_page_budget() -> usize {
        let output = Command::new("python3")
            .args(["-c", "import os; print(os.sysconf('SC_PAGESIZE'))"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let page: usize = String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        page.checked_mul(2).unwrap()
    }

    fn labelled_child(
        test: &str,
        case_env: &str,
        case: &str,
        budget_env: &str,
        budget: usize,
    ) -> std::process::Output {
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env(case_env, case)
            .env(budget_env, budget.to_string())
            .output()
            .unwrap()
    }

    fn run_reservation_case(case: &str, budget: usize) {
        let (signing, durable, supplied_budget) = match case {
            "serial" => (0, 1, budget),
            "signing" => (1, 1, budget),
            "exhausted" => (2, 1, budget),
            "zero-durable" => (0, 0, 0),
            "overflow" => (u32::MAX, 1, 0),
            "missing-budget" => (0, 1, budget),
            "different-budget" => (0, 1, budget + 1),
            _ => panic!("unknown reservation case: {case}"),
        };
        let batch = ReservationBatch::acquire(signing, durable, supplied_budget);
        match case {
            "serial" => {
                assert!(batch.cause.is_none());
                assert_eq!(batch.workspaces.len(), 1);
                assert!(batch.failed.is_none());
            }
            "signing" => {
                assert!(batch.cause.is_none());
                assert_eq!(batch.workspaces.len(), 2);
                assert!(batch.failed.is_none());
            }
            "exhausted" => {
                assert!(matches!(batch.cause, Some(ReservationCause::Allowance)));
                assert_eq!(batch.workspaces.len(), 2);
                assert_eq!(batch.failed.as_ref().map(|entry| entry.slot), Some(2));
                assert_eq!(
                    batch.failed.as_ref().map(|entry| entry.owner.cause()),
                    Some(Error::Budget)
                );
            }
            "zero-durable" | "overflow" => {
                assert!(matches!(batch.cause, Some(ReservationCause::Configuration)));
                assert!(batch.workspaces.is_empty());
                assert!(batch.failed.is_none());
            }
            "missing-budget" | "different-budget" => {
                assert!(matches!(batch.cause, Some(ReservationCause::Protection)));
                assert!(batch.workspaces.is_empty());
                assert!(batch.failed.is_none());
            }
            _ => unreachable!(),
        }
        let ending = batch.complete();
        assert!(!ending.unconfirmed);
        match case {
            "serial" | "signing" => {
                assert!(ending.cause.is_none());
                assert_eq!(ending.source, None);
            }
            "exhausted" => {
                assert!(matches!(ending.cause, Some(ReservationCause::Allowance)));
                assert_eq!(ending.source, Some(Error::Budget));
            }
            "zero-durable" | "overflow" => {
                assert!(matches!(
                    ending.cause,
                    Some(ReservationCause::Configuration)
                ));
                assert_eq!(ending.source, None);
            }
            "missing-budget" | "different-budget" => {
                assert!(matches!(ending.cause, Some(ReservationCause::Protection)));
                assert_eq!(ending.source, Some(Error::Budget));
            }
            _ => unreachable!(),
        }
        let expected = match case {
            "serial" => 1,
            "signing" => 2,
            "exhausted" => 3,
            _ => 0,
        };
        assert_eq!(ending.accounts.len(), expected);
        for (index, account) in ending.accounts.iter().enumerate() {
            assert_eq!(account.slot, index);
            assert_eq!(
                account.completion,
                if case == "exhausted" && index == 2 {
                    Completion::NoResources
                } else {
                    Completion::Erased {
                        unlock: Release::Confirmed,
                        unmap: Release::Confirmed,
                    }
                }
            );
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn context_child(expected: &str) -> bool {
        let Ok(case) = std::env::var("CUSTODY_CONTEXT_CASE") else {
            return false;
        };
        assert_eq!(case, expected);
        let budget: usize = std::env::var("CUSTODY_CONTEXT_BUDGET")
            .unwrap()
            .parse()
            .unwrap();
        OperationsProtection::for_credential().unwrap();
        std::thread::spawn(move || {
            use std::io::Write as _;

            let mut batch = ReservationBatch::acquire(1, 1, budget);
            assert!(batch.cause.is_none());
            assert_eq!(batch.workspaces.len(), 2);
            assert!(batch.failed.is_none());
            let fault = match case.as_str() {
                "ordinary" => ContextFault::None,
                "panic-after-live" => ContextFault::PanicAfterLive,
                "forget-after-live" => ContextFault::ForgetAfterLive,
                "panic-after-randomized" => ContextFault::PanicAfterRandomized,
                "forget-after-randomized" => ContextFault::ForgetAfterRandomized,
                _ => panic!("unknown context case: {case}"),
            };
            select_context_fault(fault);
            println!("custody context entered: {case}");
            std::io::stdout().flush().unwrap();
            if case == "ordinary" {
                assert!(batch.exercise_contexts(None).is_ok());
                assert!(
                    batch
                        .workspaces
                        .iter()
                        .all(|entry| entry.context.state == ContextState::Ended)
                );
                let ending = batch.complete();
                assert!(ending.cause.is_none());
                assert!(!ending.unconfirmed);
                assert_eq!(ending.accounts.len(), 2);
                for (slot, account) in ending.accounts.iter().enumerate() {
                    assert_eq!(account.slot, slot);
                    assert_eq!(
                        account.completion,
                        Completion::Erased {
                            unlock: Release::Confirmed,
                            unmap: Release::Confirmed,
                        }
                    );
                }
                println!("custody context completed: {case}");
            } else if case == "forget-after-live" || case == "forget-after-randomized" {
                assert!(batch.exercise_contexts(None).is_ok());
                assert!(
                    batch.workspaces[0].context.state
                        == if case == "forget-after-live" {
                            ContextState::Live
                        } else {
                            ContextState::Randomized
                        }
                );
                println!("custody context completion attempted: {case}");
                std::io::stdout().flush().unwrap();
                let _ = batch.complete();
                println!("custody context continued: {case}");
            } else {
                let _ = batch.exercise_contexts(None);
                println!("custody context continued: {case}");
            }
        })
        .join()
        .unwrap();
        true
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn context_output(case: &str, test: &str) -> std::process::Output {
        labelled_child(
            test,
            "CUSTODY_CONTEXT_CASE",
            case,
            "CUSTODY_CONTEXT_BUDGET",
            two_page_budget(),
        )
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn has_marker(output: &std::process::Output, marker: &str) -> bool {
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line == marker)
    }

    /// Two real reserved entries create, randomize and destroy in sequence before completion.
    /// (´verif:wdguide:custody-native-randomize´)
    /// ´test:unit:custody-native-context-randomize´
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn custody_native_context_randomize() {
        if context_child("ordinary") {
            return;
        }
        let output = context_output(
            "ordinary",
            "execution::tests::custody_native_context_randomize",
        );
        assert!(output.status.success(), "{output:?}");
        assert!(has_marker(&output, "custody context entered: ordinary"));
        assert!(has_marker(&output, "custody context completed: ordinary"));
        println!("custody context ordinary observed: entered, completed, exit 0");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn assert_context_abort(case: &str, test: &str, attempted: bool) {
        use std::os::unix::process::ExitStatusExt as _;

        let output = context_output(case, test);
        assert_eq!(output.status.signal(), Some(6), "{case}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        if case == "panic-after-live" || case == "panic-after-randomized" {
            assert!(
                stderr.contains(if case == "panic-after-live" {
                    "context fault after live"
                } else {
                    "context fault after randomized"
                }),
                "{case}: {stderr}"
            );
        }
        assert!(
            !stderr.contains("panic in a function that cannot unwind"),
            "{case}: {stderr}"
        );
        assert!(
            !stderr.contains("failed to initiate panic"),
            "{case}: {stderr}"
        );
        assert!(has_marker(
            &output,
            &format!("custody context entered: {case}")
        ));
        assert_eq!(
            has_marker(
                &output,
                &format!("custody context completion attempted: {case}")
            ),
            attempted
        );
        assert!(!has_marker(
            &output,
            &format!("custody context completed: {case}")
        ));
        assert!(!has_marker(
            &output,
            &format!("custody context continued: {case}")
        ));
        println!(
            "custody context abort observed: {case}, signal 6, completion attempted {attempted}, stderr {stderr:?}"
        );
    }

    /// A panic after Live aborts before the workspace can complete.
    /// (´verif:wdguide:custody-native-context-pair´)
    /// ´test:unit:custody-native-context-panic-after-live´
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn custody_native_context_panic_after_live() {
        if context_child("panic-after-live") {
            return;
        }
        assert_context_abort(
            "panic-after-live",
            "execution::tests::custody_native_context_panic_after_live",
            false,
        );
    }

    /// A forgotten Live session aborts when batch completion checks its state.
    /// (´verif:wdguide:custody-native-context-pair´)
    /// ´test:unit:custody-native-context-forget-after-live´
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn custody_native_context_forget_after_live() {
        if context_child("forget-after-live") {
            return;
        }
        assert_context_abort(
            "forget-after-live",
            "execution::tests::custody_native_context_forget_after_live",
            true,
        );
    }

    /// A panic after Randomized aborts before the workspace can complete.
    /// (´verif:wdguide:custody-native-randomize´)
    /// ´test:unit:custody-native-context-panic-after-randomized´
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn custody_native_context_panic_after_randomized() {
        if context_child("panic-after-randomized") {
            return;
        }
        assert_context_abort(
            "panic-after-randomized",
            "execution::tests::custody_native_context_panic_after_randomized",
            false,
        );
    }

    /// A forgotten Randomized session aborts when batch completion checks its state.
    /// (´verif:wdguide:custody-native-randomize´)
    /// ´test:unit:custody-native-context-forget-after-randomized´
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn custody_native_context_forget_after_randomized() {
        if context_child("forget-after-randomized") {
            return;
        }
        assert_context_abort(
            "forget-after-randomized",
            "execution::tests::custody_native_context_forget_after_randomized",
            true,
        );
    }

    /// One protected scalar reaches the bounded full-public construction path.
    /// (´verif:wdguide:custody-native-full-public´)
    /// ´test:unit:custody-native-full-public´
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    #[ignore = "public-key creation and serialization evidence is owed (verif:wdguide:custody-native-full-public)"]
    fn custody_native_full_public() {
        if std::env::var("CUSTODY_SCALAR_CASE").is_ok() {
            let budget: usize = std::env::var("CUSTODY_SCALAR_BUDGET")
                .unwrap()
                .parse()
                .unwrap();
            OperationsProtection::for_credential().unwrap();
            std::thread::spawn(move || {
                let batch = ReservationBatch::acquire(0, 1, budget);
                let scalar = if batch.cause.is_none() {
                    match KeyProtection::verify(budget) {
                        Ok(protection) => match FullScalar::generate(&protection) {
                            Ok(owner) => ScalarAcquisition::Acquired(owner),
                            Err(owner) => ScalarAcquisition::AcquisitionFailed(owner),
                        },
                        Err(error) => ScalarAcquisition::VerificationFailed(error),
                    }
                } else {
                    ScalarAcquisition::NotAttempted
                };
                let mut construction = ScalarConstruction { batch, scalar };
                let public = construction.exercise();
                let ended = construction
                    .batch
                    .workspaces
                    .iter()
                    .all(|entry| entry.context.state == ContextState::Ended);
                let ending = construction.complete(public);
                assert!(ended);
                assert!(ending.batch.cause.is_none());
                assert_eq!(ending.batch.source, None);
                assert!(!ending.batch.unconfirmed);
                assert_eq!(ending.batch.accounts.len(), 1);
                assert_eq!(ending.batch.accounts[0].slot, 0);
                assert_eq!(
                    ending.batch.accounts[0].completion,
                    Completion::Erased {
                        unlock: Release::Confirmed,
                        unmap: Release::Confirmed,
                    }
                );
                assert_eq!(ending.scalar_source, None);
                assert_eq!(
                    ending.scalar_completion,
                    Some(Completion::Erased {
                        unlock: Release::Confirmed,
                        unmap: Release::Confirmed,
                    })
                );
                let public = ending.public.unwrap();
                assert_eq!(public.validity, Some(true));
                assert_eq!(public.created, Some(true));
                let compressed = public.compressed.unwrap();
                assert_eq!(compressed.len(), 33);
                assert!(matches!(compressed[0], 0x02 | 0x03));
                println!("custody full public case finished: ordinary");
            })
            .join()
            .unwrap();
            return;
        }
        let output = labelled_child(
            "execution::tests::custody_native_full_public",
            "CUSTODY_SCALAR_CASE",
            "ordinary",
            "CUSTODY_SCALAR_BUDGET",
            two_page_budget(),
        );
        assert!(output.status.success(), "{output:?}");
        assert!(has_marker(
            &output,
            "custody full public case finished: ordinary"
        ));
    }

    /// Pure return controls distinguish the admitted ordinary outcomes from defects.
    /// (´verif:wdguide:custody-native-full-public-sites´)
    /// ´test:unit:custody-native-full-public-results´
    #[test]
    fn custody_native_full_public_results() {
        assert_eq!(classify_public_create(0), Some(false));
        assert_eq!(classify_public_create(1), Some(true));
        assert_eq!(classify_public_create(2), None);
        assert!(serialized_public_complete(1, 33));
        assert!(!serialized_public_complete(0, 33));
        assert!(!serialized_public_complete(1, 32));
        assert!(!serialized_public_complete(1, 34));
    }

    /// Supplied reports test the closed completion translation without simulating erasure.
    /// (´verif:wdguide:custody-native-reservation-failures´)
    /// ´test:unit:custody-native-reservation-endings´
    #[test]
    fn custody_native_reservation_endings() {
        assert!(!completion_unconfirmed(Completion::NoResources));
        assert!(completion_unconfirmed(Completion::OwnershipRefused));
        for unlock in [Release::Confirmed, Release::Unconfirmed] {
            for unmap in [Release::Confirmed, Release::Unconfirmed] {
                assert_eq!(
                    completion_unconfirmed(Completion::Erased { unlock, unmap }),
                    unlock == Release::Unconfirmed || unmap == Release::Unconfirmed
                );
            }
        }
        assert!(matches!(
            ReservationCause::from_verification(Error::Budget),
            ReservationCause::Protection
        ));
        assert!(matches!(
            ReservationCause::from_acquisition(Error::Budget),
            ReservationCause::Allowance
        ));
        for error in [
            Error::Platform,
            Error::Protection,
            Error::Process,
            Error::Mapping,
            Error::Advice,
            Error::Lock,
        ] {
            assert!(matches!(
                ReservationCause::from_acquisition(error),
                ReservationCause::Protection
            ));
        }
        for error in [Error::Size, Error::Entropy] {
            assert!(
                matches!(ReservationCause::from_acquisition(error), ReservationCause::Defect(value) if value == error)
            );
        }
        let mut ending = ReservationEnding {
            cause: Some(ReservationCause::Protection),
            source: Some(Error::Advice),
            accounts: Vec::with_capacity(3),
            unconfirmed: false,
        };
        ending.record(
            0,
            Completion::Erased {
                unlock: Release::Confirmed,
                unmap: Release::Unconfirmed,
            },
        );
        ending.record(
            1,
            Completion::Erased {
                unlock: Release::Confirmed,
                unmap: Release::Confirmed,
            },
        );
        ending.record(2, Completion::NoResources);
        assert!(ending.unconfirmed);
        assert!(matches!(ending.cause, Some(ReservationCause::Protection)));
        assert_eq!(ending.source, Some(Error::Advice));
        assert_eq!(ending.accounts.len(), 3);
        assert_eq!(ending.accounts[0].slot, 0);
        assert_eq!(ending.accounts[1].slot, 1);
        assert_eq!(ending.accounts[2].slot, 2);
    }
}
