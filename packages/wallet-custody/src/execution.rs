use core::ffi::{c_int, c_uchar, c_uint, c_void};
use std::{alloc::Layout, future::Future, mem::MaybeUninit};

use secp256k1_sys::{EcdhHashFn, NonceFn, PublicKey, Signature, XOnlyPublicKey};
use wallet_descriptor_types::{Descriptor, KeyType, Program, PublicData};
use wallet_rest_types::{RestCause, RestFailure, RestPhase};
use wallet_secret_memory::{
    Error,
    socket::{SocketReadHalf, SocketWriteHalf, StdUnixReadHalf},
    wallet_key::{
        AcquisitionFailure, AgreementOut, AgreementResult, AgreementResultLoan, AgreementScalar,
        Bip340AuxIn, Completion, ContextAllocation, ContextIn, ContextInOut, ContextSeedIn,
        EcdsaAdditionalIn, FullScalar, KeyProtection, KeypairIn, KeypairOut, KeypairSlot,
        NativeContext, NativeLayout, Release, ScalarIn, ScalarInbound, ScalarOutbound,
        SigningAuxIn, SuppliedSigningAuxIn, TransferOutcome, TransferReport, WalletWorkspace,
        XOnlyScalar,
    },
};

use crate::transitions::{RestRef, Transition, WorkKind, carrier_associated};

// SAFETY: These declarations name only the selected closed native roster and call nothing. Their C signatures, link names, pointer element types and transparent operand argument and return representations must agree with the selected binding and headers before use. Each separately admitted caller must establish valid aligned backing, initialized inputs and valid writable output extents, the fixed lengths and flags, null exclusions except unused parity and the fixed ECDH hash-function and data selectors, disjoint message and signature buffers and all other required nonoverlap. ECDH output is an exclusive writable 32-byte AgreementOut, its public input is initialized by successful parsing, and its None hash function and null data select only the examined SHA-256 compressed-point branch. Owners retain backing and exclude conflicting access throughout each loan; the returned context handle remains tied to its allocation until destruction returns, and keypair input follows successful initialization. The selected build is without VERIFY on the examined 64-bit backends. Dependency fault callbacks must not return or resume use, and their panic and termination evidence remains owed. The declared non-null context return relies on the fixed valid flags and on these callbacks not returning. This declaration supplies no call, static-read, representation or execution permission.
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
    #[link_name = "rustsecp256k1_v0_14_ecdh"]
    fn ecdh<'c, 'o, 's>(
        context: ContextIn<'c>,
        output: AgreementOut<'o>,
        point: *const PublicKey,
        scalar: ScalarIn<'s>,
        hashfp: EcdhHashFn,
        data: *mut c_void,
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
    AgreementInputSelected,
    AgreementInputValidated,
    AgreementInputRefused,
    AgreementSelectedPublic,
    AgreementMatched,
    AgreementCorrespondenceRefused,
    AgreementComputing,
    AgreementComputed,
    AgreementRefused,
    RestoreFullSelected,
    RestoreXOnlySelected,
    RestorePublicRefused,
    RestorePublicValidated,
    RestoreFillRefused,
    RestoreFilled,
    RestoreFullMatched,
    RestoreXOnlyMatched,
    RestoreCorrespondenceRefused,
    ScalarChecking,
    ScalarChecked,
    PublicCreating,
    PublicCreated,
    PublicRefused,
    PublicSerializing,
    PublicSerialized,
    EcdsaSigning,
    EcdsaSigned,
    EcdsaRefused,
    EcdsaSerializing,
    EcdsaSerialized,
    FullParsing,
    FullControlRefused,
    FullParseRefused,
    FullParsed,
    KeypairCreating,
    KeypairCreated,
    KeypairRefused,
    XOnlyExtracting,
    XOnlyExtracted,
    XOnlySerializing,
    XOnlySerialized,
    Bip340Signing,
    Bip340Signed,
    Bip340Refused,
    XOnlyParsing,
    XOnlyControlRefused,
    XOnlyParseRefused,
    XOnlyParsed,
    Destroying,
    Ended,
}

fn context_state_can_destroy(state: ContextState) -> bool {
    matches!(
        state,
        ContextState::Randomized
            | ContextState::AgreementInputRefused
            | ContextState::AgreementInputValidated
            | ContextState::AgreementMatched
            | ContextState::AgreementComputed
            | ContextState::AgreementRefused
            | ContextState::AgreementCorrespondenceRefused
            | ContextState::RestoreFullSelected
            | ContextState::RestoreXOnlySelected
            | ContextState::RestorePublicRefused
            | ContextState::RestorePublicValidated
            | ContextState::RestoreFillRefused
            | ContextState::RestoreFilled
            | ContextState::RestoreFullMatched
            | ContextState::RestoreXOnlyMatched
            | ContextState::RestoreCorrespondenceRefused
            | ContextState::ScalarChecked
            | ContextState::PublicRefused
            | ContextState::PublicSerialized
            | ContextState::EcdsaRefused
            | ContextState::EcdsaSerialized
            | ContextState::KeypairRefused
            | ContextState::XOnlySerialized
            | ContextState::Bip340Signed
            | ContextState::Bip340Refused
            | ContextState::FullControlRefused
            | ContextState::XOnlyControlRefused
            | ContextState::FullParseRefused
            | ContextState::XOnlyParseRefused
            | ContextState::FullParsed
            | ContextState::XOnlyParsed
    )
}

fn context_state_can_complete(state: ContextState) -> bool {
    matches!(state, ContextState::Fresh | ContextState::Ended)
}

fn restoration_selection(state: ContextState, key_type: KeyType) -> Option<ContextState> {
    match (state, key_type) {
        (ContextState::Randomized, KeyType::FullV1) => Some(ContextState::RestoreFullSelected),
        (ContextState::Randomized, KeyType::XOnlyV1) => Some(ContextState::RestoreXOnlySelected),
        _ => None,
    }
}

fn restoration_fill(state: ContextState, complete: bool) -> Option<ContextState> {
    match (state, complete) {
        (ContextState::RestorePublicValidated, true) => Some(ContextState::RestoreFilled),
        (ContextState::RestorePublicValidated, false) => Some(ContextState::RestoreFillRefused),
        _ => None,
    }
}

fn restoration_correspondence(state: ContextState, matches: bool) -> Option<ContextState> {
    match (state, matches) {
        (ContextState::PublicSerialized, true) => Some(ContextState::RestoreFullMatched),
        (ContextState::XOnlySerialized, true) => Some(ContextState::RestoreXOnlyMatched),
        (ContextState::PublicSerialized | ContextState::XOnlySerialized, false) => {
            Some(ContextState::RestoreCorrespondenceRefused)
        }
        _ => None,
    }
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
        if !context_state_can_complete(self.state) {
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

struct ParsedAgreementPoint {
    slot: MaybeUninit<PublicKey>,
}

impl ParsedAgreementPoint {
    fn as_ptr(&self) -> *const PublicKey {
        self.slot.as_ptr()
    }
}

struct SignedEcdsa {
    slot: MaybeUninit<Signature>,
}

struct InitializedKeypair<'a, 'b> {
    slot: &'a KeypairSlot<'b>,
}

struct ExtractedXOnly {
    slot: MaybeUninit<XOnlyPublicKey>,
    parity: c_int,
}

enum ConstructionScalarRef<'a> {
    Full(&'a FullScalar),
    XOnly(&'a XOnlyScalar),
}

enum FullOrAgreement<'a> {
    Full(&'a FullScalar),
    Agreement(&'a AgreementScalar),
}

impl<'a> FullOrAgreement<'a> {
    fn scalar_in(&self) -> Result<ScalarIn<'a>, Error> {
        match self {
            Self::Full(owner) => owner.scalar_in(),
            Self::Agreement(owner) => owner.scalar_in(),
        }
    }
}

enum ConstructionSigningAux<'a> {
    Fresh(SigningAuxIn<'a>),
    Supplied(SuppliedSigningAuxIn<'a>),
}

#[derive(Clone, Copy)]
enum ConstructionAuxKind {
    Fresh,
    Supplied,
}

impl ConstructionSigningAux<'_> {
    fn kind(&self) -> ConstructionAuxKind {
        match self {
            Self::Fresh(_) => ConstructionAuxKind::Fresh,
            Self::Supplied(_) => ConstructionAuxKind::Supplied,
        }
    }
}

fn ecdsa_aux_entry(state: ContextState, kind: ConstructionAuxKind) -> bool {
    matches!(
        (state, kind),
        (ContextState::PublicSerialized, ConstructionAuxKind::Fresh)
            | (
                ContextState::RestoreFullMatched,
                ConstructionAuxKind::Supplied
            )
    )
}

fn bip340_aux_entry(state: ContextState, kind: ConstructionAuxKind) -> bool {
    matches!(
        (state, kind),
        (ContextState::XOnlySerialized, ConstructionAuxKind::Fresh)
            | (
                ContextState::RestoreXOnlyMatched,
                ConstructionAuxKind::Supplied
            )
    )
}

struct KnownAnswerInput<'a> {
    message: &'a [u8; 32],
    auxiliary: &'a [u8; 32],
}

struct RestorationInput<'a> {
    descriptor: Descriptor,
    known_answer: Option<KnownAnswerInput<'a>>,
}

impl<'a> KnownAnswerInput<'a> {
    fn new(message: &'a [u8; 32], auxiliary: &'a [u8; 32]) -> Self {
        Self { message, auxiliary }
    }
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

fn classify_ecdsa_sign(result: c_int) -> Option<bool> {
    match result {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn serialized_ecdsa_complete(result: c_int) -> bool {
    result == 1
}

fn fixed_nonce_present(nonce: NonceFn) -> bool {
    nonce.is_some()
}

fn ecdsa_serialize_entry(state: ContextState) -> bool {
    state == ContextState::EcdsaSigned
}

fn classify_bip340_sign(result: c_int) -> Option<bool> {
    match result {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn extracted_xonly_complete(result: c_int, parity: c_int) -> bool {
    result == 1 && matches!(parity, 0 | 1)
}

fn compressed_prefix_valid(prefix: u8) -> bool {
    matches!(prefix, 0x02 | 0x03)
}

fn full_parse_entry(state: ContextState) -> bool {
    matches!(
        state,
        ContextState::EcdsaSerialized
            | ContextState::FullControlRefused
            | ContextState::RestoreFullSelected
            | ContextState::AgreementInputSelected
            | ContextState::AgreementSelectedPublic
    )
}

fn xonly_parse_entry(state: ContextState) -> bool {
    matches!(
        state,
        ContextState::Bip340Signed
            | ContextState::XOnlyControlRefused
            | ContextState::RestoreXOnlySelected
    )
}

fn classify_public_parse_result(
    entry: ContextState,
    result: c_int,
) -> Option<(ContextState, bool)> {
    match (entry, result) {
        (ContextState::EcdsaSerialized, 0) => Some((ContextState::FullControlRefused, false)),
        (ContextState::FullControlRefused, 0) => Some((ContextState::FullParseRefused, false)),
        (ContextState::FullControlRefused, 1) => Some((ContextState::FullParsed, true)),
        (ContextState::Bip340Signed, 0) => Some((ContextState::XOnlyControlRefused, false)),
        (ContextState::XOnlyControlRefused, 0) => Some((ContextState::XOnlyParseRefused, false)),
        (ContextState::XOnlyControlRefused, 1) => Some((ContextState::XOnlyParsed, true)),
        (ContextState::RestoreFullSelected | ContextState::RestoreXOnlySelected, 0) => {
            Some((ContextState::RestorePublicRefused, false))
        }
        (ContextState::RestoreFullSelected | ContextState::RestoreXOnlySelected, 1) => {
            Some((ContextState::RestorePublicValidated, true))
        }
        (ContextState::AgreementInputSelected, 0) => {
            Some((ContextState::AgreementInputRefused, false))
        }
        (ContextState::AgreementInputSelected, 1) => {
            Some((ContextState::AgreementInputValidated, true))
        }
        (ContextState::AgreementSelectedPublic, 0) => {
            Some((ContextState::RestorePublicRefused, false))
        }
        (ContextState::AgreementSelectedPublic, 1) => {
            Some((ContextState::RestorePublicValidated, true))
        }
        _ => None,
    }
}

impl<'a> ContextSession<'a> {
    fn select_agreement_input(&mut self) {
        if self.state.state != ContextState::Randomized {
            std::process::abort();
        }
        self.state.state = ContextState::AgreementInputSelected;
    }

    fn select_agreement_public(&mut self) {
        if self.state.state != ContextState::AgreementInputValidated {
            std::process::abort();
        }
        self.state.state = ContextState::AgreementSelectedPublic;
    }

    fn record_agreement_match(&mut self, matched: bool) {
        if self.state.state != ContextState::PublicSerialized {
            std::process::abort();
        }
        self.state.state = if matched {
            ContextState::AgreementMatched
        } else {
            ContextState::AgreementCorrespondenceRefused
        };
    }

    fn select_restoration(&mut self, key_type: KeyType) {
        let Some(next) = restoration_selection(self.state.state, key_type) else {
            std::process::abort();
        };
        self.state.state = next;
    }

    fn record_restoration_fill(&mut self, complete: bool) {
        let Some(next) = restoration_fill(self.state.state, complete) else {
            std::process::abort();
        };
        self.state.state = next;
    }

    fn record_correspondence(&mut self, matches: bool) {
        self.state.state = restoration_correspondence(self.state.state, matches)
            .unwrap_or_else(|| std::process::abort());
    }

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
        // SAFETY: The fixed flags are the binding's NONE value used by the actual query for this allocation. The admitted construction caller, ReservationBatch::exercise_contexts, ReservationBatch::exercise_restoration or ReservationBatch::exercise_agreement, supplied ContextAllocation from a successfully prepared, owned WalletWorkspace with live writable contiguous backing of sufficient extent and alignment. The context extent is exclusively lent, with no overlapping access, fork or invalidation. The retained workspace account and armed ContextSession guard withhold reuse and completion from creation entry until destruction of the returned handle returns. Declaration and selected archive agreement, ordinary initialization and non-returning default fault handling are required; with valid flags and backing the returned pointer is non-null. No null fallback or other context operation is supplied.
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
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts, ReservationBatch::exercise_restoration or ReservationBatch::exercise_agreement, supplies the fresh initialized seed from the same successfully prepared, owned workspace as this session's successfully created proper live context. context is the exclusive loan from the retained NativeContext::in_out; seed is a non-null ContextSeedIn covering the header's full 32-byte input in a disjoint region. Both regions remain backed in the current process throughout the call, with no overlapping access, fork, preparation, completion or other native work. The callbacks are unchanged, the account is Randomizing, and the handle and workspace remain retained until destruction returns. C reads the seed without retaining its pointer; custody extracts no pointer or byte copy. Declaration and selected archive agreement, the without-VERIFY build and non-returning default fault handling are required. Only result 1 records Randomized; no other result permits continuation or cleanup. No key use or further operation is supplied.
        // (´cav:wdguide:custody-native-randomize´)
        let result = unsafe { context_randomize(context, seed) };
        if result != 1 {
            std::process::abort();
        }
        self.state.state = ContextState::Randomized;
    }

    #[expect(unsafe_code, reason = "owned protected scalar validation")]
    fn verify_scalar(&mut self, owner: FullOrAgreement<'_>) -> Result<bool, Error> {
        if !matches!(
            self.state.state,
            ContextState::Randomized
                | ContextState::RestoreFilled
                | ContextState::AgreementInputValidated
        ) || self.context.is_none()
        {
            std::process::abort();
        }
        let scalar = owner.scalar_in()?;
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        self.state.state = ContextState::ScalarChecking;
        let context = handle.input();
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts, ReservationBatch::exercise_restoration or ReservationBatch::exercise_agreement, retains this session's successfully created and randomized live context in the current process and, on the existing Full paths, the complete generated or completely received FullScalar or, on exercise_agreement, the complete generated or completely received AgreementScalar. context is borrowed through NativeContext::input with unchanged callbacks; scalar is the checked non-null ScalarIn from the matching FullScalar::scalar_in or AgreementScalar::scalar_in selected by the private closed owner enum covering the initialized readable 32-byte field. Their protected backing is disjoint and remains live with no mutation, release, fork, conflicting access or other native work throughout the call and loans. The account is ScalarChecking and retains both owners until the call returns; the context remains owned until destruction returns. C retains neither input pointer and writes no caller output buffer. Declaration and selected archive agreement, the without-VERIFY build, the all-return residue account and non-returning default fault handling are required. Only ordinary 0 or 1 records ScalarChecked; neither result supplies derivation, signing or a live wallet key.
        // (´cav:wdguide:custody-native-scalar-check´)
        let result = unsafe { ec_seckey_verify(context, scalar) };
        if result != 0 && result != 1 {
            std::process::abort();
        }
        self.state.state = ContextState::ScalarChecked;
        Ok(result == 1)
    }

    #[expect(unsafe_code, reason = "owned protected x-only scalar validation")]
    fn verify_xonly_scalar(&mut self, owner: &XOnlyScalar) -> Result<bool, Error> {
        if !matches!(
            self.state.state,
            ContextState::Randomized | ContextState::RestoreFilled
        ) || self.context.is_none()
        {
            std::process::abort();
        }
        let scalar = owner.scalar_in()?;
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        self.state.state = ContextState::ScalarChecking;
        let context = handle.input();
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts or ReservationBatch::exercise_restoration, retains the complete generated XOnlyScalar or completely received XOnlyScalar of the restoration exercise and this session's successfully created and randomized live context in the current process. context is borrowed through NativeContext::input with unchanged callbacks; scalar is the checked non-null ScalarIn from XOnlyScalar::scalar_in covering the initialized readable 32-byte field. Their protected backing is disjoint and remains live with no mutation, release, fork, conflicting access or other native work throughout the call and loans. The account is ScalarChecking and retains both owners until the call returns; the context remains owned until destruction returns. C retains neither input pointer and writes no caller output buffer. Declaration and selected archive agreement, the without-VERIFY build, the all-return residue account and non-returning default fault handling are required. Only ordinary 0 or 1 records ScalarChecked; neither result supplies derivation, signing or a live wallet key.
        // (´cav:wdguide:custody-native-xonly-scalar-check´)
        let result = unsafe { ec_seckey_verify(context, scalar) };
        if result != 0 && result != 1 {
            std::process::abort();
        }
        self.state.state = ContextState::ScalarChecked;
        Ok(result == 1)
    }

    #[expect(unsafe_code, reason = "owned protected keypair creation")]
    fn create_keypair<'k, 's>(
        &mut self,
        owner: &XOnlyScalar,
        slot: &'k mut KeypairSlot<'s>,
    ) -> Result<Option<InitializedKeypair<'k, 's>>, Error> {
        if self.state.state != ContextState::ScalarChecked || self.context.is_none() {
            std::process::abort();
        }
        let scalar = owner.scalar_in()?;
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        let output = slot.output();
        let context = handle.input();
        self.state.state = ContextState::KeypairCreating;
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts or ReservationBatch::exercise_restoration, retains the same complete XOnlyScalar that returned valid and this session's successfully created and randomized proper live context in the current process. context is borrowed through NativeContext::input with unchanged callbacks; scalar is the checked non-null ScalarIn from XOnlyScalar::scalar_in covering its initialized readable 32-byte field. output is the exclusive KeypairOut from this workspace's KeypairSlot, non-null, aligned and writable for the selected native keypair extent. Context, original scalar and keypair regions are disjoint and remain backed with no conflicting access, input mutation, fork, invalidation, completion or other native work throughout the call. The account is KeypairCreating and both protected owners remain retained until actual ending and context destruction. C retains no pointer. Only result 1 authorizes an input loan of this keypair; result 0 yields no usable keypair and no retry, and any other result aborts. The keypair stays in protected storage until accounted workspace erasure. Declaration and selected archive agreement, the without-VERIFY build, the all-return residue account and non-returning default fault handling are required. No signing or production permission follows.
        // (´cav:wdguide:custody-native-keypair-create´)
        let result = unsafe { keypair_create(context, output, scalar) };
        match classify_public_create(result) {
            Some(true) => {
                self.state.state = ContextState::KeypairCreated;
                Ok(Some(InitializedKeypair { slot }))
            }
            Some(false) => {
                self.state.state = ContextState::KeypairRefused;
                Ok(None)
            }
            None => std::process::abort(),
        }
    }

    #[expect(unsafe_code, reason = "owned protected keypair public extraction")]
    fn extract_xonly(&mut self, initialized: &InitializedKeypair<'_, '_>) -> ExtractedXOnly {
        if self.state.state != ContextState::KeypairCreated {
            std::process::abort();
        }
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        let keypair = initialized.slot.input();
        let mut slot = MaybeUninit::<XOnlyPublicKey>::uninit();
        let output = slot.as_mut_ptr();
        let mut parity_value: c_int = -1;
        let parity = &mut parity_value;
        let context = handle.input();
        self.state.state = ContextState::XOnlyExtracting;
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts or ReservationBatch::exercise_restoration, supplies InitializedKeypair only after result 1 of this path's keypair creation and retains this session's proper live context with unchanged callbacks in the current process. context is borrowed through NativeContext::input; keypair is the non-null aligned KeypairIn from the same retained protected slot, initialized by that creation and unmodified since. output is a distinct non-null aligned writable MaybeUninit<XOnlyPublicKey> slot of the binding's full extent; parity points to a separate aligned writable c_int. All regions remain backed and disjoint for the call with no conflicting access, mutation of inputs, fork, invalidation, completion or other native work. The account is XOnlyExtracting; C retains no pointer and the protected keypair and context remain owned through native ending and context destruction. Only result 1 with parity 0 or 1 permits serialization of this public object; any disagreement aborts without output or completion claims. Declaration and selected archive agreement, the without-VERIFY build, the all-return account and non-returning default fault handling are required. No secret extraction, signing or production permission follows.
        // (´cav:wdguide:custody-native-keypair-xonly´)
        let result = unsafe { keypair_xonly_pub(context, output, parity, keypair) };
        if !extracted_xonly_complete(result, parity_value) {
            std::process::abort();
        }
        self.state.state = ContextState::XOnlyExtracted;
        ExtractedXOnly {
            slot,
            parity: parity_value,
        }
    }

    #[expect(unsafe_code, reason = "owned x-only public key serialization")]
    fn serialize_xonly(&mut self, extracted: ExtractedXOnly) -> ([u8; 32], c_int) {
        if self.state.state != ContextState::XOnlyExtracted {
            std::process::abort();
        }
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        let input = extracted.slot.as_ptr();
        let mut public = [0u8; 32];
        let output = public.as_mut_ptr();
        let context = handle.input();
        self.state.state = ContextState::XOnlySerializing;
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts or ReservationBatch::exercise_restoration, supplies ExtractedXOnly only after result 1 of this path's extraction and retains this session's proper live context with unchanged callbacks in the current process. context is borrowed through NativeContext::input; input is the non-null aligned pointer to that initialized unchanged XOnlyPublicKey in its retained private slot. output is a distinct non-null writable 32-byte array. All extents remain backed and disjoint for the call with no conflicting access, input mutation, fork, invalidation, completion or other native work. The account is XOnlySerializing; C retains no pointer and the context remains owned until destruction returns. Only result 1 permits observing the public bytes; any other result aborts without partial output or completion claims. Declaration and selected archive agreement, the without-VERIFY build, the all-return account and non-returning default fault handling are required. The protected keypair still requires owned workspace completion. The serialization itself supplies no descriptor correspondence, signing or production permission.
        // (´cav:wdguide:custody-native-xonly-serialize´)
        let result = unsafe { xonly_pubkey_serialize(context, output, input) };
        if result != 1 {
            std::process::abort();
        }
        self.state.state = ContextState::XOnlySerialized;
        (public, extracted.parity)
    }

    #[expect(unsafe_code, reason = "owned protected BIP-340 signing")]
    fn sign_bip340(
        &mut self,
        initialized: InitializedKeypair<'_, '_>,
        message: &[u8; 32],
        auxiliary: ConstructionSigningAux<'_>,
    ) -> Option<[u8; 64]> {
        if !bip340_aux_entry(self.state.state, auxiliary.kind()) || self.context.is_none() {
            std::process::abort();
        }
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        let context = handle.input();
        let keypair = initialized.slot.input();
        let message = message.as_ptr();
        let mut signature = [0xffu8; 64];
        let output = signature.as_mut_ptr();
        self.state.state = ContextState::Bip340Signing;
        let auxiliary = match auxiliary {
            ConstructionSigningAux::Fresh(value) => value.into_bip340(),
            ConstructionSigningAux::Supplied(value) => value.into_bip340(),
        };
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts or ReservationBatch::exercise_restoration, supplies InitializedKeypair only after result 1 of this XOnly path's protected keypair creation, retains its unchanged slot through successful public extraction and serialization, and retains this session's successfully created and randomized proper context in the current process with unchanged callbacks. context is borrowed through NativeContext::input; keypair is the non-null aligned KeypairIn from that exact initialized readable protected slot, with no intervening mutation. On exercise_contexts the auxiliary role is freshly acquired SigningAuxIn; on exercise_restoration it is SuppliedSigningAuxIn containing the recorded public conformance input, and this received XOnly owner has matched its independently selected descriptor before signing. The method checks the role variant against the corresponding entry state before conversion. auxiliary is the non-null readable 32-byte protected Bip340AuxIn consumed from that role by its into_bip340 conversion immediately before this call. message is the complete initialized public 32-byte array; output is a distinct non-null writable initialized 64-byte array. All regions remain backed and disjoint, with no conflicting access, input mutation, fork, invalidation, completion or other native work throughout the call. The account is Bip340Signing; C retains no pointer and the protected owners remain retained until actual ending and context destruction. Only result 1 permits returning the public output and records Bip340Signed; result 0 discards output unread and records destroy-only Bip340Refused without retry. Any other result aborts. All loans, including the initialization proof and keypair slot, end before context destruction, and workspace completion remains the keypair's erasure owner. Declaration and selected archive agreement, the without-VERIFY build, fixed context-aware nonce policy, all-return residue account and independently examined non-returning default callbacks precede execution. No production signature permission follows.
        // (´cav:wdguide:custody-native-bip340-sign´)
        let result = unsafe { schnorrsig_sign32(context, output, message, keypair, auxiliary) };
        match classify_bip340_sign(result) {
            Some(true) => {
                self.state.state = ContextState::Bip340Signed;
                Some(signature)
            }
            Some(false) => {
                self.state.state = ContextState::Bip340Refused;
                None
            }
            None => std::process::abort(),
        }
    }

    #[expect(unsafe_code, reason = "owned protected public key creation")]
    fn create_public(
        &mut self,
        owner: FullOrAgreement<'_>,
    ) -> Result<Option<CreatedPublic>, Error> {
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
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts, ReservationBatch::exercise_restoration or ReservationBatch::exercise_agreement, retains this session's successfully created and randomized live context in the current process and the same complete owner that returned valid: FullScalar on the existing Full paths or AgreementScalar on exercise_agreement. context is borrowed through NativeContext::input with unchanged callbacks; scalar is the checked non-null ScalarIn from the matching FullScalar::scalar_in or AgreementScalar::scalar_in selected by the private closed owner enum covering its initialized readable 32-byte field. output comes from the private MaybeUninit<PublicKey> slot and is non-null, aligned and writable for the binding's full PublicKey extent; no initialized Rust PublicKey is assumed. The three backing regions are disjoint and remain live with no conflicting access, input mutation, fork, invalidation, completion or other native work throughout the call. The account is PublicCreating; both protected owners remain retained until actual ending and the context remains owned until destruction returns. C retains no pointer. Only result 1 permits serialization of this output; result 0 leaves no usable public object and no retry, and any other result aborts. Declaration and selected archive agreement, the without-VERIFY build, the all-return residue account and non-returning default fault handling are required. No descriptor, key use or production permission follows.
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
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts, ReservationBatch::exercise_restoration or ReservationBatch::exercise_agreement, supplies the CreatedPublic produced only by result 1 of this path's creation and retains this session's proper live context with unchanged callbacks in the current process. context is borrowed through NativeContext::input; input is the non-null aligned pointer to that unchanged initialized PublicKey in its retained private slot. output is a distinct writable 33-byte array and output_len points to a separate aligned writable usize initialized to that exact capacity. flags is the binding's SECP256K1_SER_COMPRESSED. All extents remain backed for the call with no overlapping access, input mutation, fork, invalidation, completion or other native work. The account is PublicSerializing; C retains no pointer and the context remains owned until destruction returns. Declaration and selected archive agreement, the without-VERIFY build, the all-return account and non-returning default fault handling are required. Only result 1 and the exact output length permit inspecting the compressed public bytes; any disagreement aborts with no partial output or completion claim. The serialization itself supplies no descriptor correspondence, signing or production permission.
        // (´cav:wdguide:custody-native-pubkey-serialize´)
        let result = unsafe { ec_pubkey_serialize(context, output, output_len, input, flags) };
        if !serialized_public_complete(result, length) {
            std::process::abort();
        }
        self.state.state = ContextState::PublicSerialized;
        compressed
    }

    #[expect(unsafe_code, reason = "fixed internal RFC6979 selection")]
    fn rfc6979() -> NonceFn {
        // SAFETY: The sole construction caller ContextSession::sign_ecdsa reads the immutable nonce_function_rfc6979 declaration from the selected linked archive. Its NonceFn representation and non-null function value agree with the binding and headers; the symbol remains initialized, live and unmodified for the process lifetime, with no conflicting write. The value is retained privately, checked as Some and passed only to the admitted ECDSA sign path, never invoked directly or supplied by a consumer. This read calls nothing and accesses no scalar. The selected signer recognizes this exact value and uses its retained context's hash state. Declaration, symbol and archive agreement precede execution.
        // (´cav:wdguide:custody-native-rfc6979´)
        let nonce = unsafe { nonce_function_rfc6979 };
        if !fixed_nonce_present(nonce) {
            std::process::abort();
        }
        nonce
    }

    #[expect(unsafe_code, reason = "owned protected ECDSA signing")]
    fn sign_ecdsa(
        &mut self,
        owner: &FullScalar,
        message: &[u8; 32],
        auxiliary: ConstructionSigningAux<'_>,
    ) -> Result<Option<SignedEcdsa>, Error> {
        if !ecdsa_aux_entry(self.state.state, auxiliary.kind()) || self.context.is_none() {
            std::process::abort();
        }
        let scalar = owner.scalar_in()?;
        let nonce = Self::rfc6979();
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        let mut slot = MaybeUninit::<Signature>::uninit();
        let output = slot.as_mut_ptr();
        let message = message.as_ptr();
        let context = handle.input();
        self.state.state = ContextState::EcdsaSigning;
        let additional = match auxiliary {
            ConstructionSigningAux::Fresh(value) => value.into_ecdsa(),
            ConstructionSigningAux::Supplied(value) => value.into_ecdsa(),
        };
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts or ReservationBatch::exercise_restoration, retains the same complete FullScalar that validated and produced the full public key and this session's successfully created and randomized proper context in the current process with unchanged callbacks. context is borrowed through NativeContext::input; scalar is FullScalar::scalar_in for its initialized readable 32-byte field. On exercise_contexts the auxiliary role is freshly acquired SigningAuxIn; on exercise_restoration it is SuppliedSigningAuxIn containing the recorded public conformance input, and this received FullScalar has matched its independently selected descriptor before signing. The method checks the role variant against the corresponding entry state before conversion. additional is the non-null readable 32-byte protected EcdsaAdditionalIn consumed from that role by its into_ecdsa conversion immediately before this call. message is the complete initialized public 32-byte array. nonce is the non-null NonceFn from this module's fixed RFC6979 read. output is a distinct non-null aligned writable MaybeUninit<Signature> slot of the binding's full extent. All regions remain backed and disjoint, with no conflicting access, input mutation, fork, invalidation, completion or other native work throughout the call. The account is EcdsaSigning; C retains no pointer and the context remains owned until destruction returns. Only result 1 constructs SignedEcdsa; result 0 discards output unread and records destroy-only EcdsaRefused without retry. Any other result aborts. Declaration and selected archive agreement, the without-VERIFY build, nonce policy, all-return residue account and independently examined non-returning default callbacks precede execution. No production signature permission follows.
        // (´cav:wdguide:custody-native-ecdsa-sign´)
        let result = unsafe { ecdsa_sign(context, output, message, scalar, nonce, additional) };
        match classify_ecdsa_sign(result) {
            Some(true) => {
                self.state.state = ContextState::EcdsaSigned;
                Ok(Some(SignedEcdsa { slot }))
            }
            Some(false) => {
                self.state.state = ContextState::EcdsaRefused;
                Ok(None)
            }
            None => std::process::abort(),
        }
    }

    #[expect(unsafe_code, reason = "owned compact ECDSA serialization")]
    fn serialize_ecdsa(&mut self, signed: SignedEcdsa) -> [u8; 64] {
        if !ecdsa_serialize_entry(self.state.state) {
            std::process::abort();
        }
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        let input = signed.slot.as_ptr();
        let mut compact = [0u8; 64];
        let output = compact.as_mut_ptr();
        let context = handle.input();
        self.state.state = ContextState::EcdsaSerializing;
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts or ReservationBatch::exercise_restoration, supplies SignedEcdsa only after result 1 of this path's ECDSA signing and retains this session's proper live context in the current process with unchanged callbacks. context is borrowed through NativeContext::input. input is the non-null aligned pointer to the initialized unmodified Signature in that consumed private wrapper's slot. output is a distinct non-null writable full 64-byte public array. All extents remain backed and disjoint with no conflicting access, input mutation, fork, invalidation, completion or other native work throughout the call. The account is EcdsaSerializing; C retains no pointer and the context remains owned until destruction returns. Only result 1 permits observing the compact bytes; any other result aborts without partial output or completion claims. Declaration and selected archive agreement, the without-VERIFY build, all-return account and independently examined non-returning default callbacks precede execution. No verified-signature or production permission follows.
        // (´cav:wdguide:custody-native-ecdsa-serialize´)
        let result = unsafe { ecdsa_signature_serialize_compact(context, output, input) };
        if !serialized_ecdsa_complete(result) {
            std::process::abort();
        }
        self.state.state = ContextState::EcdsaSerialized;
        compact
    }

    #[expect(unsafe_code, reason = "bounded compressed public key parsing")]
    fn parse_full(&mut self, encoded: &[u8; 33]) -> (bool, Option<ParsedAgreementPoint>) {
        let entry = self.state.state;
        if !full_parse_entry(entry) {
            std::process::abort();
        }
        if !compressed_prefix_valid(encoded[0]) {
            if entry == ContextState::EcdsaSerialized {
                std::process::abort();
            }
            self.state.state = if matches!(
                entry,
                ContextState::RestoreFullSelected | ContextState::AgreementSelectedPublic
            ) {
                ContextState::RestorePublicRefused
            } else if entry == ContextState::AgreementInputSelected {
                ContextState::AgreementInputRefused
            } else {
                ContextState::FullParseRefused
            };
            return (false, None);
        }
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        let mut slot = MaybeUninit::<PublicKey>::uninit();
        let context = handle.input();
        let output = slot.as_mut_ptr();
        let input = encoded.as_ptr();
        let input_len = encoded.len();
        self.state.state = ContextState::FullParsing;
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts, ReservationBatch::exercise_restoration or ReservationBatch::exercise_agreement, retains this session's successfully created and randomized proper live context in the current process with unchanged callbacks. context is borrowed through NativeContext::input. input points to the complete initialized readable public 33-byte array with prefix 0x02 or 0x03 and input_len is its exact length; invalid point data is permitted, not an invalid pointer. output is a distinct non-null aligned writable MaybeUninit<PublicKey> slot of the binding's full extent. Context, input and output remain backed and disjoint with no conflicting access, input mutation, fork, invalidation, completion or other native work throughout the call. The account is FullParsing; C retains no pointer and the context remains owned until destruction returns. The output is discarded unread on both ordinary results except that exercise_agreement retains only its agreement-input result-1 slot as an unchanged initialized ParsedAgreementPoint for ECDH. Its selected-public output remains discarded. On exercise_contexts, in the control phase only result 0 records FullControlRefused; unexpected acceptance aborts. In the derived phase result 0 records destroy-only FullParseRefused and result 1 records destroy-only FullParsed. On exercise_restoration, the selected-public phase occurs before destination acquisition: ordinary 0 records destroy-only RestorePublicRefused and ordinary 1 records RestorePublicValidated, with no retry after refusal. On exercise_agreement its public phases precede scalar lending, with no retry after refusal: in the agreement-input phase 0 records destroy-only AgreementInputRefused, in the selected-public phase 0 records destroy-only RestorePublicRefused as on exercise_restoration, and 1 records the corresponding public-validation proof. A result outside 0 or 1 aborts. Declaration and selected archive agreement, the without-VERIFY build, all-return and separately examined non-returning default callback handling are required. Only a selected-public result 1 on exercise_restoration or exercise_agreement permits that path's matching protected fill; no descriptor correspondence or production permission follows.
        // (´cav:wdguide:custody-native-full-parse´)
        let result = unsafe { ec_pubkey_parse(context, output, input, input_len) };
        let Some((state, accepted)) = classify_public_parse_result(entry, result) else {
            std::process::abort();
        };
        self.state.state = state;
        let point = if accepted && entry == ContextState::AgreementInputSelected {
            Some(ParsedAgreementPoint { slot })
        } else {
            None
        };
        (accepted, point)
    }

    #[expect(unsafe_code, reason = "bounded x-only public key parsing")]
    fn parse_xonly(&mut self, encoded: &[u8; 32]) -> bool {
        let entry = self.state.state;
        if !xonly_parse_entry(entry) {
            std::process::abort();
        }
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        let mut slot = MaybeUninit::<XOnlyPublicKey>::uninit();
        let context = handle.input();
        let output = slot.as_mut_ptr();
        let input = encoded.as_ptr();
        self.state.state = ContextState::XOnlyParsing;
        // SAFETY: The admitted construction caller, ReservationBatch::exercise_contexts or ReservationBatch::exercise_restoration, retains this session's successfully created and randomized proper live context in the current process with unchanged callbacks. context is borrowed through NativeContext::input. input is non-null and covers the complete initialized readable public 32-byte x-only array; invalid point data is permitted, not an invalid pointer. output is a distinct non-null aligned writable MaybeUninit<XOnlyPublicKey> slot of the binding's full extent. Context, input and output remain backed and disjoint with no conflicting access, input mutation, fork, invalidation, completion or other native work throughout the call. The account is XOnlyParsing; C retains no pointer and the context remains owned until destruction returns. The output is discarded unread on both ordinary results. On exercise_contexts, in the control phase only result 0 records XOnlyControlRefused; unexpected acceptance aborts. In the derived phase result 0 records destroy-only XOnlyParseRefused and result 1 records destroy-only XOnlyParsed. On exercise_restoration, the selected-public phase occurs before destination acquisition: ordinary 0 records destroy-only RestorePublicRefused and ordinary 1 records RestorePublicValidated, with no retry after refusal. A result outside 0 or 1 aborts. Declaration and selected archive agreement, the without-VERIFY build, all-return and separately examined non-returning default callback handling are required. Only exercise_restoration's selected-public result 1 permits the matching protected fill; no descriptor correspondence or production permission follows.
        // (´cav:wdguide:custody-native-xonly-parse´)
        let result = unsafe { xonly_pubkey_parse(context, output, input) };
        let Some((state, accepted)) = classify_public_parse_result(entry, result) else {
            std::process::abort();
        };
        self.state.state = state;
        accepted
    }

    #[expect(unsafe_code, reason = "owned protected hashed key agreement")]
    fn agree(
        &mut self,
        owner: &AgreementScalar,
        parsed: &ParsedAgreementPoint,
        result_owner: &mut AgreementResult,
    ) -> Result<bool, Error> {
        if self.state.state != ContextState::AgreementMatched {
            std::process::abort();
        }
        let scalar = owner.scalar_in()?;
        let output = result_owner.output()?;
        let point = parsed.as_ptr();
        let Some(handle) = self.context.as_mut() else {
            std::process::abort();
        };
        let context = handle.input();
        self.state.state = ContextState::AgreementComputing;
        // SAFETY: The sole construction caller ReservationBatch::exercise_agreement retains this session's successfully created and randomized proper context with unchanged callbacks in the current process, a complete AgreementScalar whose scalar check returned 1 and whose public association is established, and the unchanged result-1 ParsedAgreementPoint from full compressed parsing. context is borrowed through NativeContext::input; scalar is the checked non-null ScalarIn from AgreementScalar::scalar_in for its initialized readable 32-byte field. point is the non-null aligned pointer to the initialized PublicKey in the retained public slot. output is an exclusive non-null writable protected AgreementOut of exactly 32 bytes. All regions remain backed and disjoint with no conflicting access, input mutation, fork, invalidation, completion or concurrent native work throughout the call. None and null data select only the examined context-aware SHA-256 compressed-point branch. The account is AgreementComputing; no consumer code runs in these loans and C retains no pointer. Only result 1 records AgreementComputed; ordinary 0 records destroy-only AgreementRefused and withholds output without retry, even if bytes were written. Any other result aborts. All loans end before actual context destruction, and only its return permits this path's result loan. Declaration and selected archive agreement, the without-VERIFY all-return and residue account and each independently examined nonreturning Rust default callback precede execution. No signing, raw-point output, production use or composition integration follows.
        // (´cav:wdguide:agreement-ecdh´)
        let result = unsafe { ecdh(context, output, point, scalar, None, std::ptr::null_mut()) };
        match result {
            1 => {
                self.state.state = ContextState::AgreementComputed;
                Ok(true)
            }
            0 => {
                self.state.state = ContextState::AgreementRefused;
                Ok(false)
            }
            _ => std::process::abort(),
        }
    }

    #[expect(unsafe_code, reason = "owned preallocated context destruction")]
    fn destroy(mut self) {
        if !context_state_can_destroy(self.state.state) {
            std::process::abort();
        }
        self.state.state = ContextState::Destroying;
        let Some(context) = self.context.take() else {
            std::process::abort();
        };
        // SAFETY: This consumes the sole NativeContext returned by this session's successful preallocated creation, with unchanged callbacks and live retained backing in the current process. The admitted construction caller, ReservationBatch::exercise_contexts, ReservationBatch::exercise_restoration or ReservationBatch::exercise_agreement, has ended all other loans and native work; there is no conflicting access, fork or invalidation. The retained account is Destroying and prevents reuse, erasure or release until this call returns. The context is proper, not static, cloned, already destroyed or allocated by another constructor. Declaration and selected archive agreement and non-returning default fault handling are required. Only ordinary return records Ended; no retry or cleanup claim follows a callback, panic or non-return.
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

// The subject is a construction identity, not a provisional descriptor tag.
struct AgreementSubject {
    selected_public: Option<[u8; 33]>,
    point: Vec<u8>,
    operation: u64,
}

struct AgreementRequest<'a, 'b> {
    protection: &'a KeyProtection,
    subject: &'a AgreementSubject,
    operation: u64,
    point: &'a [u8],
    half: Option<&'a mut StdUnixReadHalf<'b>>,
}

#[derive(Default)]
struct AgreementConstruction {
    phase: Option<ContextState>,
    rest_failure: Option<RestFailure>,
    cause: Option<crate::values::CustodyCause>,
    input_accepted: bool,
    selected_accepted: Option<bool>,
    transfer: Option<TransferReport>,
    scalar_valid: Option<bool>,
    correspondence: Option<bool>,
    derived_public: Option<[u8; 33]>,
    computed: Option<bool>,
    delivered: bool,
    digest_matches: Option<bool>,
    ended_before_completion: bool,
}

struct AgreementEnding {
    report: AgreementConstruction,
    batch: ReservationEnding,
    scalar_completion: Option<Completion>,
    scalar_failure: Option<(Error, Completion)>,
    result_completion: Option<Completion>,
    result_failure: Option<(Error, Completion)>,
    source: Option<Error>,
}

struct DeliveryGuard {
    armed: bool,
}

impl DeliveryGuard {
    fn new() -> Self {
        Self { armed: true }
    }

    fn end(&mut self) {
        self.armed = false;
    }
}

impl Drop for DeliveryGuard {
    fn drop(&mut self) {
        if self.armed {
            std::process::abort();
        }
    }
}

enum ScalarAcquisition {
    NotAttempted,
    VerificationFailed(Error),
    AcquiredFull(FullScalar),
    AcquiredXOnly(XOnlyScalar),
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
    signed: Option<bool>,
    compact: Option<[u8; 64]>,
    bip340_signed: Option<bool>,
    bip340_signature: Option<[u8; 64]>,
    extracted: Option<bool>,
    xonly: Option<[u8; 32]>,
    parity: Option<c_int>,
    control_refused: Option<bool>,
    parsed: Option<bool>,
    restore_public: Option<bool>,
    transfer: Option<TransferReport>,
    correspondence: Option<bool>,
    restore_cause: Option<crate::values::CustodyCause>,
    rest_failure: Option<RestFailure>,
    restore_phase: Option<ContextState>,
    ended_before_completion: Option<bool>,
}

impl ScalarConstruction {
    async fn restore(
        descriptor: Descriptor,
        transition: &Transition,
        reference: RestRef,
        half: &mut StdUnixReadHalf<'_>,
        budget: usize,
        known_answer: Option<KnownAnswerInput<'_>>,
    ) -> ScalarConstructionEnding {
        let mut construction = Self {
            batch: ReservationBatch::acquire(0, 1, budget),
            scalar: ScalarAcquisition::NotAttempted,
        };
        let protection = if construction.batch.cause.is_none() {
            match KeyProtection::verify(budget) {
                Ok(protection) => Some(protection),
                Err(error) => {
                    construction.scalar = ScalarAcquisition::VerificationFailed(error);
                    None
                }
            }
        } else {
            None
        };
        let public = if let Some(protection) = protection.as_ref() {
            construction
                .batch
                .exercise_restoration(
                    &mut construction.scalar,
                    protection,
                    RestorationInput {
                        descriptor,
                        known_answer,
                    },
                    transition,
                    reference,
                    half,
                )
                .await
        } else {
            Ok(PublicConstruction::default())
        };
        construction.complete(public)
    }

    fn exercise(&mut self) -> Result<PublicConstruction, Error> {
        match &self.scalar {
            ScalarAcquisition::AcquiredFull(owner) => self
                .batch
                .exercise_contexts(Some(ConstructionScalarRef::Full(owner))),
            ScalarAcquisition::AcquiredXOnly(owner) => self
                .batch
                .exercise_contexts(Some(ConstructionScalarRef::XOnly(owner))),
            _ => Ok(PublicConstruction::default()),
        }
    }

    fn complete(self, public: Result<PublicConstruction, Error>) -> ScalarConstructionEnding {
        let batch = self.batch.complete();
        let (scalar_source, scalar_completion) = match self.scalar {
            ScalarAcquisition::NotAttempted => (None, None),
            ScalarAcquisition::VerificationFailed(error) => (Some(error), None),
            ScalarAcquisition::AcquiredFull(owner) => (None, Some(owner.complete())),
            ScalarAcquisition::AcquiredXOnly(owner) => (None, Some(owner.complete())),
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
        scalar: Option<ConstructionScalarRef<'_>>,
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
            let operation: Result<(), Error> = 'operation: {
                let mut keypair = keypair;
                let checked = match scalar.as_ref() {
                    Some(ConstructionScalarRef::Full(owner)) => {
                        match session.verify_scalar(FullOrAgreement::Full(owner)) {
                            Ok(valid) => Some(valid),
                            Err(error) => break 'operation Err(error),
                        }
                    }
                    Some(ConstructionScalarRef::XOnly(owner)) => {
                        match session.verify_xonly_scalar(owner) {
                            Ok(valid) => Some(valid),
                            Err(error) => break 'operation Err(error),
                        }
                    }
                    None => None,
                };
                if let Some(valid) = checked {
                    report.validity = Some(valid);
                    if valid {
                        match scalar.as_ref() {
                            Some(ConstructionScalarRef::Full(owner)) => {
                                match session.create_public(FullOrAgreement::Full(owner)) {
                                    Ok(Some(created)) => {
                                        report.created = Some(true);
                                        let compressed = session.serialize_public(created);
                                        report.compressed = Some(compressed);
                                        let message = [0x42; 32];
                                        match session.sign_ecdsa(
                                            owner,
                                            &message,
                                            ConstructionSigningAux::Fresh(auxiliary),
                                        ) {
                                            Ok(Some(signed)) => {
                                                report.signed = Some(true);
                                                report.compact =
                                                    Some(session.serialize_ecdsa(signed));
                                                let mut control = [0xff; 33];
                                                control[0] = 0x02;
                                                report.control_refused =
                                                    Some(!session.parse_full(&control).0);
                                                report.parsed =
                                                    Some(session.parse_full(&compressed).0);
                                            }
                                            Ok(None) => report.signed = Some(false),
                                            Err(error) => break 'operation Err(error),
                                        }
                                    }
                                    Ok(None) => report.created = Some(false),
                                    Err(error) => break 'operation Err(error),
                                }
                            }
                            Some(ConstructionScalarRef::XOnly(owner)) => {
                                match session.create_keypair(owner, &mut keypair) {
                                    Ok(Some(initialized)) => {
                                        report.created = Some(true);
                                        let extracted = session.extract_xonly(&initialized);
                                        report.extracted = Some(true);
                                        let (public, parity) = session.serialize_xonly(extracted);
                                        report.xonly = Some(public);
                                        report.parity = Some(parity);
                                        let message = [0x42; 32];
                                        match session.sign_bip340(
                                            initialized,
                                            &message,
                                            ConstructionSigningAux::Fresh(auxiliary),
                                        ) {
                                            Some(signature) => {
                                                report.bip340_signed = Some(true);
                                                report.bip340_signature = Some(signature);
                                                let control = [0xff; 32];
                                                report.control_refused =
                                                    Some(!session.parse_xonly(&control));
                                                report.parsed = Some(session.parse_xonly(&public));
                                            }
                                            None => report.bip340_signed = Some(false),
                                        }
                                    }
                                    Ok(None) => report.created = Some(false),
                                    Err(error) => break 'operation Err(error),
                                }
                            }
                            None => std::process::abort(),
                        }
                    }
                }
                Ok(())
            };
            session.destroy();
            operation?;
            if matches!(report.validity, Some(false))
                || matches!(report.created, Some(false))
                || matches!(report.signed, Some(false))
                || matches!(report.bip340_signed, Some(false))
            {
                break;
            }
        }
        Ok(report)
    }

    async fn exercise_restoration(
        &mut self,
        scalar: &mut ScalarAcquisition,
        protection: &KeyProtection,
        input: RestorationInput<'_>,
        transition: &Transition,
        reference: RestRef,
        half: &mut StdUnixReadHalf<'_>,
    ) -> Result<PublicConstruction, Error> {
        let RestorationInput {
            descriptor,
            known_answer,
        } = input;
        let mut report = PublicConstruction::default();
        if self.cause.is_some() {
            return Ok(report);
        }
        if self.workspaces.len() != 1 || !matches!(scalar, ScalarAcquisition::NotAttempted) {
            std::process::abort();
        }
        let entry = &mut self.workspaces[0];
        entry.context.require_fresh();
        let (allocation, seed, prepared_auxiliary, keypair) = match known_answer.as_ref() {
            Some(input) => {
                let (allocation, seed, auxiliary, keypair) = entry
                    .owner
                    .prepare_with_supplied_auxiliary(input.auxiliary)?;
                (
                    allocation,
                    seed,
                    ConstructionSigningAux::Supplied(auxiliary),
                    keypair,
                )
            }
            None => {
                let (allocation, seed, auxiliary, keypair) = entry.owner.prepare()?.into_parts();
                (
                    allocation,
                    seed,
                    ConstructionSigningAux::Fresh(auxiliary),
                    keypair,
                )
            }
        };
        let mut session = ContextSession::new(&mut entry.context);
        session.create(allocation);
        session.randomize(seed);
        let operation: Result<(), Error> = 'operation: {
            let auxiliary = prepared_auxiliary;
            let mut keypair = keypair;
            let selected = match (
                descriptor.key_type(),
                descriptor.program(),
                descriptor.public_data(),
            ) {
                (KeyType::FullV1, Program::EcdsaV1, PublicData::FullPoint33(bytes)) => {
                    session.select_restoration(KeyType::FullV1);
                    session.parse_full(bytes).0
                }
                (KeyType::XOnlyV1, Program::Bip340V1, PublicData::XOnly32(bytes)) => {
                    session.select_restoration(KeyType::XOnlyV1);
                    session.parse_xonly(bytes)
                }
                _ => std::process::abort(),
            };
            report.restore_public = Some(selected);
            if !selected {
                report.restore_cause = Some(crate::values::CustodyCause::InvalidStoredState);
                break 'operation Ok(());
            }
            *scalar = match descriptor.key_type() {
                KeyType::FullV1 => match FullScalar::restoration_destination(protection) {
                    Ok(owner) => ScalarAcquisition::AcquiredFull(owner),
                    Err(failure) => ScalarAcquisition::AcquisitionFailed(failure),
                },
                KeyType::XOnlyV1 => match XOnlyScalar::restoration_destination(protection) {
                    Ok(owner) => ScalarAcquisition::AcquiredXOnly(owner),
                    Err(failure) => ScalarAcquisition::AcquisitionFailed(failure),
                },
            };
            let report_transfer = match scalar {
                ScalarAcquisition::AcquiredFull(owner) => {
                    let Some(mut sink) = ProtectedSink::new(
                        transition,
                        reference,
                        descriptor,
                        ScalarOwnerRef::Full(owner),
                    ) else {
                        report.rest_failure = Some(RestFailure::new(
                            RestPhase::Transfer,
                            RestCause::ProtocolMismatch,
                        ));
                        session.record_restoration_fill(false);
                        break 'operation Ok(());
                    };
                    sink.read_from(half).await
                }
                ScalarAcquisition::AcquiredXOnly(owner) => {
                    let Some(mut sink) = ProtectedSink::new(
                        transition,
                        reference,
                        descriptor,
                        ScalarOwnerRef::XOnly(owner),
                    ) else {
                        report.rest_failure = Some(RestFailure::new(
                            RestPhase::Transfer,
                            RestCause::ProtocolMismatch,
                        ));
                        session.record_restoration_fill(false);
                        break 'operation Ok(());
                    };
                    sink.read_from(half).await
                }
                ScalarAcquisition::AcquisitionFailed(_) => break 'operation Ok(()),
                _ => std::process::abort(),
            };
            report.transfer = Some(report_transfer);
            match report_transfer.outcome() {
                TransferOutcome::Complete if report_transfer.accepted() == 32 => {}
                TransferOutcome::Complete => break 'operation Err(Error::Size),
                TransferOutcome::Incomplete => {
                    report.rest_failure = Some(RestFailure::new(
                        RestPhase::Transfer,
                        RestCause::TransferIncomplete,
                    ));
                    report.restore_cause = Some(crate::values::CustodyCause::InvalidStoredState);
                    session.record_restoration_fill(false);
                    break 'operation Ok(());
                }
                TransferOutcome::ProtocolMismatch => {
                    report.rest_failure = Some(RestFailure::new(
                        RestPhase::Transfer,
                        RestCause::ProtocolMismatch,
                    ));
                    session.record_restoration_fill(false);
                    break 'operation Ok(());
                }
                TransferOutcome::OwnershipRefused => {
                    report.restore_cause = Some(crate::values::CustodyCause::Protection);
                    session.record_restoration_fill(false);
                    break 'operation Ok(());
                }
            }
            session.record_restoration_fill(true);
            match scalar {
                ScalarAcquisition::AcquiredFull(owner) => {
                    let valid = match session.verify_scalar(FullOrAgreement::Full(owner)) {
                        Ok(valid) => valid,
                        Err(error) => break 'operation Err(error),
                    };
                    report.validity = Some(valid);
                    if !valid {
                        report.restore_cause = Some(crate::values::CustodyCause::InvalidScalar);
                        break 'operation Ok(());
                    }
                    match session.create_public(FullOrAgreement::Full(owner)) {
                        Ok(Some(created)) => {
                            report.created = Some(true);
                            let encoded = session.serialize_public(created);
                            report.correspondence =
                                Some(encoded.as_slice() == descriptor.public_data().as_bytes());
                            report.compressed = Some(encoded);
                            if let Some(input) = known_answer.as_ref() {
                                let matched = report.correspondence == Some(true);
                                session.record_correspondence(matched);
                                if matched {
                                    match session.sign_ecdsa(owner, input.message, auxiliary) {
                                        Ok(Some(signed)) => {
                                            report.signed = Some(true);
                                            report.compact = Some(session.serialize_ecdsa(signed));
                                        }
                                        Ok(None) => report.signed = Some(false),
                                        Err(error) => break 'operation Err(error),
                                    }
                                }
                            }
                        }
                        Ok(None) => {
                            report.created = Some(false);
                            report.restore_cause = Some(crate::values::CustodyCause::InvalidScalar);
                        }
                        Err(error) => break 'operation Err(error),
                    }
                }
                ScalarAcquisition::AcquiredXOnly(owner) => {
                    let valid = match session.verify_xonly_scalar(owner) {
                        Ok(valid) => valid,
                        Err(error) => break 'operation Err(error),
                    };
                    report.validity = Some(valid);
                    if !valid {
                        report.restore_cause = Some(crate::values::CustodyCause::InvalidScalar);
                        break 'operation Ok(());
                    }
                    match session.create_keypair(owner, &mut keypair) {
                        Ok(Some(initialized)) => {
                            report.created = Some(true);
                            let extracted = session.extract_xonly(&initialized);
                            report.extracted = Some(true);
                            let (encoded, parity) = session.serialize_xonly(extracted);
                            report.parity = Some(parity);
                            report.correspondence =
                                Some(encoded.as_slice() == descriptor.public_data().as_bytes());
                            report.xonly = Some(encoded);
                            if let Some(input) = known_answer.as_ref() {
                                let matched = report.correspondence == Some(true);
                                session.record_correspondence(matched);
                                if matched {
                                    match session.sign_bip340(initialized, input.message, auxiliary)
                                    {
                                        Some(signature) => {
                                            report.bip340_signed = Some(true);
                                            report.bip340_signature = Some(signature);
                                        }
                                        None => report.bip340_signed = Some(false),
                                    }
                                }
                            }
                        }
                        Ok(None) => {
                            report.created = Some(false);
                            report.restore_cause = Some(crate::values::CustodyCause::InvalidScalar);
                        }
                        Err(error) => break 'operation Err(error),
                    }
                }
                _ => std::process::abort(),
            }
            if report.correspondence == Some(false) {
                report.restore_cause = Some(crate::values::CustodyCause::PublicMismatch);
            }
            Ok(())
        };
        report.restore_phase = Some(session.state.state);
        session.destroy();
        report.ended_before_completion = Some(entry.context.state == ContextState::Ended);
        operation?;
        Ok(report)
    }

    async fn exercise_agreement<F>(
        mut self,
        protection: &KeyProtection,
        subject: &AgreementSubject,
        operation: u64,
        point: &[u8],
        half: Option<&mut StdUnixReadHalf<'_>>,
        visitor: F,
    ) -> AgreementEnding
    where
        F: for<'a> FnOnce(AgreementResultLoan<'a>) -> bool,
    {
        let mut report = AgreementConstruction::default();
        let mut scalar = None;
        let mut scalar_failure = None;
        let mut result_owner = None;
        let mut result_failure = None;
        let mut source = None;
        let mut visitor = Some(visitor);
        if self.cause.is_none() {
            match AgreementResult::acquire(protection) {
                Ok(owner) => result_owner = Some(owner),
                Err(failure) => result_failure = Some(failure),
            }
        }
        if let Some(result) = result_owner.as_mut() {
            let visitor = visitor.take().unwrap();
            let outcome = self
                .agreement_operation(
                    AgreementRequest {
                        protection,
                        subject,
                        operation,
                        point,
                        half,
                    },
                    &mut scalar,
                    &mut scalar_failure,
                    result,
                    &mut report,
                    visitor,
                )
                .await;
            if let Err(error) = outcome {
                source = Some(error);
            }
        }
        if let Some(visitor) = visitor {
            let mut guard = DeliveryGuard::new();
            drop(visitor);
            guard.end();
        }
        let scalar_completion = scalar.map(AgreementScalar::complete);
        let scalar_failure = scalar_failure.map(|failure: AcquisitionFailure| {
            let cause = failure.cause();
            (cause, failure.complete())
        });
        let result_completion = result_owner.map(AgreementResult::complete);
        let result_failure = result_failure.map(|failure: AcquisitionFailure| {
            let cause = failure.cause();
            (cause, failure.complete())
        });
        AgreementEnding {
            report,
            batch: self.complete(),
            scalar_completion,
            scalar_failure,
            result_completion,
            result_failure,
            source,
        }
    }

    #[expect(
        clippy::drop_non_drop,
        reason = "end the parsed loan before context destruction"
    )]
    async fn agreement_operation<F>(
        &mut self,
        request: AgreementRequest<'_, '_>,
        scalar: &mut Option<AgreementScalar>,
        scalar_failure: &mut Option<AcquisitionFailure>,
        result_owner: &mut AgreementResult,
        report: &mut AgreementConstruction,
        visitor: F,
    ) -> Result<(), Error>
    where
        F: for<'a> FnOnce(AgreementResultLoan<'a>) -> bool,
    {
        let AgreementRequest {
            protection,
            subject,
            operation,
            point,
            half,
        } = request;
        if self.workspaces.len() != 1 {
            std::process::abort();
        }
        if subject.operation != operation || subject.point.as_slice() != point {
            report.phase = Some(ContextState::AgreementInputRefused);
            report.rest_failure = Some(RestFailure::new(
                RestPhase::Transfer,
                RestCause::ProtocolMismatch,
            ));
            let mut guard = DeliveryGuard::new();
            drop(visitor);
            guard.end();
            return Ok(());
        }
        let Ok(point): Result<&[u8; 33], _> = point.try_into() else {
            report.phase = Some(ContextState::AgreementInputRefused);
            let mut guard = DeliveryGuard::new();
            drop(visitor);
            guard.end();
            return Ok(());
        };
        if !compressed_prefix_valid(point[0]) {
            report.phase = Some(ContextState::AgreementInputRefused);
            let mut guard = DeliveryGuard::new();
            drop(visitor);
            guard.end();
            return Ok(());
        }
        if subject.selected_public.is_some() != half.is_some() {
            std::process::abort();
        }
        let entry = &mut self.workspaces[0];
        entry.context.require_fresh();
        let prepared = match entry.owner.prepare() {
            Ok(prepared) => prepared,
            Err(error) => {
                let mut guard = DeliveryGuard::new();
                drop(visitor);
                guard.end();
                return Err(error);
            }
        };
        let (allocation, seed, _, _) = prepared.into_parts();
        let mut session = ContextSession::new(&mut entry.context);
        session.create(allocation);
        #[cfg(test)]
        if matches!(CONTEXT_FAULT.get(), ContextFault::ForgetAfterLive) {
            std::mem::forget(session);
            let mut guard = DeliveryGuard::new();
            drop(visitor);
            guard.end();
            return Ok(());
        }
        session.randomize(seed);
        session.select_agreement_input();
        let (accepted, parsed) = session.parse_full(point);
        report.input_accepted = accepted;
        let operation_result: Result<(), Error> = 'operation: {
            if !accepted {
                break 'operation Ok(());
            }
            if let Some(selected) = subject.selected_public.as_ref() {
                session.select_agreement_public();
                let (accepted, _) = session.parse_full(selected);
                report.selected_accepted = Some(accepted);
                if !accepted {
                    report.cause = Some(crate::values::CustodyCause::InvalidStoredState);
                    break 'operation Ok(());
                }
            }
            *scalar = match subject.selected_public {
                Some(_) => match AgreementScalar::restoration_destination(protection) {
                    Ok(owner) => Some(owner),
                    Err(failure) => {
                        *scalar_failure = Some(failure);
                        break 'operation Ok(());
                    }
                },
                None => match AgreementScalar::generate(protection) {
                    Ok(owner) => Some(owner),
                    Err(failure) => {
                        *scalar_failure = Some(failure);
                        break 'operation Ok(());
                    }
                },
            };
            if subject.selected_public.is_some() {
                let Some(half) = half else {
                    std::process::abort();
                };
                let Some(owner) = scalar.as_mut() else {
                    std::process::abort();
                };
                let mut inbound = match owner.inbound() {
                    Ok(inbound) => inbound,
                    Err(error) => break 'operation Err(error),
                };
                let transfer = inbound.read_from(half).await;
                report.transfer = Some(transfer);
                match transfer.outcome() {
                    TransferOutcome::Complete if transfer.accepted() == 32 => {}
                    TransferOutcome::Complete => break 'operation Err(Error::Size),
                    TransferOutcome::Incomplete => {
                        report.rest_failure = Some(RestFailure::new(
                            RestPhase::Transfer,
                            RestCause::TransferIncomplete,
                        ));
                        report.cause = Some(crate::values::CustodyCause::InvalidStoredState);
                        session.record_restoration_fill(false);
                        break 'operation Ok(());
                    }
                    TransferOutcome::ProtocolMismatch => {
                        report.rest_failure = Some(RestFailure::new(
                            RestPhase::Transfer,
                            RestCause::ProtocolMismatch,
                        ));
                        session.record_restoration_fill(false);
                        break 'operation Ok(());
                    }
                    TransferOutcome::OwnershipRefused => {
                        report.cause = Some(crate::values::CustodyCause::Protection);
                        session.record_restoration_fill(false);
                        break 'operation Ok(());
                    }
                }
                session.record_restoration_fill(true);
            }
            let Some(owner) = scalar.as_ref() else {
                std::process::abort();
            };
            let valid = match session.verify_scalar(FullOrAgreement::Agreement(owner)) {
                Ok(valid) => valid,
                Err(error) => break 'operation Err(error),
            };
            report.scalar_valid = Some(valid);
            if !valid {
                report.cause = Some(crate::values::CustodyCause::InvalidScalar);
                break 'operation Ok(());
            }
            let created = match session.create_public(FullOrAgreement::Agreement(owner)) {
                Ok(created) => created,
                Err(error) => break 'operation Err(error),
            };
            let Some(created) = created else {
                report.cause = Some(crate::values::CustodyCause::InvalidScalar);
                break 'operation Ok(());
            };
            let encoded = session.serialize_public(created);
            if subject.selected_public.is_none() {
                report.derived_public = Some(encoded);
            }
            let matched = subject
                .selected_public
                .is_none_or(|selected| selected == encoded);
            report.correspondence = Some(matched);
            session.record_agreement_match(matched);
            if !matched {
                report.cause = Some(crate::values::CustodyCause::PublicMismatch);
                break 'operation Ok(());
            }
            let Some(point) = parsed.as_ref() else {
                std::process::abort();
            };
            report.computed = Some(match session.agree(owner, point, result_owner) {
                Ok(computed) => computed,
                Err(error) => break 'operation Err(error),
            });
            Ok(())
        };
        report.phase = Some(session.state.state);
        drop(parsed);
        session.destroy();
        report.ended_before_completion = entry.context.state == ContextState::Ended;
        let mut guard = DeliveryGuard::new();
        if let Err(error) = operation_result {
            drop(visitor);
            guard.end();
            return Err(error);
        }
        if report.computed == Some(true) {
            let delivery = result_owner.lend(|loan| {
                report.digest_matches = Some(visitor(loan));
            });
            guard.end();
            delivery?;
            report.delivered = true;
        } else {
            drop(visitor);
            guard.end();
        }
        Ok(())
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

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    mod agreement_tests {
        use super::*;
        use std::{
            io::Write as _,
            net::Shutdown,
            os::unix::{net::UnixStream, process::ExitStatusExt as _},
        };
        use wallet_secret_memory::wallet_key::establish_agreement_construction;

        fn vector(case: &str) -> ([u8; 32], [u8; 33], [u8; 33], [u8; 32]) {
            // Public test values from (´tab:wdguide:agreement-vectors´), pinned by
            // (´fact:wdguide:agreement-vectors´); F's public value is also in
            // (´tab:wdguide:custody-native-restoration-vectors´).
            let generator = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
            let twice = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
            let full = "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2";
            let one = "0000000000000000000000000000000000000000000000000000000000000001";
            let two = "0000000000000000000000000000000000000000000000000000000000000002";
            let f = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";
            let (scalar, point, selected, digest) = match case {
                "A0" | "A0-repeat" | "wrong-digest" | "visitor-panic" | "forget-live" => (
                    one,
                    generator,
                    generator,
                    "0f715baf5d4c2ed329785cef29e562f73488c8a2bb9dbc5700b361d54b9b0554",
                ),
                "A1" => (
                    two,
                    generator,
                    twice,
                    "b1c9938f01121e159887ac2c8d393a22e4476ff8212de13fe1939de2a236f0a7",
                ),
                "A2" => (
                    one,
                    "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                    generator,
                    "fbd27dbb9e7f471bf3de3704a35e884e37d35c676dc2cc8c3cc574c3962376d2",
                ),
                "A3" => (
                    two,
                    twice,
                    twice,
                    "941bb77adb6551c4ae57ec1aace5f1e883d3e02a1b2c78f6909a8c0430c6fb12",
                ),
                "A4" => (
                    f,
                    generator,
                    full,
                    "b766246eacc76f47810bbbdcfcdc0b4e54c5983de526c2b660c65a588468e0ab",
                ),
                "A5" => (
                    f,
                    twice,
                    full,
                    "d8244aeec4adbc60ec1a4508ab1bbc0fd0538b53e17e0778b026ddf67da82ee0",
                ),
                _ => (
                    one,
                    generator,
                    generator,
                    "0f715baf5d4c2ed329785cef29e562f73488c8a2bb9dbc5700b361d54b9b0554",
                ),
            };
            (
                restoration_hex::<32>(scalar),
                restoration_hex::<33>(point),
                restoration_hex::<33>(selected),
                restoration_hex::<32>(digest),
            )
        }

        fn run_case(case: &str, budget: usize) {
            let protection = KeyProtection::verify(budget).unwrap();
            let held_count = match case {
                "scalar-acquisition-refused" => 1,
                "result-acquisition-refused" => 2,
                _ => 0,
            };
            let held: Vec<_> = (0..held_count)
                .map(|_| {
                    AgreementResult::acquire(&protection).unwrap_or_else(|_| panic!("hold refused"))
                })
                .collect();
            let (mut scalar, point, mut selected, mut expected) = vector(case);
            let mut point = point.to_vec();
            match case {
                "length-0" => point.clear(),
                "length-32" => point.truncate(32),
                "length-34" => point.push(0),
                "length-65" => point.resize(65, 0),
                "prefix-00" => point[0] = 0,
                "prefix-04" => point[0] = 4,
                "infinity" => point = vec![0],
                "field-p" => point.copy_from_slice(&restoration_hex::<33>(
                    "02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
                )),
                "x-zero" => point[1..].fill(0),
                "invalid-selected" => {
                    selected = restoration_hex::<33>(
                        "02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
                    )
                }
                "zero" => scalar.fill(0),
                "order-n" => {
                    scalar = restoration_hex::<32>(
                        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
                    )
                }
                "mismatch" => {
                    scalar = restoration_hex::<32>(
                        "0000000000000000000000000000000000000000000000000000000000000002",
                    )
                }
                "wrong-digest" => expected[0] ^= 1,
                _ => {}
            }
            let subject = AgreementSubject {
                selected_public: (case != "fresh").then_some(selected),
                point: point.clone(),
                operation: 9,
            };
            let operation = if case == "wrong-association" { 10 } else { 9 };
            let (mut reader, mut writer) = UnixStream::pair().unwrap();
            let count = if case == "partial" { 7 } else { 32 };
            writer.write_all(&scalar[..count]).unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
            if case == "forget-live" {
                select_context_fault(ContextFault::ForgetAfterLive);
            }
            println!("agreement entered: {case}");
            let ending = {
                let mut half = StdUnixReadHalf::new(&mut reader);
                let future = ReservationBatch::acquire(0, 1, budget).exercise_agreement(
                    &protection,
                    &subject,
                    operation,
                    &point,
                    (case != "fresh").then_some(&mut half),
                    |loan| {
                        if case == "visitor-panic" {
                            panic!("agreement visitor panic");
                        }
                        case == "fresh" || loan.bytes() == &expected
                    },
                );
                let mut future = std::pin::pin!(future);
                let mut context = std::task::Context::from_waker(std::task::Waker::noop());
                match future.as_mut().poll(&mut context) {
                    std::task::Poll::Ready(ending) => ending,
                    std::task::Poll::Pending => panic!("agreement reception must finish"),
                }
            };
            let confirmed = Completion::Erased {
                unlock: Release::Confirmed,
                unmap: Release::Confirmed,
            };
            assert!(ending.batch.cause.is_none());
            assert!(!ending.batch.unconfirmed);
            assert_eq!(ending.batch.accounts.len(), 1);
            assert_eq!(ending.batch.accounts[0].completion, confirmed);
            assert!(ending.source.is_none());
            for owner in held {
                assert_eq!(owner.complete(), confirmed);
            }
            let report = ending.report;
            if case == "result-acquisition-refused" {
                assert!(report.phase.is_none());
                assert_eq!(ending.result_completion, None);
                assert_eq!(
                    ending.result_failure,
                    Some((Error::Budget, Completion::NoResources))
                );
                assert_eq!(ending.scalar_completion, None);
                assert!(ending.scalar_failure.is_none());
                assert!(!report.input_accepted);
                assert!(!report.delivered);
            } else if case == "scalar-acquisition-refused" {
                assert_eq!(ending.result_completion, Some(confirmed));
                assert!(ending.result_failure.is_none());
                assert_eq!(ending.scalar_completion, None);
                assert_eq!(
                    ending.scalar_failure,
                    Some((Error::Budget, Completion::NoResources))
                );
                assert!(report.phase == Some(ContextState::RestorePublicValidated));
                assert!(report.ended_before_completion);
                assert!(!report.delivered);
            } else if case == "wrong-association" {
                assert_eq!(ending.result_completion, Some(confirmed));
                assert!(ending.result_failure.is_none());
                assert!(ending.scalar_failure.is_none());
                assert!(!report.input_accepted);
                assert!(report.phase == Some(ContextState::AgreementInputRefused));
                assert_eq!(
                    report.rest_failure,
                    Some(RestFailure::new(
                        RestPhase::Transfer,
                        RestCause::ProtocolMismatch
                    ))
                );
                assert_eq!(report.cause, None);
                assert!(!report.ended_before_completion);
                assert!(report.computed.is_none());
                assert!(!report.delivered);
                assert_eq!(ending.scalar_completion, None);
            } else if matches!(case, "field-p" | "x-zero") {
                assert_eq!(ending.result_completion, Some(confirmed));
                assert!(ending.result_failure.is_none());
                assert!(ending.scalar_failure.is_none());
                assert!(!report.input_accepted);
                assert!(report.phase == Some(ContextState::AgreementInputRefused));
                assert!(report.rest_failure.is_none());
                assert!(report.ended_before_completion);
                assert!(report.computed.is_none());
                assert!(!report.delivered);
                assert_eq!(ending.scalar_completion, None);
            } else if matches!(
                case,
                "length-0"
                    | "length-32"
                    | "length-34"
                    | "length-65"
                    | "prefix-00"
                    | "prefix-04"
                    | "infinity"
            ) {
                assert_eq!(ending.result_completion, Some(confirmed));
                assert!(ending.result_failure.is_none());
                assert!(ending.scalar_failure.is_none());
                assert!(!report.input_accepted);
                assert!(report.phase == Some(ContextState::AgreementInputRefused));
                assert!(!report.ended_before_completion);
                assert!(report.rest_failure.is_none());
                assert!(report.computed.is_none());
                assert!(!report.delivered);
                assert_eq!(ending.scalar_completion, None);
            } else if case == "invalid-selected" {
                assert_eq!(ending.result_completion, Some(confirmed));
                assert!(ending.result_failure.is_none());
                assert!(ending.scalar_failure.is_none());
                assert!(report.input_accepted);
                assert_eq!(report.selected_accepted, Some(false));
                assert!(report.phase == Some(ContextState::RestorePublicRefused));
                assert_eq!(
                    report.cause,
                    Some(crate::values::CustodyCause::InvalidStoredState)
                );
                assert!(report.ended_before_completion);
                assert!(report.computed.is_none());
                assert_eq!(ending.scalar_completion, None);
            } else {
                assert_eq!(ending.result_completion, Some(confirmed));
                assert!(ending.result_failure.is_none());
                assert!(ending.scalar_failure.is_none());
                assert!(report.input_accepted);
                assert_eq!(ending.scalar_completion, Some(confirmed));
                if case == "partial" {
                    assert_eq!(report.transfer.unwrap().accepted(), 7);
                    assert_eq!(
                        report.cause,
                        Some(crate::values::CustodyCause::InvalidStoredState)
                    );
                    assert_eq!(
                        report.rest_failure,
                        Some(RestFailure::new(
                            RestPhase::Transfer,
                            RestCause::TransferIncomplete
                        ))
                    );
                    assert_eq!(report.computed, None);
                } else if matches!(case, "zero" | "order-n") {
                    assert_eq!(report.scalar_valid, Some(false));
                    assert_eq!(
                        report.cause,
                        Some(crate::values::CustodyCause::InvalidScalar)
                    );
                    assert_eq!(report.computed, None);
                } else if case == "mismatch" {
                    assert_eq!(report.correspondence, Some(false));
                    assert_eq!(
                        report.cause,
                        Some(crate::values::CustodyCause::PublicMismatch)
                    );
                    assert_eq!(report.computed, None);
                } else {
                    assert_eq!(report.scalar_valid, Some(true));
                    assert_eq!(report.correspondence, Some(true));
                    assert_eq!(report.computed, Some(true));
                    assert!(report.ended_before_completion);
                    assert!(report.delivered);
                    assert_eq!(report.digest_matches, Some(case != "wrong-digest"));
                    assert_eq!(report.cause, None);
                    if case == "fresh" {
                        assert!(report.derived_public.is_some());
                    }
                }
            }
            println!("agreement case finished: {case}");
        }

        /// Protected A0–A5 answers and refusal controls use one isolated construction attempt each.
        /// (´verif:wdguide:agreement-construction´)
        /// ´test:unit:custody-native-agreement´
        #[test]
        fn custody_native_agreement() {
            if let Ok(case) = std::env::var("CUSTODY_AGREEMENT_CASE") {
                let budget = std::env::var("CUSTODY_AGREEMENT_BUDGET")
                    .unwrap()
                    .parse()
                    .unwrap();
                let layout = native_layout().unwrap();
                establish_agreement_construction(&layout).unwrap();
                assert_eq!(KeyProtection::verify(budget - 1).err(), Some(Error::Budget));
                std::thread::spawn(move || run_case(&case, budget))
                    .join()
                    .unwrap();
                return;
            }
            let page = two_page_budget() / 2;
            let budget = page.checked_mul(3).unwrap();
            for case in [
                "A0",
                "A0-repeat",
                "A1",
                "A2",
                "A3",
                "A4",
                "A5",
                "fresh",
                "wrong-digest",
                "length-0",
                "length-32",
                "length-34",
                "length-65",
                "prefix-00",
                "prefix-04",
                "infinity",
                "field-p",
                "x-zero",
                "invalid-selected",
                "partial",
                "zero",
                "order-n",
                "mismatch",
                "wrong-association",
                "scalar-acquisition-refused",
                "result-acquisition-refused",
                "visitor-panic",
                "forget-live",
            ] {
                let output = labelled_child(
                    "execution::tests::agreement_tests::custody_native_agreement",
                    "CUSTODY_AGREEMENT_CASE",
                    case,
                    "CUSTODY_AGREEMENT_BUDGET",
                    budget,
                );
                if matches!(case, "visitor-panic" | "forget-live") {
                    assert_eq!(output.status.signal(), Some(6));
                    assert!(has_marker(&output, &format!("agreement entered: {case}")));
                    assert!(!has_marker(
                        &output,
                        &format!("agreement case finished: {case}")
                    ));
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    assert!(!stderr.contains("panic in a function that cannot unwind"));
                    assert!(!stderr.contains("failed to initiate panic"));
                    if case == "visitor-panic" {
                        assert!(stderr.contains("agreement visitor panic"));
                    } else {
                        assert!(!stderr.contains("agreement visitor panic"));
                    }
                    println!("agreement child aborted as required: {case}");
                } else {
                    assert!(output.status.success(), "{case}: {output:?}");
                    assert!(has_marker(
                        &output,
                        &format!("agreement case finished: {case}")
                    ));
                    println!("agreement child confirmed: {case}");
                }
            }
        }
    }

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

    /// One protected scalar signs the fixed message before both full-public parser controls.
    /// (´verif:wdguide:custody-native-full-public´)
    /// (´verif:wdguide:custody-native-public-parse´)
    /// (´verif:wdguide:custody-native-ecdsa´)
    /// ´test:unit:custody-native-full-public´
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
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
                            Ok(owner) => ScalarAcquisition::AcquiredFull(owner),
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
                assert_eq!(public.signed, Some(true));
                assert_eq!(public.control_refused, Some(true));
                assert_eq!(public.parsed, Some(true));
                let compressed = public.compressed.unwrap();
                assert!(matches!(compressed[0], 0x02 | 0x03));
                let compact = public.compact.unwrap();
                let r: [u8; 32] = compact[..32].try_into().unwrap();
                let s: [u8; 32] = compact[32..].try_into().unwrap();
                let mut one = [0u8; 32];
                one[31] = 1;
                let n_minus_one = [
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2,
                    0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x40,
                ];
                let half_n = [
                    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xff, 0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9,
                    0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
                ];
                assert!(one <= r && r <= n_minus_one);
                assert!(one <= s && s <= half_n);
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

    /// One protected x-only scalar reaches keypair extraction, BIP-340 signing and both parser controls.
    /// (´verif:wdguide:custody-native-xonly´)
    /// (´verif:wdguide:custody-native-public-parse´)
    /// (´verif:wdguide:custody-native-bip340´)
    /// ´test:unit:custody-native-xonly´
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn custody_native_xonly() {
        if std::env::var("CUSTODY_XONLY_CASE").is_ok() {
            let budget: usize = std::env::var("CUSTODY_XONLY_BUDGET")
                .unwrap()
                .parse()
                .unwrap();
            OperationsProtection::for_credential().unwrap();
            std::thread::spawn(move || {
                let batch = ReservationBatch::acquire(0, 1, budget);
                let scalar = if batch.cause.is_none() {
                    match KeyProtection::verify(budget) {
                        Ok(protection) => match XOnlyScalar::generate(&protection) {
                            Ok(owner) => ScalarAcquisition::AcquiredXOnly(owner),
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
                assert_eq!(public.bip340_signed, Some(true));
                assert_eq!(public.control_refused, Some(true));
                assert_eq!(public.parsed, Some(true));
                assert_eq!(public.extracted, Some(true));
                assert!(public.xonly.is_some());
                assert!(matches!(public.parity, Some(0 | 1)));
                let signature = public.bip340_signature.unwrap();
                let r: [u8; 32] = signature[..32].try_into().unwrap();
                let s: [u8; 32] = signature[32..].try_into().unwrap();
                let zero = [0u8; 32];
                let p = [
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
                ];
                let n = [
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2,
                    0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
                ];
                assert!(zero < r && r < p);
                assert!(s < n);
                println!("custody x-only case finished: ordinary");
            })
            .join()
            .unwrap();
            return;
        }
        let budget = two_page_budget();
        let output = labelled_child(
            "execution::tests::custody_native_xonly",
            "CUSTODY_XONLY_CASE",
            "ordinary",
            "CUSTODY_XONLY_BUDGET",
            budget,
        );
        assert!(output.status.success(), "{output:?}");
        assert!(has_marker(
            &output,
            "custody x-only case finished: ordinary"
        ));
        println!(
            "custody x-only observed: finished marker, exit 0, page {}, two-page budget {}",
            budget / 2,
            budget
        );
    }

    /// Pure return controls distinguish the admitted ordinary outcomes from defects.
    /// (´verif:wdguide:custody-native-full-public-sites´)
    /// (´verif:wdguide:custody-native-xonly-sites´)
    /// (´verif:wdguide:custody-native-ecdsa-sites´)
    /// (´verif:wdguide:custody-native-bip340-site´)
    /// ´test:unit:custody-native-full-public-results´
    #[test]
    fn custody_native_full_public_results() {
        assert!(!fixed_nonce_present(None));
        assert_eq!(classify_public_create(0), Some(false));
        assert_eq!(classify_public_create(1), Some(true));
        assert_eq!(classify_public_create(2), None);
        assert!(serialized_public_complete(1, 33));
        assert!(!serialized_public_complete(0, 33));
        assert!(!serialized_public_complete(1, 32));
        assert!(!serialized_public_complete(1, 34));
        assert!(extracted_xonly_complete(1, 0));
        assert!(extracted_xonly_complete(1, 1));
        assert!(!extracted_xonly_complete(0, 0));
        assert!(!extracted_xonly_complete(1, -1));
        assert!(!extracted_xonly_complete(1, 2));
        assert_eq!(classify_ecdsa_sign(0), Some(false));
        assert_eq!(classify_ecdsa_sign(1), Some(true));
        assert_eq!(classify_ecdsa_sign(2), None);
        assert_eq!(classify_ecdsa_sign(-1), None);
        assert!(serialized_ecdsa_complete(1));
        assert!(!serialized_ecdsa_complete(0));
        assert!(!serialized_ecdsa_complete(2));
        assert!(ecdsa_serialize_entry(ContextState::EcdsaSigned));
        assert!(!ecdsa_serialize_entry(ContextState::EcdsaRefused));
        assert!(!ecdsa_serialize_entry(ContextState::EcdsaSerialized));
        assert_eq!(classify_bip340_sign(0), Some(false));
        assert_eq!(classify_bip340_sign(1), Some(true));
        assert_eq!(classify_bip340_sign(2), None);
        assert_eq!(classify_bip340_sign(-1), None);
        for state in [
            ContextState::Randomized,
            ContextState::AgreementMatched,
            ContextState::RestoreFullSelected,
            ContextState::RestoreXOnlySelected,
            ContextState::RestorePublicRefused,
            ContextState::RestorePublicValidated,
            ContextState::RestoreFillRefused,
            ContextState::RestoreFilled,
            ContextState::RestoreFullMatched,
            ContextState::RestoreXOnlyMatched,
            ContextState::RestoreCorrespondenceRefused,
            ContextState::ScalarChecked,
            ContextState::PublicRefused,
            ContextState::PublicSerialized,
            ContextState::EcdsaRefused,
            ContextState::EcdsaSerialized,
            ContextState::KeypairRefused,
            ContextState::XOnlySerialized,
            ContextState::Bip340Refused,
            ContextState::Bip340Signed,
        ] {
            assert!(context_state_can_destroy(state));
            assert!(!context_state_can_complete(state));
        }
        for state in [
            ContextState::Creating,
            ContextState::Live,
            ContextState::Randomizing,
            ContextState::ScalarChecking,
            ContextState::PublicCreating,
            ContextState::PublicCreated,
            ContextState::PublicSerializing,
            ContextState::EcdsaSigning,
            ContextState::EcdsaSigned,
            ContextState::EcdsaSerializing,
            ContextState::KeypairCreating,
            ContextState::KeypairCreated,
            ContextState::XOnlyExtracting,
            ContextState::XOnlyExtracted,
            ContextState::XOnlySerializing,
            ContextState::Bip340Signing,
        ] {
            assert!(!context_state_can_destroy(state));
            assert!(!context_state_can_complete(state));
        }
        assert!(!context_state_can_destroy(ContextState::Fresh));
        assert!(!context_state_can_destroy(ContextState::Ended));
        assert!(context_state_can_complete(ContextState::Fresh));
        assert!(context_state_can_complete(ContextState::Ended));
    }

    /// Pure parser controls cover each returned and unfinished state without a native call.
    /// (´verif:wdguide:custody-native-public-parse-sites´)
    /// (´verif:wdguide:custody-native-bip340-site´)
    /// (´verif:wdguide:custody-native-restoration-sites´)
    /// ´test:unit:custody-native-public-parse-states´
    #[test]
    fn custody_native_public_parse_states() {
        assert!(matches!(
            restoration_selection(ContextState::Randomized, KeyType::FullV1),
            Some(ContextState::RestoreFullSelected)
        ));
        assert!(matches!(
            restoration_selection(ContextState::Randomized, KeyType::XOnlyV1),
            Some(ContextState::RestoreXOnlySelected)
        ));
        assert!(restoration_selection(ContextState::Live, KeyType::FullV1).is_none());
        assert!(restoration_selection(ContextState::RestoreFilled, KeyType::XOnlyV1).is_none());
        assert!(matches!(
            restoration_fill(ContextState::RestorePublicValidated, true),
            Some(ContextState::RestoreFilled)
        ));
        assert!(matches!(
            restoration_fill(ContextState::RestorePublicValidated, false),
            Some(ContextState::RestoreFillRefused)
        ));
        assert!(restoration_fill(ContextState::Randomized, true).is_none());
        assert!(restoration_fill(ContextState::RestoreFillRefused, false).is_none());
        assert!(matches!(
            restoration_correspondence(ContextState::PublicSerialized, true),
            Some(ContextState::RestoreFullMatched)
        ));
        assert!(matches!(
            restoration_correspondence(ContextState::XOnlySerialized, true),
            Some(ContextState::RestoreXOnlyMatched)
        ));
        assert!(matches!(
            restoration_correspondence(ContextState::PublicSerialized, false),
            Some(ContextState::RestoreCorrespondenceRefused)
        ));
        assert!(matches!(
            restoration_correspondence(ContextState::XOnlySerialized, false),
            Some(ContextState::RestoreCorrespondenceRefused)
        ));
        assert!(compressed_prefix_valid(0x02));
        assert!(compressed_prefix_valid(0x03));
        assert!(!compressed_prefix_valid(0x04));
        assert!(!compressed_prefix_valid(0xff));
        assert!(full_parse_entry(ContextState::EcdsaSerialized));
        assert!(full_parse_entry(ContextState::FullControlRefused));
        assert!(full_parse_entry(ContextState::RestoreFullSelected));
        assert!(!full_parse_entry(ContextState::RestorePublicRefused));
        assert!(!full_parse_entry(ContextState::RestorePublicValidated));
        assert!(!full_parse_entry(ContextState::PublicSerialized));
        assert!(!full_parse_entry(ContextState::EcdsaRefused));
        assert!(!full_parse_entry(ContextState::XOnlySerialized));
        assert!(!full_parse_entry(ContextState::FullParsed));
        assert!(!full_parse_entry(ContextState::FullParseRefused));
        assert!(xonly_parse_entry(ContextState::Bip340Signed));
        assert!(xonly_parse_entry(ContextState::XOnlyControlRefused));
        assert!(xonly_parse_entry(ContextState::RestoreXOnlySelected));
        assert!(!xonly_parse_entry(ContextState::RestorePublicRefused));
        assert!(!xonly_parse_entry(ContextState::RestorePublicValidated));
        assert!(!xonly_parse_entry(ContextState::XOnlySerialized));
        assert!(!xonly_parse_entry(ContextState::Bip340Signing));
        assert!(!xonly_parse_entry(ContextState::Bip340Refused));
        assert!(!xonly_parse_entry(ContextState::PublicSerialized));
        assert!(!xonly_parse_entry(ContextState::XOnlyParsed));
        assert!(!xonly_parse_entry(ContextState::XOnlyParseRefused));
        for (entry, expected) in [
            (
                ContextState::EcdsaSerialized,
                ContextState::FullControlRefused,
            ),
            (
                ContextState::Bip340Signed,
                ContextState::XOnlyControlRefused,
            ),
        ] {
            assert!(matches!(
                classify_public_parse_result(entry, 0),
                Some((state, false)) if state == expected
            ));
            assert!(classify_public_parse_result(entry, 1).is_none());
            assert!(classify_public_parse_result(entry, 2).is_none());
            assert!(classify_public_parse_result(entry, -1).is_none());
        }
        for (entry, refused, parsed) in [
            (
                ContextState::FullControlRefused,
                ContextState::FullParseRefused,
                ContextState::FullParsed,
            ),
            (
                ContextState::XOnlyControlRefused,
                ContextState::XOnlyParseRefused,
                ContextState::XOnlyParsed,
            ),
        ] {
            assert!(matches!(
                classify_public_parse_result(entry, 0),
                Some((state, false)) if state == refused
            ));
            assert!(matches!(
                classify_public_parse_result(entry, 1),
                Some((state, true)) if state == parsed
            ));
            assert!(classify_public_parse_result(entry, 2).is_none());
            for terminal in [refused, parsed] {
                assert!(classify_public_parse_result(terminal, 0).is_none());
                assert!(classify_public_parse_result(terminal, 1).is_none());
            }
        }
        for entry in [
            ContextState::RestoreFullSelected,
            ContextState::RestoreXOnlySelected,
        ] {
            assert!(matches!(
                classify_public_parse_result(entry, 0),
                Some((ContextState::RestorePublicRefused, false))
            ));
            assert!(matches!(
                classify_public_parse_result(entry, 1),
                Some((ContextState::RestorePublicValidated, true))
            ));
            assert!(classify_public_parse_result(entry, 2).is_none());
        }
        for state in [
            ContextState::RestorePublicRefused,
            ContextState::RestorePublicValidated,
        ] {
            assert!(classify_public_parse_result(state, 0).is_none());
            assert!(classify_public_parse_result(state, 1).is_none());
        }
        for state in [ContextState::FullParsing, ContextState::XOnlyParsing] {
            assert!(!context_state_can_destroy(state));
            assert!(!context_state_can_complete(state));
        }
        for state in [
            ContextState::FullControlRefused,
            ContextState::XOnlyControlRefused,
            ContextState::FullParseRefused,
            ContextState::XOnlyParseRefused,
            ContextState::FullParsed,
            ContextState::XOnlyParsed,
        ] {
            assert!(context_state_can_destroy(state));
            assert!(!context_state_can_complete(state));
        }
    }

    /// State and auxiliary roles must agree before a signing conversion.
    /// (´verif:wdguide:custody-native-known-answer-sites´)
    /// ´test:unit:custody-native-known-answer-entry´
    #[test]
    fn custody_native_known_answer_entry() {
        macro_rules! all_context_states {
            ($($state:path),+ $(,)?) => {{
                fn require_exhaustive(state: ContextState) {
                    match state {
                        $($state)|+ => (),
                    }
                }
                let states = [$($state),+];
                for state in states {
                    require_exhaustive(state);
                }
                states
            }};
        }
        for state in all_context_states![
            ContextState::Fresh,
            ContextState::Creating,
            ContextState::Live,
            ContextState::Randomizing,
            ContextState::Randomized,
            ContextState::AgreementInputSelected,
            ContextState::AgreementInputValidated,
            ContextState::AgreementInputRefused,
            ContextState::AgreementSelectedPublic,
            ContextState::AgreementMatched,
            ContextState::AgreementCorrespondenceRefused,
            ContextState::AgreementComputing,
            ContextState::AgreementComputed,
            ContextState::AgreementRefused,
            ContextState::RestoreFullSelected,
            ContextState::RestoreXOnlySelected,
            ContextState::RestorePublicRefused,
            ContextState::RestorePublicValidated,
            ContextState::RestoreFillRefused,
            ContextState::RestoreFilled,
            ContextState::RestoreFullMatched,
            ContextState::RestoreXOnlyMatched,
            ContextState::RestoreCorrespondenceRefused,
            ContextState::ScalarChecking,
            ContextState::ScalarChecked,
            ContextState::PublicCreating,
            ContextState::PublicCreated,
            ContextState::PublicRefused,
            ContextState::PublicSerializing,
            ContextState::PublicSerialized,
            ContextState::EcdsaSigning,
            ContextState::EcdsaSigned,
            ContextState::EcdsaRefused,
            ContextState::EcdsaSerializing,
            ContextState::EcdsaSerialized,
            ContextState::FullParsing,
            ContextState::FullControlRefused,
            ContextState::FullParseRefused,
            ContextState::FullParsed,
            ContextState::KeypairCreating,
            ContextState::KeypairCreated,
            ContextState::KeypairRefused,
            ContextState::XOnlyExtracting,
            ContextState::XOnlyExtracted,
            ContextState::XOnlySerializing,
            ContextState::XOnlySerialized,
            ContextState::Bip340Signing,
            ContextState::Bip340Signed,
            ContextState::Bip340Refused,
            ContextState::XOnlyParsing,
            ContextState::XOnlyControlRefused,
            ContextState::XOnlyParseRefused,
            ContextState::XOnlyParsed,
            ContextState::Destroying,
            ContextState::Ended,
        ] {
            assert_eq!(
                ecdsa_aux_entry(state, ConstructionAuxKind::Fresh),
                state == ContextState::PublicSerialized
            );
            assert_eq!(
                ecdsa_aux_entry(state, ConstructionAuxKind::Supplied),
                state == ContextState::RestoreFullMatched
            );
            assert_eq!(
                bip340_aux_entry(state, ConstructionAuxKind::Fresh),
                state == ContextState::XOnlySerialized
            );
            assert_eq!(
                bip340_aux_entry(state, ConstructionAuxKind::Supplied),
                state == ContextState::RestoreXOnlyMatched
            );
        }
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

    // BIP-32 vector 1 master, source SHA-256 e5e00a8289db2f681052cf24a745320afc225e66b25d1e489a7c884d2fc7f11f.
    // BIP-340 vectors 0-3, source SHA-256 34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d.
    // These public test vectors are pinned in (´fact:wdguide:custody-native-restoration-vectors´).
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn restoration_hex<const N: usize>(text: &str) -> [u8; N] {
        assert_eq!(text.len(), N * 2);
        std::array::from_fn(|index| {
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap()
        })
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn restoration_vector(case: &str) -> (Descriptor, [u8; 32]) {
        let full_public = "0339A36013301597DAEF41FBE593A02CC513D0B55527EC2DF1050E2E8FF49C85C2";
        let x0_public = "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9";
        let (full, public, scalar) = match case {
            "F" | "F-partial" | "F-wrong-ref" => (
                true,
                full_public,
                "E8F32E723DECF4051AEFAC8E2C93C9C5B214313817CDB01A1494B917C8436B35",
            ),
            "F-neg" => (
                true,
                full_public,
                "170CD18DC2130BFAE5105371D36C3639089AABAE977AF021AB3DA57507F2D60C",
            ),
            "X0" | "X0-partial" | "X0-wrong-ref" => (
                false,
                x0_public,
                "0000000000000000000000000000000000000000000000000000000000000003",
            ),
            "X0-neg" => (
                false,
                x0_public,
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD036413E",
            ),
            "X0-mismatch" => (
                false,
                x0_public,
                "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
            ),
            "X1" => (
                false,
                "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
                "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
            ),
            "X2" => (
                false,
                "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
                "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
            ),
            "X3" => (
                false,
                "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
                "0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710",
            ),
            "F-zero" | "X0-zero" => (
                case.starts_with('F'),
                if case.starts_with('F') {
                    full_public
                } else {
                    x0_public
                },
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
            "F-n" | "X0-n" => (
                case.starts_with('F'),
                if case.starts_with('F') {
                    full_public
                } else {
                    x0_public
                },
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
            ),
            "F-invalid-public" => (
                true,
                "02FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
                "E8F32E723DECF4051AEFAC8E2C93C9C5B214313817CDB01A1494B917C8436B35",
            ),
            "X0-invalid-public" => (
                false,
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
                "0000000000000000000000000000000000000000000000000000000000000003",
            ),
            _ => panic!("unknown restoration case"),
        };
        let descriptor = if full {
            Descriptor::decode(
                b"single-key/v1",
                b"secp256k1-full/v1",
                &[1, 1],
                &restoration_hex::<33>(public),
            )
            .unwrap()
        } else {
            Descriptor::decode(
                b"single-key/v1",
                b"secp256k1-xonly/v1",
                &[1, 2],
                &restoration_hex::<32>(public),
            )
            .unwrap()
        };
        (descriptor, restoration_hex::<32>(scalar))
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn assert_restoration_refusal(
        public: &PublicConstruction,
        case: &str,
        mismatch_state: ContextState,
    ) {
        if case.ends_with("invalid-public") {
            assert_eq!(
                public.restore_cause,
                Some(crate::values::CustodyCause::InvalidStoredState)
            );
            assert!(public.rest_failure.is_none());
            assert!(public.transfer.is_none());
            assert!(public.validity.is_none());
        } else if case.ends_with("wrong-ref") {
            assert_eq!(public.restore_cause, None);
            assert_eq!(
                public.rest_failure,
                Some(RestFailure::new(
                    RestPhase::Transfer,
                    RestCause::ProtocolMismatch
                ))
            );
            assert!(public.transfer.is_none());
            assert!(public.validity.is_none());
        } else if case.ends_with("partial") {
            assert_eq!(
                public.rest_failure,
                Some(RestFailure::new(
                    RestPhase::Transfer,
                    RestCause::TransferIncomplete
                ))
            );
            assert_eq!(public.transfer.as_ref().unwrap().accepted(), 7);
            assert_eq!(
                public.restore_cause,
                Some(crate::values::CustodyCause::InvalidStoredState)
            );
            assert!(public.validity.is_none());
        } else {
            let transfer = public.transfer.as_ref().unwrap();
            assert_eq!(transfer.outcome(), TransferOutcome::Complete);
            assert_eq!(transfer.accepted(), 32);
            if case.ends_with("zero") || case.ends_with("-n") {
                assert_eq!(public.validity, Some(false));
                assert_eq!(public.rest_failure, None);
                assert_eq!(
                    public.restore_cause,
                    Some(crate::values::CustodyCause::InvalidScalar)
                );
            } else if case.ends_with("mismatch") || case == "F-neg" {
                assert_eq!(public.validity, Some(true));
                assert_eq!(public.rest_failure, None);
                assert!(public.restore_phase == Some(mismatch_state));
                assert_eq!(
                    public.restore_cause,
                    Some(crate::values::CustodyCause::PublicMismatch)
                );
            } else {
                assert_eq!(public.validity, Some(true));
                assert_eq!(public.restore_cause, None);
                assert_eq!(public.rest_failure, None);
            }
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn run_restoration_case(case: &str, budget: usize) {
        use std::{
            io::{Read as _, Write as _},
            net::Shutdown,
            os::unix::net::UnixStream,
        };

        if case.starts_with("malformed-") {
            let public = restoration_hex::<33>(
                "0339A36013301597DAEF41FBE593A02CC513D0B55527EC2DF1050E2E8FF49C85C2",
            );
            let refused = match case {
                "malformed-tag" => {
                    Descriptor::decode(b"unknown/v1", b"secp256k1-full/v1", &[1, 1], &public)
                }
                "malformed-combination" => {
                    Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 2], &public)
                }
                "malformed-length" => Descriptor::decode(
                    b"single-key/v1",
                    b"secp256k1-full/v1",
                    &[1, 1],
                    &public[..32],
                ),
                "malformed-prefix" => {
                    let mut malformed = public;
                    malformed[0] = 4;
                    Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &malformed)
                }
                _ => panic!("unknown malformed restoration case"),
            };
            assert!(refused.is_err());
            println!("custody restoration case completed: {case}");
            return;
        }
        let (descriptor, scalar) = restoration_vector(case);
        let (transition, matching, non_matching) =
            crate::transitions::tests::restoration_load_associations(descriptor);
        let reference = if case.ends_with("wrong-ref") {
            non_matching
        } else {
            matching
        };
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        let count = if case.ends_with("partial") { 7 } else { 32 };
        writer.write_all(&scalar[..count]).unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
        let ending = {
            let mut half = StdUnixReadHalf::new(&mut reader);
            let future = ScalarConstruction::restore(
                descriptor,
                &transition,
                reference,
                &mut half,
                budget,
                None,
            );
            let mut future = std::pin::pin!(future);
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            match future.as_mut().poll(&mut context) {
                std::task::Poll::Ready(ending) => ending,
                std::task::Poll::Pending => panic!("the std socket restoration must finish"),
            }
        };
        if case.ends_with("invalid-public") || case.ends_with("wrong-ref") {
            let mut unread = [0; 32];
            reader.read_exact(&mut unread).unwrap();
        }
        assert!(ending.batch.cause.is_none());
        assert!(!ending.batch.unconfirmed);
        assert_eq!(ending.batch.accounts.len(), 1);
        assert_eq!(ending.batch.accounts[0].slot, 0);
        assert_eq!(
            ending.batch.accounts[0].completion,
            Completion::Erased {
                unlock: Release::Confirmed,
                unmap: Release::Confirmed
            }
        );
        let public = ending.public.unwrap();
        assert_eq!(public.ended_before_completion, Some(true));
        assert_restoration_refusal(
            &public,
            case,
            if case.starts_with('F') {
                ContextState::PublicSerialized
            } else {
                ContextState::XOnlySerialized
            },
        );
        if case.ends_with("invalid-public") {
            assert_eq!(public.restore_public, Some(false));
            assert!(matches!(
                public.restore_phase,
                Some(ContextState::RestorePublicRefused)
            ));
            assert_eq!(
                public.restore_cause,
                Some(crate::values::CustodyCause::InvalidStoredState)
            );
            assert!(public.transfer.is_none());
            assert_eq!(ending.scalar_completion, None);
        } else {
            assert_eq!(public.restore_public, Some(true));
            assert_eq!(
                ending.scalar_completion,
                Some(Completion::Erased {
                    unlock: Release::Confirmed,
                    unmap: Release::Confirmed
                })
            );
            if case.ends_with("wrong-ref") {
                assert!(matches!(
                    public.restore_phase,
                    Some(ContextState::RestoreFillRefused)
                ));
                assert_eq!(
                    public.rest_failure,
                    Some(RestFailure::new(
                        RestPhase::Transfer,
                        RestCause::ProtocolMismatch
                    ))
                );
                assert!(public.transfer.is_none());
            } else if case.ends_with("partial") {
                assert!(matches!(
                    public.restore_phase,
                    Some(ContextState::RestoreFillRefused)
                ));
                assert_eq!(
                    public.rest_failure,
                    Some(RestFailure::new(
                        RestPhase::Transfer,
                        RestCause::TransferIncomplete
                    ))
                );
                assert_eq!(public.transfer.unwrap().accepted(), 7);
                assert_eq!(
                    public.restore_cause,
                    Some(crate::values::CustodyCause::InvalidStoredState)
                );
                assert!(public.validity.is_none());
            } else {
                let transfer = public.transfer.unwrap();
                assert_eq!(transfer.outcome(), TransferOutcome::Complete);
                assert_eq!(transfer.accepted(), 32);
                if case.ends_with("zero") || case.ends_with("-n") {
                    assert!(matches!(
                        public.restore_phase,
                        Some(ContextState::ScalarChecked)
                    ));
                    assert_eq!(public.validity, Some(false));
                    assert_eq!(
                        public.restore_cause,
                        Some(crate::values::CustodyCause::InvalidScalar)
                    );
                } else {
                    assert!(matches!(
                        public.restore_phase,
                        Some(ContextState::PublicSerialized | ContextState::XOnlySerialized)
                    ));
                    assert_eq!(public.validity, Some(true));
                    assert_eq!(public.created, Some(true));
                    assert_eq!(
                        public.correspondence,
                        Some(!matches!(case, "F-neg" | "X0-mismatch"))
                    );
                    if matches!(case, "F-neg" | "X0-mismatch") {
                        assert_eq!(
                            public.restore_cause,
                            Some(crate::values::CustodyCause::PublicMismatch)
                        );
                    } else {
                        assert_eq!(public.restore_cause, None);
                    }
                    if case.starts_with('F') {
                        let expected = if case == "F-neg" {
                            restoration_hex::<33>(
                                "0239A36013301597DAEF41FBE593A02CC513D0B55527EC2DF1050E2E8FF49C85C2",
                            )
                        } else {
                            let PublicData::FullPoint33(bytes) = descriptor.public_data() else {
                                panic!("expected a full descriptor")
                            };
                            *bytes
                        };
                        assert!(public.compressed.unwrap() == expected);
                    } else {
                        let expected = if case == "X0-mismatch" {
                            restoration_hex::<32>(
                                "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
                            )
                        } else {
                            let PublicData::XOnly32(bytes) = descriptor.public_data() else {
                                panic!("expected an x-only descriptor")
                            };
                            *bytes
                        };
                        assert!(public.xonly.unwrap() == expected);
                        assert_eq!(public.extracted, Some(true));
                        assert_eq!(
                            public.parity,
                            Some(if matches!(case, "X3" | "X0-neg") {
                                1
                            } else {
                                0
                            })
                        );
                    }
                }
            }
        }
        println!("custody restoration case completed: {case}");
    }

    /// Received Full scalars are checked against the selected public descriptor only after accounted restoration.
    /// (´verif:wdguide:custody-native-restoration´)
    /// ´test:unit:custody-native-restoration-full´
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn custody_native_restoration_full() {
        restoration_cases(
            &[
                "F",
                "F-neg",
                "F-zero",
                "F-n",
                "F-invalid-public",
                "F-partial",
                "F-wrong-ref",
                "malformed-tag",
                "malformed-combination",
                "malformed-length",
                "malformed-prefix",
            ],
            "custody_native_restoration_full",
        );
    }

    /// Received XOnly scalars are checked against the selected x-only descriptor only after accounted restoration.
    /// (´verif:wdguide:custody-native-restoration´)
    /// ´test:unit:custody-native-restoration-xonly´
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn custody_native_restoration_xonly() {
        restoration_cases(
            &[
                "X0",
                "X1",
                "X2",
                "X3",
                "X0-neg",
                "X0-mismatch",
                "X0-zero",
                "X0-n",
                "X0-invalid-public",
                "X0-partial",
                "X0-wrong-ref",
            ],
            "custody_native_restoration_xonly",
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn restoration_cases(cases: &[&str], test: &str) {
        if let Ok(case) = std::env::var("CUSTODY_RESTORATION_CASE") {
            let budget: usize = std::env::var("CUSTODY_RESTORATION_BUDGET")
                .unwrap()
                .parse()
                .unwrap();
            OperationsProtection::for_credential().unwrap();
            std::thread::spawn(move || run_restoration_case(&case, budget))
                .join()
                .unwrap();
            return;
        }
        for case in cases {
            let output = labelled_child(
                &format!("execution::tests::{test}"),
                "CUSTODY_RESTORATION_CASE",
                case,
                "CUSTODY_RESTORATION_BUDGET",
                two_page_budget(),
            );
            assert!(output.status.success(), "{case}: {output:?}");
            assert!(has_marker(
                &output,
                &format!("custody restoration case completed: {case}")
            ));
        }
    }

    // BIP-340 rows 0-3: bitcoin/bips c1adae92e056679a24d0849d46a9909e5f3cbf93,
    // test-vectors.csv SHA-256 34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d.
    // E0/E1 use BIP-32 vector 1 master from that commit, bip-0032.mediawiki
    // SHA-256 e5e00a8289db2f681052cf24a745320afc225e66b25d1e489a7c884d2fc7f11f,
    // with independent RFC6979 calculations (´fact:wdguide:custody-native-known-answer-vectors´).
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn known_answer_vector(case: &str) -> (&'static str, [u8; 32], [u8; 32], [u8; 64]) {
        let base = case.split('-').next().unwrap();
        let (restore_case, message, auxiliary, signature) = match base {
            "E0" => (
                "F",
                [0x42; 32],
                [0; 32],
                "ADA01BBE28797FB67ECF32725CDF85789621134D57C79FD9C0D7159541A0566170BA7C7ACA3365BBDD60473A767638D3D8C7B42DF80CEF2985CC61C3648659AA",
            ),
            "E1" => (
                "F",
                [0x42; 32],
                [1; 32],
                "BEE54BB77FA527DEAD9754AD805D5FB4BB708044510C1B49FA579F06E6DAB4516C906726A24ABAE149A8FACC29B50FE7B23F1B276E2791AE2FD72F4D6E30C02C",
            ),
            "X0" => (
                "X0",
                [0; 32],
                [0; 32],
                "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
            ),
            "X1" => (
                "X1",
                restoration_hex("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89"),
                restoration_hex("0000000000000000000000000000000000000000000000000000000000000001"),
                "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
            ),
            "X2" => (
                "X2",
                restoration_hex("7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C"),
                restoration_hex("C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906"),
                "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7",
            ),
            "X3" => (
                "X3",
                [0xff; 32],
                [0xff; 32],
                "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3",
            ),
            _ => panic!("unknown known-answer case"),
        };
        let selected = match (restore_case, case.split_once('-').map(|(_, suffix)| suffix)) {
            ("F", Some("invalid-public")) => "F-invalid-public",
            ("F", Some("partial")) => "F-partial",
            ("F", Some("wrong-ref")) => "F-wrong-ref",
            ("F", Some("zero")) => "F-zero",
            ("F", Some("mismatch")) => "F-neg",
            ("X0", Some("invalid-public")) => "X0-invalid-public",
            ("X0", Some("partial")) => "X0-partial",
            ("X0", Some("wrong-ref")) => "X0-wrong-ref",
            ("X0", Some("zero")) => "X0-zero",
            ("X0", Some("mismatch")) => "X0-mismatch",
            (_, None) => restore_case,
            _ => panic!("unknown known-answer control"),
        };
        (selected, message, auxiliary, restoration_hex(signature))
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn run_known_answer_case(case: &str, budget: usize) {
        use std::{
            io::{Read as _, Write as _},
            net::Shutdown,
            os::unix::net::UnixStream,
        };

        let (selected, message, auxiliary, expected) = known_answer_vector(case);
        let (descriptor, scalar) = restoration_vector(selected);
        let (transition, matching, non_matching) =
            crate::transitions::tests::restoration_load_associations(descriptor);
        let reference = if case.ends_with("wrong-ref") {
            non_matching
        } else {
            matching
        };
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        let count = if case.ends_with("partial") { 7 } else { 32 };
        writer.write_all(&scalar[..count]).unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
        let ending = {
            let mut half = StdUnixReadHalf::new(&mut reader);
            let future = ScalarConstruction::restore(
                descriptor,
                &transition,
                reference,
                &mut half,
                budget,
                Some(KnownAnswerInput::new(&message, &auxiliary)),
            );
            let mut future = std::pin::pin!(future);
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            match future.as_mut().poll(&mut context) {
                std::task::Poll::Ready(ending) => ending,
                std::task::Poll::Pending => panic!("the std socket restoration must finish"),
            }
        };
        if case.ends_with("invalid-public") || case.ends_with("wrong-ref") {
            let mut unread = [0; 32];
            reader.read_exact(&mut unread).unwrap();
        }
        assert!(ending.batch.cause.is_none());
        assert!(!ending.batch.unconfirmed);
        assert_eq!(ending.batch.accounts.len(), 1);
        assert_eq!(ending.batch.accounts[0].slot, 0);
        assert_eq!(
            ending.batch.accounts[0].completion,
            Completion::Erased {
                unlock: Release::Confirmed,
                unmap: Release::Confirmed
            }
        );
        let public = ending.public.unwrap();
        assert_eq!(public.ended_before_completion, Some(true));
        assert_restoration_refusal(&public, case, ContextState::RestoreCorrespondenceRefused);
        if case.ends_with("invalid-public") {
            assert_eq!(public.restore_public, Some(false));
            assert!(matches!(
                public.restore_phase,
                Some(ContextState::RestorePublicRefused)
            ));
            assert_eq!(ending.scalar_completion, None);
            assert!(public.transfer.is_none());
            assert!(public.signed.is_none() && public.bip340_signed.is_none());
        } else {
            assert_eq!(public.restore_public, Some(true));
            assert_eq!(
                ending.scalar_completion,
                Some(Completion::Erased {
                    unlock: Release::Confirmed,
                    unmap: Release::Confirmed
                })
            );
            if case.ends_with("wrong-ref") || case.ends_with("partial") {
                assert!(matches!(
                    public.restore_phase,
                    Some(ContextState::RestoreFillRefused)
                ));
                assert!(public.signed.is_none() && public.bip340_signed.is_none());
                if case.ends_with("partial") {
                    assert_eq!(public.transfer.unwrap().accepted(), 7);
                } else {
                    assert!(public.transfer.is_none());
                }
            } else {
                assert_eq!(public.transfer.unwrap().accepted(), 32);
                if case.ends_with("zero") {
                    assert_eq!(public.validity, Some(false));
                    assert!(matches!(
                        public.restore_phase,
                        Some(ContextState::ScalarChecked)
                    ));
                    assert!(public.signed.is_none() && public.bip340_signed.is_none());
                } else if case.ends_with("mismatch") {
                    assert_eq!(public.validity, Some(true));
                    assert_eq!(public.correspondence, Some(false));
                    assert!(matches!(
                        public.restore_phase,
                        Some(ContextState::RestoreCorrespondenceRefused)
                    ));
                    assert!(public.signed.is_none() && public.bip340_signed.is_none());
                } else {
                    assert_eq!(public.validity, Some(true));
                    assert_eq!(public.correspondence, Some(true));
                    let actual = if case.starts_with('E') {
                        assert_eq!(public.signed, Some(true));
                        assert!(matches!(
                            public.restore_phase,
                            Some(ContextState::EcdsaSerialized)
                        ));
                        public.compact.unwrap()
                    } else {
                        assert_eq!(public.bip340_signed, Some(true));
                        assert!(matches!(
                            public.restore_phase,
                            Some(ContextState::Bip340Signed)
                        ));
                        public.bip340_signature.unwrap()
                    };
                    assert!(actual == expected);
                    let mut changed = expected;
                    changed[0] ^= 1;
                    assert!(actual != changed);
                }
            }
        }
        println!("custody known answer case completed: {case}");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn known_answer_cases(cases: &[&str], test: &str) {
        if let Ok(case) = std::env::var("CUSTODY_KNOWN_ANSWER_CASE") {
            let budget: usize = std::env::var("CUSTODY_KNOWN_ANSWER_BUDGET")
                .unwrap()
                .parse()
                .unwrap();
            OperationsProtection::for_credential().unwrap();
            std::thread::spawn(move || run_known_answer_case(&case, budget))
                .join()
                .unwrap();
            return;
        }
        for case in cases {
            let output = labelled_child(
                &format!("execution::tests::{test}"),
                "CUSTODY_KNOWN_ANSWER_CASE",
                case,
                "CUSTODY_KNOWN_ANSWER_BUDGET",
                two_page_budget(),
            );
            assert!(output.status.success(), "{case}: {output:?}");
            assert!(has_marker(
                &output,
                &format!("custody known answer case completed: {case}")
            ));
        }
    }

    /// Full received owners sign only after exact public correspondence and both completions.
    /// (´verif:wdguide:custody-native-known-answers´)
    /// ´test:unit:custody-native-ecdsa-known-answers´
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn custody_native_ecdsa_known_answers() {
        known_answer_cases(
            &[
                "E0",
                "E1",
                "E0-invalid-public",
                "E0-partial",
                "E0-wrong-ref",
                "E0-zero",
                "E0-mismatch",
            ],
            "custody_native_ecdsa_known_answers",
        );
    }

    /// X-only received owners sign only after exact public correspondence and both completions.
    /// (´verif:wdguide:custody-native-known-answers´)
    /// ´test:unit:custody-native-bip340-known-answers´
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn custody_native_bip340_known_answers() {
        known_answer_cases(
            &[
                "X0",
                "X1",
                "X2",
                "X3",
                "X0-invalid-public",
                "X0-partial",
                "X0-wrong-ref",
                "X0-zero",
                "X0-mismatch",
            ],
            "custody_native_bip340_known_answers",
        );
    }
}
