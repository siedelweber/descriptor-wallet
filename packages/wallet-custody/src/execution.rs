use core::ffi::{c_int, c_uchar, c_uint};
use std::future::Future;

use secp256k1_sys::{NonceFn, PublicKey, Signature, XOnlyPublicKey};
use wallet_descriptor_types::{Descriptor, KeyType};
use wallet_secret_memory::{
    Error,
    socket::{SocketReadHalf, SocketWriteHalf},
    wallet_key::{
        Bip340AuxIn, ContextAllocation, ContextIn, ContextInOut, ContextSeedIn, EcdsaAdditionalIn,
        FullScalar, KeypairIn, KeypairOut, NativeContext, NativeLayout, ScalarIn, ScalarInbound,
        ScalarOutbound, TransferReport, XOnlyScalar,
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

    /// Accept the actual fixed-flag query through the private checked layout.
    /// (´verif:wdguide:custody-native-query´)
    /// ´test:unit:custody-native-query´
    #[test]
    fn custody_native_query() {
        assert_eq!(native_layout().err(), None);
    }
}
