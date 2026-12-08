use std::future::Future;

use wallet_descriptor_types::{Descriptor, KeyType};
use wallet_secret_memory::{
    socket::{SocketReadHalf, SocketWriteHalf},
    wallet_key::{FullScalar, ScalarInbound, ScalarOutbound, TransferReport, XOnlyScalar},
};

use crate::transitions::{RestRef, Transition, WorkKind, carrier_associated};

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
