use std::{
    mem::size_of,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
};
use wallet_custody::{
    CustodyAnswer, CustodyCompletion, CustodyPhase, CustodyRequest, FrozenCustodyRequest,
};
use wallet_descriptor_types::{
    Descriptor, DescriptorType, DescriptorVisitor, EnumerationFailure, EnumerationResult, Program,
};
use wallet_rest_types::{CollectionLimits, DescriptorCollector, KeyStore, RestAllowance};

use crate::{
    Admission, AdmissionCompletion, AdmissionRefusal, AdmissionRequest, AdmissionSource,
    IngressRefusal, OpenStatus, Operand, Rejected, RetireHandle, Retirement, RetirementReport,
    Signature, SigningCause, SigningCompletion, SigningPermit, SigningRefusal, SigningRequest,
    WalletLimits,
    control::RequestControl,
    guard,
    permit::{AdmissionRecord, MAX_GENERATION},
    startup::StartupState,
};

const NOT_READY: u8 = 0;
const READY: u8 = 1;
const STOPPED: u8 = 2;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequestRef {
    slot: u32,
    generation: u64,
}

impl RequestRef {
    fn next(self) -> Option<Self> {
        Some(Self {
            slot: self.slot,
            generation: self.generation.checked_add(1)?,
        })
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Queued,
    Reserved,
    Running,
    FaultHeld,
    AnswerReady,
    Delivering,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ending {
    Outstanding,
    Accounted,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::enum_variant_names,
    reason = "The guide names NonEscape escape knowledge"
)]
pub(crate) enum Escape {
    Unestablished,
    NonEscape,
    Exact(Signature),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Catalogue {
    Unknown,
    Absent,
    Invalid,
    Present,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum RetirementKnowledge {
    Unknown,
    Nonretired,
    Retired,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Knowledge {
    catalogue: Catalogue,
    retirement: RetirementKnowledge,
    program_admitted: bool,
    admission_open: bool,
    custody_phase: Option<CustodyPhase>,
    live_material: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ordinary {
    Signed(Signature),
    Refused(SigningRefusal),
    Unavailable,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Ordinary(Ordinary),
    Fault(SigningCause),
    Execute,
    Retired,
}

pub(crate) struct Accounts {
    pub(crate) request_slots: AtomicU32,
    custody_slots: AtomicU32,
    pub(crate) queued: AtomicU32,
    pub(crate) public_bytes: AtomicU64,
    limits: WalletLimits,
    slots: Vec<SlotState>,
}

struct SlotState {
    occupied: AtomicBool,
    generation: AtomicU64,
}

impl Accounts {
    pub(crate) fn new(limits: WalletLimits) -> Result<Self, OpenStatus> {
        let count =
            usize::try_from(limits.signing_request_slots).map_err(|_| OpenStatus::Configuration)?;
        let mut slots = Vec::new();
        if slots.try_reserve_exact(count).is_err() {
            std::process::abort();
        }
        for _ in 0..count {
            slots.push(SlotState {
                occupied: AtomicBool::new(false),
                generation: AtomicU64::new(0),
            });
        }
        Ok(Self {
            request_slots: AtomicU32::new(0),
            custody_slots: AtomicU32::new(0),
            queued: AtomicU32::new(0),
            public_bytes: AtomicU64::new(0),
            limits,
            slots,
        })
    }

    fn claim_slot(&self) -> Result<RequestRef, IngressRefusal> {
        for (index, slot) in self.slots.iter().enumerate() {
            if slot
                .occupied
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            let generation =
                slot.generation
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                        current.checked_add(1)
                    });
            if let Ok(previous) = generation {
                let slot_number = u32::try_from(index).map_err(|_| IngressRefusal::Allowance)?;
                return Ok(RequestRef {
                    slot: slot_number,
                    generation: previous + 1,
                });
            }
            slot.occupied.store(false, Ordering::Release);
        }
        Err(IngressRefusal::Allowance)
    }

    fn release_slot(&self, reference: RequestRef) {
        if let Some(slot) = self.slots.get(reference.slot as usize) {
            slot.occupied.store(false, Ordering::Release);
        }
    }

    fn reserve_u32(cell: &AtomicU32, amount: u32, limit: u32) -> Result<(), IngressRefusal> {
        cell.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current.checked_add(amount).filter(|next| *next <= limit)
        })
        .map(|_| ())
        .map_err(|_| IngressRefusal::Allowance)
    }

    pub(crate) fn reserve_u64(
        cell: &AtomicU64,
        amount: u64,
        limit: u64,
    ) -> Result<(), IngressRefusal> {
        cell.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current.checked_add(amount).filter(|next| *next <= limit)
        })
        .map(|_| ())
        .map_err(|_| IngressRefusal::Allowance)
    }

    fn release_u32(cell: &AtomicU32, amount: u32) {
        let _ = cell.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current.checked_sub(amount)
        });
    }
    pub(crate) fn release_u64(cell: &AtomicU64, amount: u64) {
        let _ = cell.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current.checked_sub(amount)
        });
    }
}

struct IngressState {
    owner: u64,
    state: AtomicU8,
    in_flight: AtomicU32,
    ingress_handles: AtomicU32,
    accounts: Arc<Accounts>,
}

impl IngressState {
    fn new(owner: u64, limits: WalletLimits) -> Result<Self, OpenStatus> {
        Ok(Self {
            owner,
            state: AtomicU8::new(NOT_READY),
            in_flight: AtomicU32::new(0),
            ingress_handles: AtomicU32::new(1),
            accounts: Arc::new(Accounts::new(limits)?),
        })
    }
    fn ready(&self) {
        self.state.store(READY, Ordering::Release);
    }
    fn startup_state(&self) -> StartupState {
        match self.state.load(Ordering::Acquire) {
            NOT_READY => StartupState::NotReady,
            READY => StartupState::Ready,
            _ => StartupState::Failed,
        }
    }
    fn stop(&self) {
        // Stop's store and in-flight read share one total order with ingress's increment and final READY read, so stop sees the submission or drains it (´spec:wdguide:signing-queue´).
        self.state.store(STOPPED, Ordering::SeqCst);
    }
}

struct IngressGuard {
    state: Arc<IngressState>,
    record: Option<Arc<AdmissionRecord>>,
    request: bool,
    custody: bool,
    queue: bool,
    bytes: u64,
    control_bytes: u64,
    slot: Option<RequestRef>,
}

impl IngressGuard {
    fn new(state: Arc<IngressState>) -> Result<Self, IngressRefusal> {
        state
            .in_flight
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                current.checked_add(1)
            })
            .map_err(|_| IngressRefusal::Allowance)?;
        Ok(Self {
            state,
            record: None,
            request: false,
            custody: false,
            queue: false,
            bytes: 0,
            control_bytes: 0,
            slot: None,
        })
    }
    fn commit(&mut self) {
        self.record = None;
        self.request = false;
        self.custody = false;
        self.queue = false;
        self.bytes = 0;
        self.control_bytes = 0;
        self.slot = None;
    }
}

impl Drop for IngressGuard {
    fn drop(&mut self) {
        if let Some(record) = &self.record {
            record.release();
        }
        if let Some(reference) = self.slot {
            self.state.accounts.release_slot(reference);
        }
        if self.request {
            Accounts::release_u32(&self.state.accounts.request_slots, 1);
        }
        if self.custody {
            Accounts::release_u32(&self.state.accounts.custody_slots, 1);
        }
        if self.queue {
            Accounts::release_u32(&self.state.accounts.queued, 1);
        }
        if self.bytes != 0 {
            Accounts::release_u64(&self.state.accounts.public_bytes, self.bytes);
        }
        if self.control_bytes != 0 {
            Accounts::release_u64(&self.state.accounts.public_bytes, self.control_bytes);
        }
        let _ = self
            .state
            .in_flight
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_sub(1)
            });
    }
}

pub(crate) struct SigningEnvelope<R, C> {
    permit: SigningPermit,
    request: R,
    completion: C,
}

impl<R, C> SigningEnvelope<R, C> {
    fn new(permit: SigningPermit, request: R, completion: C) -> Self {
        Self {
            permit,
            request,
            completion,
        }
    }
}

pub(crate) struct AdmissionEnvelope<A> {
    request: AdmissionRequest,
    completion: A,
}

pub(crate) struct DiscoveryEnvelope<V> {
    query: DescriptorType,
    limits: CollectionLimits,
    allowance: RestAllowance,
    visitor: V,
}

pub(crate) struct CustodyEnvelope<Q, D> {
    request: Q,
    completion: D,
}

impl<Q, D> CustodyEnvelope<Q, D> {
    fn new(request: Q, completion: D) -> Self {
        Self {
            request,
            completion,
        }
    }
}

pub(crate) struct Ingress<R, C, A, V, Q, D> {
    state: Arc<IngressState>,
    sender: SyncSender<QueueItem<R, C, A, V, Q, D>>,
}

struct Queued<R, C> {
    envelope: SigningEnvelope<R, C>,
    control: Arc<RequestControl>,
    charge: u64,
    reference: RequestRef,
}
enum QueueItem<R, C, A, V, Q, D> {
    Signing(Queued<R, C>),
    Admission(AdmissionEnvelope<A>, u64),
    Discovery(DiscoveryEnvelope<V>, u64),
    Custody(CustodyEnvelope<Q, D>, u64),
}
pub(crate) struct Queue<R, C, A, V, Q, D> {
    _unwind: guard::AbortOnUnwind,
    receiver: Receiver<QueueItem<R, C, A, V, Q, D>>,
}
impl<R, C, A, V, Q, D> Queue<R, C, A, V, Q, D> {
    fn try_recv(&self) -> Result<QueueItem<R, C, A, V, Q, D>, mpsc::TryRecvError> {
        self.receiver.try_recv()
    }

    #[cfg(test)]
    fn recv(&self) -> Result<QueueItem<R, C, A, V, Q, D>, mpsc::RecvError> {
        self.receiver.recv()
    }
}
type NewIngress<R, C, A, V, Q, D> =
    Result<(Ingress<R, C, A, V, Q, D>, Queue<R, C, A, V, Q, D>), OpenStatus>;

impl<R, C, A, V, Q, D> Clone for Ingress<R, C, A, V, Q, D> {
    fn clone(&self) -> Self {
        self.state.ingress_handles.fetch_add(1, Ordering::AcqRel);
        Self {
            state: Arc::clone(&self.state),
            sender: self.sender.clone(),
        }
    }
}

impl<R, C, A, V, Q, D> Drop for Ingress<R, C, A, V, Q, D> {
    fn drop(&mut self) {
        if self.state.ingress_handles.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.state.stop();
        }
    }
}

impl<R, C, A, V, Q, D> Ingress<R, C, A, V, Q, D>
where
    R: SigningRequest + Send + 'static,
    C: SigningCompletion + Send + 'static,
    A: AdmissionCompletion + Send + 'static,
    V: DescriptorVisitor + Send + 'static,
    Q: CustodyRequest + Send + 'static,
    D: CustodyCompletion + Send + 'static,
    Q::GenerationAuthorization: Send + 'static,
    Q::RetirementAuthorization: Send + 'static,
    Q::RenewUseAuthorization: Send + 'static,
{
    fn new(owner: u64, limits: WalletLimits) -> NewIngress<R, C, A, V, Q, D> {
        let capacity =
            usize::try_from(limits.queued_envelopes).map_err(|_| OpenStatus::Configuration)?;
        let (sender, receiver) = mpsc::sync_channel(capacity);
        Ok((
            Self {
                state: Arc::new(IngressState::new(owner, limits)?),
                sender,
            },
            Queue {
                _unwind: guard::AbortOnUnwind,
                receiver,
            },
        ))
    }

    fn ready(&self) {
        self.state.ready();
    }
    fn stop(&self) {
        self.state.stop();
    }

    // Admission transfers the envelope only after its claim and charges succeed (´alg:wdguide:signing-ingress´).
    fn submit(
        &self,
        envelope: SigningEnvelope<R, C>,
    ) -> Result<RetireHandle, Rejected<SigningEnvelope<R, C>>> {
        if guard::on_wallet_thread() {
            return Err(Rejected::new(IngressRefusal::Reentry, envelope));
        }
        if self.state.state.load(Ordering::Acquire) != READY {
            return Err(Rejected::new(IngressRefusal::OwnerStopped, envelope));
        }
        if !envelope
            .permit
            .valid(self.state.owner, *envelope.permit.descriptor())
        {
            return Err(Rejected::new(IngressRefusal::InvalidPermit, envelope));
        }
        if envelope.permit.record().outstanding()
            || self.state.accounts.queued.load(Ordering::Acquire)
                >= self.state.accounts.limits.queued_envelopes
        {
            return Err(Rejected::new(IngressRefusal::Busy, envelope));
        }
        let mut rollback = match IngressGuard::new(Arc::clone(&self.state)) {
            Ok(guard) => guard,
            Err(reason) => return Err(Rejected::new(reason, envelope)),
        };
        if self.state.state.load(Ordering::Acquire) != READY {
            return Err(Rejected::new(IngressRefusal::OwnerStopped, envelope));
        }
        if let Err(reason) = envelope.permit.record().claim(&envelope.permit) {
            return Err(Rejected::new(reason, envelope));
        }
        rollback.record = Some(Arc::clone(envelope.permit.record()));
        if let Err(reason) = Accounts::reserve_u32(
            &self.state.accounts.request_slots,
            1,
            self.state.accounts.limits.signing_request_slots,
        ) {
            return Err(Rejected::new(reason, envelope));
        }
        rollback.request = true;
        let reference = match self.state.accounts.claim_slot() {
            Ok(reference) => reference,
            Err(reason) => return Err(Rejected::new(reason, envelope)),
        };
        rollback.slot = Some(reference);
        if Accounts::reserve_u32(
            &self.state.accounts.queued,
            1,
            self.state.accounts.limits.queued_envelopes,
        )
        .is_err()
        {
            return Err(Rejected::new(IngressRefusal::Busy, envelope));
        }
        rollback.queue = true;
        let layout = size_of::<SigningEnvelope<R, C>>()
            .checked_add(size_of::<RequestSlot<R, C>>())
            .and_then(|n| n.checked_add(size_of::<Operand>()))
            .and_then(|n| n.checked_add(size_of::<[u8; 64]>()));
        let charge = match layout.and_then(|n| u64::try_from(n).ok()) {
            Some(charge) => charge,
            None => return Err(Rejected::new(IngressRefusal::Allowance, envelope)),
        };
        if let Err(reason) = Accounts::reserve_u64(
            &self.state.accounts.public_bytes,
            charge,
            self.state.accounts.limits.retained_public_bytes,
        ) {
            return Err(Rejected::new(reason, envelope));
        }
        rollback.bytes = charge;
        let control_charge = match u64::try_from(size_of::<RequestControl>()) {
            Ok(n) => n,
            Err(_) => return Err(Rejected::new(IngressRefusal::Allowance, envelope)),
        };
        if let Err(reason) = Accounts::reserve_u64(
            &self.state.accounts.public_bytes,
            control_charge,
            self.state.accounts.limits.retained_public_bytes,
        ) {
            return Err(Rejected::new(reason, envelope));
        }
        rollback.control_bytes = control_charge;
        let control = Arc::new(RequestControl::new(
            Arc::clone(envelope.permit.record()),
            Arc::clone(&self.state.accounts),
            control_charge,
        ));
        rollback.control_bytes = 0;
        if self.state.state.load(Ordering::SeqCst) != READY {
            return Err(Rejected::new(IngressRefusal::OwnerStopped, envelope));
        }
        let queued = Queued {
            envelope,
            control: Arc::clone(&control),
            charge,
            reference,
        };
        match self.sender.try_send(QueueItem::Signing(queued)) {
            Ok(()) => {
                rollback.commit();
                Ok(RetireHandle::new(control))
            }
            Err(TrySendError::Full(QueueItem::Signing(queued))) => {
                Err(Rejected::new(IngressRefusal::Busy, queued.envelope))
            }
            Err(TrySendError::Disconnected(QueueItem::Signing(queued))) => {
                Err(Rejected::new(IngressRefusal::OwnerStopped, queued.envelope))
            }
            Err(_) => unreachable!("sender returned a different envelope variant"),
        }
    }

    fn submit_admission(
        &self,
        envelope: AdmissionEnvelope<A>,
    ) -> Result<(), Rejected<AdmissionEnvelope<A>>> {
        if guard::on_wallet_thread() {
            return Err(Rejected::new(IngressRefusal::Reentry, envelope));
        }
        if self.state.state.load(Ordering::Acquire) != READY {
            return Err(Rejected::new(IngressRefusal::OwnerStopped, envelope));
        }
        if self.state.accounts.queued.load(Ordering::Acquire)
            >= self.state.accounts.limits.queued_envelopes
        {
            return Err(Rejected::new(IngressRefusal::Busy, envelope));
        }
        let mut rollback = match IngressGuard::new(Arc::clone(&self.state)) {
            Ok(guard) => guard,
            Err(reason) => return Err(Rejected::new(reason, envelope)),
        };
        if Accounts::reserve_u32(
            &self.state.accounts.queued,
            1,
            self.state.accounts.limits.queued_envelopes,
        )
        .is_err()
        {
            return Err(Rejected::new(IngressRefusal::Busy, envelope));
        }
        rollback.queue = true;
        let Some(charge) = u64::try_from(size_of::<AdmissionEnvelope<A>>()).ok() else {
            return Err(Rejected::new(IngressRefusal::Allowance, envelope));
        };
        if let Err(reason) = Accounts::reserve_u64(
            &self.state.accounts.public_bytes,
            charge,
            self.state.accounts.limits.retained_public_bytes,
        ) {
            return Err(Rejected::new(reason, envelope));
        }
        rollback.bytes = charge;
        if self.state.state.load(Ordering::SeqCst) != READY {
            return Err(Rejected::new(IngressRefusal::OwnerStopped, envelope));
        }
        match self.sender.try_send(QueueItem::Admission(envelope, charge)) {
            Ok(()) => {
                rollback.commit();
                Ok(())
            }
            Err(TrySendError::Full(QueueItem::Admission(envelope, _))) => {
                Err(Rejected::new(IngressRefusal::Busy, envelope))
            }
            Err(TrySendError::Disconnected(QueueItem::Admission(envelope, _))) => {
                Err(Rejected::new(IngressRefusal::OwnerStopped, envelope))
            }
            Err(_) => unreachable!("sender returned a different envelope variant"),
        }
    }

    fn submit_discovery(
        &self,
        envelope: DiscoveryEnvelope<V>,
    ) -> Result<(), Rejected<DiscoveryEnvelope<V>>> {
        if guard::on_wallet_thread() {
            return Err(Rejected::new(IngressRefusal::Reentry, envelope));
        }
        if self.state.state.load(Ordering::Acquire) != READY {
            return Err(Rejected::new(IngressRefusal::OwnerStopped, envelope));
        }
        if self.state.accounts.queued.load(Ordering::Acquire)
            >= self.state.accounts.limits.queued_envelopes
        {
            return Err(Rejected::new(IngressRefusal::Busy, envelope));
        }
        if envelope.limits.max_rows() > self.state.accounts.limits.enumeration_rows {
            return Err(Rejected::new(IngressRefusal::Allowance, envelope));
        }
        let mut rollback = match IngressGuard::new(Arc::clone(&self.state)) {
            Ok(guard) => guard,
            Err(reason) => return Err(Rejected::new(reason, envelope)),
        };
        if Accounts::reserve_u32(
            &self.state.accounts.queued,
            1,
            self.state.accounts.limits.queued_envelopes,
        )
        .is_err()
        {
            return Err(Rejected::new(IngressRefusal::Busy, envelope));
        }
        rollback.queue = true;
        let backing = usize::try_from(envelope.limits.max_rows())
            .ok()
            .and_then(|rows| rows.checked_mul(size_of::<Option<Descriptor>>()));
        let Some(charge) = backing
            .and_then(|backing| size_of::<DiscoveryEnvelope<V>>().checked_add(backing))
            .and_then(|bytes| u64::try_from(bytes).ok())
        else {
            return Err(Rejected::new(IngressRefusal::Allowance, envelope));
        };
        if let Err(reason) = Accounts::reserve_u64(
            &self.state.accounts.public_bytes,
            charge,
            self.state.accounts.limits.retained_public_bytes,
        ) {
            return Err(Rejected::new(reason, envelope));
        }
        rollback.bytes = charge;
        if self.state.state.load(Ordering::SeqCst) != READY {
            return Err(Rejected::new(IngressRefusal::OwnerStopped, envelope));
        }
        match self.sender.try_send(QueueItem::Discovery(envelope, charge)) {
            Ok(()) => {
                rollback.commit();
                Ok(())
            }
            Err(TrySendError::Full(QueueItem::Discovery(envelope, _))) => {
                Err(Rejected::new(IngressRefusal::Busy, envelope))
            }
            Err(TrySendError::Disconnected(QueueItem::Discovery(envelope, _))) => {
                Err(Rejected::new(IngressRefusal::OwnerStopped, envelope))
            }
            Err(_) => unreachable!("sender returned a different envelope variant"),
        }
    }

    // Custody request methods run only after bounded ingress accepts both objects (´alg:wdguide:signing-custody-envelope´).
    fn submit_custody(
        &self,
        envelope: CustodyEnvelope<Q, D>,
    ) -> Result<(), Rejected<CustodyEnvelope<Q, D>>> {
        if guard::on_wallet_thread() {
            return Err(Rejected::new(IngressRefusal::Reentry, envelope));
        }
        if self.state.state.load(Ordering::Acquire) != READY {
            return Err(Rejected::new(IngressRefusal::OwnerStopped, envelope));
        }
        if self.state.accounts.queued.load(Ordering::Acquire)
            >= self.state.accounts.limits.queued_envelopes
        {
            return Err(Rejected::new(IngressRefusal::Busy, envelope));
        }
        let selection = u32::try_from(size_of::<Q::Selection>());
        if !matches!(selection, Ok(bytes) if bytes <= self.state.accounts.limits.selection_bytes) {
            return Err(Rejected::new(IngressRefusal::Allowance, envelope));
        }
        let charge = size_of::<CustodyEnvelope<Q, D>>()
            .checked_add(size_of::<CustodySlot<Q, D>>())
            .and_then(|bytes| u64::try_from(bytes).ok());
        let Some(charge) = charge else {
            return Err(Rejected::new(IngressRefusal::Allowance, envelope));
        };
        let mut rollback = match IngressGuard::new(Arc::clone(&self.state)) {
            Ok(guard) => guard,
            Err(reason) => return Err(Rejected::new(reason, envelope)),
        };
        if Accounts::reserve_u32(
            &self.state.accounts.queued,
            1,
            self.state.accounts.limits.queued_envelopes,
        )
        .is_err()
        {
            return Err(Rejected::new(IngressRefusal::Busy, envelope));
        }
        rollback.queue = true;
        // Startup refuses zero durable capacity, so busy durable-operation slots are this reservation's only refusal (´dec:wdesign:durable-capacity´), (´alg:wdguide:signing-custody-envelope´).
        if Accounts::reserve_u32(
            &self.state.accounts.custody_slots,
            1,
            self.state.accounts.limits.durable_operation_slots,
        )
        .is_err()
        {
            return Err(Rejected::new(IngressRefusal::Allowance, envelope));
        }
        rollback.custody = true;
        if let Err(reason) = Accounts::reserve_u64(
            &self.state.accounts.public_bytes,
            charge,
            self.state.accounts.limits.retained_public_bytes,
        ) {
            return Err(Rejected::new(reason, envelope));
        }
        rollback.bytes = charge;
        if self.state.state.load(Ordering::SeqCst) != READY {
            return Err(Rejected::new(IngressRefusal::OwnerStopped, envelope));
        }
        match self.sender.try_send(QueueItem::Custody(envelope, charge)) {
            Ok(()) => {
                rollback.commit();
                Ok(())
            }
            Err(TrySendError::Full(QueueItem::Custody(envelope, _))) => {
                Err(Rejected::new(IngressRefusal::Busy, envelope))
            }
            Err(TrySendError::Disconnected(QueueItem::Custody(envelope, _))) => {
                Err(Rejected::new(IngressRefusal::OwnerStopped, envelope))
            }
            Err(_) => unreachable!("sender returned a different envelope variant"),
        }
    }
}

pub(crate) struct AdmissionBook {
    owner: u64,
    records: Vec<Arc<AdmissionRecord>>,
    capacity: usize,
    accounts: Arc<Accounts>,
}

impl AdmissionBook {
    fn new(owner: u64, limits: WalletLimits, accounts: Arc<Accounts>) -> Result<Self, OpenStatus> {
        let count = limits
            .live_key_slots
            .checked_add(limits.candidate_slots)
            .ok_or(OpenStatus::Configuration)?;
        let capacity = usize::try_from(count).map_err(|_| OpenStatus::Configuration)?;
        let mut records = Vec::new();
        if records.try_reserve_exact(capacity).is_err() {
            std::process::abort();
        }
        Ok(Self {
            owner,
            records,
            capacity,
            accounts,
        })
    }

    fn issue<S: AdmissionSource, A: AdmissionCompletion>(
        &mut self,
        source: &mut S,
        envelope: AdmissionEnvelope<A>,
        facts: PermitFacts,
    ) {
        let descriptor = *envelope.request.descriptor();
        let AdmissionEnvelope {
            request,
            completion,
        } = envelope;
        guard::destroy(request);
        if facts.catalogue == Catalogue::Invalid {
            guard::invoke(|| completion.refused(AdmissionRefusal::InvalidDescriptor));
            return;
        }
        if facts.catalogue != Catalogue::Present
            || facts.retirement != RetirementKnowledge::Nonretired
            || matches!(
                facts.phase,
                Some(CustodyPhase::Retiring | CustodyPhase::RetirementHeld)
            )
            || !facts.owner_open
        {
            guard::invoke(|| completion.refused(AdmissionRefusal::Held));
            return;
        }
        self.records.retain(|record| Arc::strong_count(record) != 1);
        let index = self
            .records
            .iter()
            .position(|record| record.descriptor() == descriptor);
        if let Some(index) = index {
            let record = &self.records[index];
            let refusal = if record.closed() && (record.outstanding() || facts.old_work_unaccounted)
            {
                Some(AdmissionRefusal::Held)
            } else if record.outstanding() {
                Some(AdmissionRefusal::Busy)
            } else if record.closed() && record.generation() == MAX_GENERATION {
                Some(AdmissionRefusal::CounterExhausted)
            } else {
                None
            };
            if let Some(reason) = refusal {
                guard::invoke(|| completion.refused(reason));
                return;
            }
        } else if self.records.len() >= self.capacity {
            guard::invoke(|| completion.refused(AdmissionRefusal::Allowance));
            return;
        }
        let charge = if index.is_none() {
            let charge = match u64::try_from(size_of::<AdmissionRecord>()) {
                Ok(n) => n,
                Err(_) => {
                    guard::invoke(|| completion.refused(AdmissionRefusal::Allowance));
                    return;
                }
            };
            if Accounts::reserve_u64(
                &self.accounts.public_bytes,
                charge,
                self.accounts.limits.retained_public_bytes,
            )
            .is_err()
            {
                guard::invoke(|| completion.refused(AdmissionRefusal::Allowance));
                return;
            }
            Some(charge)
        } else {
            None
        };
        let answer = guard::invoke(|| source.query(&descriptor));
        if answer == Admission::Held {
            if let Some(charge) = charge {
                Accounts::release_u64(&self.accounts.public_bytes, charge);
            }
            guard::invoke(|| completion.refused(AdmissionRefusal::Held));
            return;
        }
        let record = if let Some(index) = index {
            let record = Arc::clone(&self.records[index]);
            if let Err(reason) = record.reopen() {
                guard::invoke(|| completion.refused(reason));
                return;
            }
            record
        } else {
            let Some(charge) = charge else {
                std::process::abort();
            };
            let record = Arc::new(AdmissionRecord::new(
                descriptor,
                self.owner,
                1,
                Arc::clone(&self.accounts),
                charge,
            ));
            self.records.push(Arc::clone(&record));
            record
        };
        guard::invoke(|| completion.admitted(SigningPermit::new(record)));
    }

    fn custody_retire_admitted(&self, descriptor: Descriptor) {
        if let Some(record) = self
            .records
            .iter()
            .find(|record| record.descriptor() == descriptor)
        {
            record.close();
        }
    }
}

#[derive(Copy, Clone)]
pub(crate) struct PermitFacts {
    catalogue: Catalogue,
    retirement: RetirementKnowledge,
    phase: Option<CustodyPhase>,
    owner_open: bool,
    old_work_unaccounted: bool,
}

pub(crate) struct RequestSlot<R, C> {
    reference: RequestRef,
    owner: u64,
    permit: SigningPermit,
    request: Option<R>,
    completion: Option<C>,
    descriptor: Option<Descriptor>,
    operand: Option<[u8; 32]>,
    shape: Result<(), SigningRefusal>,
    association: bool,
    phase: Phase,
    ending: Ending,
    escape: Escape,
    ordinary: Option<Ordinary>,
    cause: Option<SigningCause>,
    accounted_report: bool,
    control: Arc<RequestControl>,
    charge: u64,
}

impl<R: SigningRequest, C: SigningCompletion> RequestSlot<R, C> {
    fn from_queued(queued: Queued<R, C>, owner: u64, accounts: &Accounts) -> Self {
        Accounts::release_u32(&accounts.queued, 1);
        let SigningEnvelope {
            permit,
            request,
            completion,
        } = queued.envelope;
        Self {
            reference: queued.reference,
            owner,
            permit,
            request: Some(request),
            completion: Some(completion),
            descriptor: None,
            operand: None,
            shape: Ok(()),
            association: false,
            phase: Phase::Queued,
            ending: Ending::Outstanding,
            escape: Escape::Unestablished,
            ordinary: None,
            cause: None,
            accounted_report: false,
            control: queued.control,
            charge: queued.charge,
        }
    }

    fn prepare(&mut self) {
        let Some(request) = &self.request else {
            return;
        };
        let descriptor = guard::invoke(|| *request.descriptor());
        let association = guard::invoke(|| request.permit().clone());
        let mut operand = Operand::new();
        guard::invoke(|| request.write_operand(&mut operand));
        self.association = association.identifies(self.owner, descriptor)
            && Arc::ptr_eq(association.record(), self.permit.record())
            && *self.permit.descriptor() == descriptor;
        self.descriptor = Some(descriptor);
        match operand.freeze() {
            Ok(bytes) => self.operand = Some(bytes),
            Err(reason) => self.shape = Err(reason),
        }
        if let Some(request) = self.request.take() {
            guard::destroy(request);
        }
    }

    fn validate(&mut self, facts: Knowledge) -> Decision {
        if self.control.retirement_requested() {
            self.retirement_progress();
            return Decision::Retired;
        }
        let decision = if !self.association
            || self.descriptor != Some(*self.permit.descriptor())
            || !self
                .permit
                .identifies(self.owner, *self.permit.descriptor())
        {
            Decision::Fault(SigningCause::InvalidPermit)
        } else if facts.catalogue == Catalogue::Absent {
            Decision::Ordinary(Ordinary::Refused(SigningRefusal::UnknownDescriptor))
        } else if matches!(facts.catalogue, Catalogue::Unknown | Catalogue::Invalid) {
            Decision::Fault(SigningCause::CustodyStateUnknown)
        } else if facts.retirement == RetirementKnowledge::Retired {
            Decision::Ordinary(Ordinary::Refused(SigningRefusal::RetiredDescriptor))
        } else if facts.retirement == RetirementKnowledge::Unknown {
            Decision::Fault(SigningCause::CustodyStateUnknown)
        } else if !facts.program_admitted {
            Decision::Ordinary(Ordinary::Refused(SigningRefusal::ProgramNotAdmitted))
        } else if self.shape.is_err() {
            Decision::Ordinary(Ordinary::Refused(SigningRefusal::MessageShapeMismatch))
        } else if !facts.admission_open
            || self.permit.record().closed()
            || matches!(
                facts.custody_phase,
                Some(CustodyPhase::Retiring | CustodyPhase::RetirementHeld)
            )
        {
            Decision::Ordinary(Ordinary::Refused(SigningRefusal::SigningHeld))
        } else if !facts.live_material {
            Decision::Ordinary(Ordinary::Unavailable)
        } else {
            Decision::Execute
        };
        match decision {
            Decision::Ordinary(answer) => {
                self.ordinary = Some(answer);
                self.ending = Ending::Accounted;
                self.escape = Escape::NonEscape;
                self.phase = Phase::AnswerReady;
            }
            Decision::Fault(cause) => self.fault(cause),
            Decision::Execute => self.phase = Phase::Reserved,
            Decision::Retired => self.retirement_progress(),
        }
        decision
    }

    fn start(&mut self) -> bool {
        if self.phase != Phase::Reserved || self.control.retirement_requested() {
            return false;
        }
        self.phase = Phase::Running;
        true
    }

    fn fault(&mut self, cause: SigningCause) {
        self.cause.get_or_insert(cause);
        self.control.fault_retirement();
        if matches!(self.phase, Phase::Queued | Phase::Reserved) {
            self.ending = Ending::Accounted;
            self.escape = Escape::NonEscape;
            self.phase = Phase::AnswerReady;
        } else if self.ending == Ending::Accounted {
            self.phase = Phase::AnswerReady;
        } else {
            self.phase = Phase::FaultHeld;
        }
    }

    fn retirement_progress(&mut self) {
        if !self.control.retirement_requested() {
            return;
        }
        if matches!(self.phase, Phase::Queued | Phase::Reserved) {
            if let Some(request) = self.request.take() {
                guard::destroy(request);
            }
            self.ending = Ending::Accounted;
            self.escape = Escape::NonEscape;
            self.phase = Phase::AnswerReady;
        }
    }

    fn report(
        &mut self,
        reference: RequestRef,
        subject: Descriptor,
        ending: Ending,
        escape: Escape,
        cause: Option<SigningCause>,
    ) -> bool {
        if self.reference != reference
            || self.descriptor != Some(subject)
            || self.accounted_report
            || !matches!(self.phase, Phase::Running | Phase::FaultHeld)
        {
            return false;
        }
        if let Some(cause) = cause {
            self.cause.get_or_insert(cause);
            self.control.fault_retirement();
        }
        if let (Escape::Exact(prior), Escape::Exact(current)) = (self.escape, escape) {
            if prior != current {
                self.fault(SigningCause::Primitive);
            }
        } else if matches!(
            (self.escape, escape),
            (Escape::Exact(_), Escape::NonEscape) | (Escape::NonEscape, Escape::Exact(_))
        ) {
            self.fault(SigningCause::Primitive);
        } else if self.escape == Escape::Unestablished {
            self.escape = escape;
        }
        if ending == Ending::Outstanding {
            if self.cause.is_some() {
                self.phase = Phase::FaultHeld;
            }
            return true;
        }
        self.accounted_report = true;
        self.ending = Ending::Accounted;
        if let Escape::Exact(signature) = self.escape {
            let consistent = matches!(
                (subject.program(), signature),
                (Program::EcdsaV1, Signature::Ecdsa(_)) | (Program::Bip340V1, Signature::Bip340(_))
            );
            if !consistent {
                self.fault(SigningCause::Primitive);
            } else if self.cause.is_none() {
                self.ordinary = Some(Ordinary::Signed(signature));
            }
        } else if self.cause.is_none() {
            self.fault(SigningCause::Primitive);
        }
        self.phase = Phase::AnswerReady;
        true
    }

    fn deliver(&mut self, accounts: &Accounts) -> bool {
        if self.ending != Ending::Accounted || self.phase != Phase::AnswerReady {
            return false;
        }
        if self.ordinary.is_none() && !self.control.retirement_requested() {
            self.fault(SigningCause::Primitive);
        }
        let Some(retired) = self.control.select_delivery() else {
            return false;
        };
        self.phase = Phase::Delivering;
        let Some(completion) = self.completion.take() else {
            return false;
        };
        if retired {
            let retirement = match self.escape {
                Escape::Exact(signature) => Retirement::Settled(signature),
                Escape::NonEscape => Retirement::RefusedWithoutSignature,
                Escape::Unestablished => Retirement::QuiescentOutcomeUnknown,
            };
            guard::invoke(|| completion.retired(RetirementReport::new(retirement, self.cause)));
        } else {
            match self.ordinary {
                Some(Ordinary::Signed(signature)) => guard::invoke(|| completion.signed(signature)),
                Some(Ordinary::Refused(reason)) => guard::invoke(|| completion.refused(reason)),
                Some(Ordinary::Unavailable) => guard::invoke(|| completion.unavailable()),
                None => guard::invoke(|| {
                    completion.retired(RetirementReport::new(
                        Retirement::QuiescentOutcomeUnknown,
                        self.cause,
                    ))
                }),
            }
        }
        if let Some(request) = self.request.take() {
            guard::destroy(request);
        }
        self.operand = None;
        self.ordinary = None;
        self.control.finish();
        if retired {
            self.permit.record().close_and_release();
        } else {
            self.permit.record().release();
        }
        Accounts::release_u32(&accounts.request_slots, 1);
        accounts.release_slot(self.reference);
        Accounts::release_u64(&accounts.public_bytes, self.charge);
        true
    }
}

// Request storage is reserved before admission and retained through stop (´bound:wdguide:signing-reservations´).
struct RequestArena<R, C> {
    _unwind: guard::AbortOnUnwind,
    slots: Vec<Option<RequestSlot<R, C>>>,
}

impl<R: SigningRequest, C: SigningCompletion> RequestArena<R, C> {
    fn new(limits: WalletLimits) -> Result<Self, OpenStatus> {
        let count =
            usize::try_from(limits.signing_request_slots).map_err(|_| OpenStatus::Configuration)?;
        let mut slots = Vec::new();
        if slots.try_reserve_exact(count).is_err() {
            std::process::abort();
        }
        slots.resize_with(count, || None);
        Ok(Self {
            _unwind: guard::AbortOnUnwind,
            slots,
        })
    }

    fn insert(&mut self, slot: RequestSlot<R, C>) {
        let index = usize::try_from(slot.reference.slot).ok();
        let Some(place) = index.and_then(|index| self.slots.get_mut(index)) else {
            std::process::abort();
        };
        if place.is_some() {
            std::process::abort();
        }
        *place = Some(slot);
    }

    #[cfg(test)]
    fn get_mut(&mut self, reference: RequestRef) -> Option<&mut RequestSlot<R, C>> {
        self.slots
            .get_mut(usize::try_from(reference.slot).ok()?)?
            .as_mut()
            .filter(|slot| slot.reference == reference)
    }

    fn retire_and_deliver(&mut self, accounts: &Accounts) -> bool {
        let mut outstanding = false;
        for place in &mut self.slots {
            let Some(slot) = place else {
                continue;
            };
            slot.control.fault_retirement();
            slot.retirement_progress();
            if slot.phase == Phase::Delivering || slot.deliver(accounts) {
                *place = None;
            } else {
                outstanding = true;
            }
        }
        !outstanding
    }
}

enum CustodySlot<Q: CustodyRequest, D: CustodyCompletion> {
    Queued(CustodyEnvelope<Q, D>, u64),
    Frozen {
        request: FrozenCustodyRequest<
            Q::Selection,
            Q::GenerationAuthorization,
            Q::RetirementAuthorization,
            Q::RenewUseAuthorization,
        >,
        completion: D,
        charge: u64,
        accepted: bool,
    },
}

struct CustodyArena<Q: CustodyRequest, D: CustodyCompletion> {
    _unwind: guard::AbortOnUnwind,
    slots: Vec<Option<CustodySlot<Q, D>>>,
}

impl<Q: CustodyRequest, D: CustodyCompletion> CustodyArena<Q, D> {
    fn new(limits: WalletLimits) -> Result<Self, OpenStatus> {
        let count = usize::try_from(limits.durable_operation_slots)
            .map_err(|_| OpenStatus::Configuration)?;
        let mut slots = Vec::new();
        if slots.try_reserve_exact(count).is_err() {
            std::process::abort();
        }
        slots.resize_with(count, || None);
        Ok(Self {
            _unwind: guard::AbortOnUnwind,
            slots,
        })
    }

    fn insert(&mut self, envelope: CustodyEnvelope<Q, D>, charge: u64) -> usize {
        let Some((index, slot)) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.is_none())
        else {
            std::process::abort();
        };
        *slot = Some(CustodySlot::Queued(envelope, charge));
        index
    }

    fn freeze(&mut self, index: usize) {
        let Some(slot) = self.slots.get_mut(index).and_then(Option::take) else {
            std::process::abort();
        };
        let CustodySlot::Queued(
            CustodyEnvelope {
                request,
                completion,
            },
            charge,
        ) = slot
        else {
            std::process::abort();
        };
        let request = guard::invoke(|| request.freeze());
        self.slots[index] = Some(CustodySlot::Frozen {
            request,
            completion,
            charge,
            accepted: false,
        });
    }

    // An accepted Retire closes the exact admission generation before the next queued action (´alg:wdguide:signing-custody-order´).
    fn accept(&mut self, index: usize, book: &AdmissionBook) {
        let Some(Some(CustodySlot::Frozen {
            request, accepted, ..
        })) = self.slots.get_mut(index)
        else {
            std::process::abort();
        };
        if *accepted {
            std::process::abort();
        }
        if let FrozenCustodyRequest::Retire { descriptor, .. } = request {
            book.custody_retire_admitted(*descriptor);
        }
        *accepted = true;
    }

    fn finish(&mut self, index: usize, answer: CustodyAnswer, accounts: &Accounts) {
        let Some(slot) = self.slots.get_mut(index).and_then(Option::take) else {
            std::process::abort();
        };
        let CustodySlot::Frozen {
            request,
            completion,
            charge,
            ..
        } = slot
        else {
            std::process::abort();
        };
        guard::destroy(request);
        guard::invoke(|| completion.completed(answer));
        Accounts::release_u64(&accounts.public_bytes, charge);
        Accounts::release_u32(&accounts.custody_slots, 1);
    }

    fn pending(&self) -> bool {
        self.slots.iter().any(Option::is_some)
    }
}

fn discover<K, Row, Sink, Selection, V>(
    store: &mut K,
    envelope: DiscoveryEnvelope<V>,
    storage: &mut [Option<Descriptor>],
) where
    K: KeyStore<Row, Sink, Selection>,
    Selection: Copy + Send + 'static,
    V: DescriptorVisitor,
{
    let DiscoveryEnvelope {
        query,
        limits,
        allowance,
        mut visitor,
    } = envelope;
    let collector = DescriptorCollector::new(query, limits, storage);
    let Ok(mut collector) = collector else {
        guard::invoke(|| {
            visitor.finished(EnumerationResult::Failed(EnumerationFailure::LimitExceeded))
        });
        return;
    };
    let answer = guard::invoke(|| store.for_each(collector.query(), allowance, collector.rows()));
    match collector.finish(answer) {
        Ok(collected) => {
            for descriptor in collected.iter() {
                guard::invoke(|| visitor.visit(descriptor));
            }
            guard::invoke(|| visitor.finished(EnumerationResult::Complete));
        }
        Err(cause) => guard::invoke(|| visitor.finished(EnumerationResult::Failed(cause))),
    }
}

fn stop<R, C, A, V, Q, D, K, Row, Sink, Selection>(
    ingress: &Ingress<R, C, A, V, Q, D>,
    queue: &Queue<R, C, A, V, Q, D>,
    arena: &mut RequestArena<R, C>,
    custody: &mut CustodyArena<Q, D>,
    store: &mut K,
    storage: &mut [Option<Descriptor>],
    custody_accounted: bool,
) -> StopDisposition
where
    R: SigningRequest,
    C: SigningCompletion,
    A: AdmissionCompletion,
    V: DescriptorVisitor,
    Q: CustodyRequest,
    D: CustodyCompletion,
    K: KeyStore<Row, Sink, Selection>,
    Selection: Copy + Send + 'static,
{
    let accounts = &ingress.state.accounts;
    ingress.state.stop();
    if ingress.state.in_flight.load(Ordering::SeqCst) != 0 {
        return StopDisposition::AwaitCustody;
    }
    while let Ok(item) = queue.try_recv() {
        match item {
            QueueItem::Signing(queued) => {
                arena.insert(RequestSlot::from_queued(
                    queued,
                    ingress.state.owner,
                    accounts,
                ));
            }
            QueueItem::Admission(envelope, charge) => {
                Accounts::release_u32(&accounts.queued, 1);
                let AdmissionEnvelope {
                    request,
                    completion,
                } = envelope;
                guard::destroy(request);
                guard::invoke(|| completion.refused(AdmissionRefusal::Held));
                Accounts::release_u64(&accounts.public_bytes, charge);
            }
            QueueItem::Discovery(envelope, charge) => {
                Accounts::release_u32(&accounts.queued, 1);
                discover(store, envelope, storage);
                Accounts::release_u64(&accounts.public_bytes, charge);
            }
            QueueItem::Custody(envelope, charge) => {
                Accounts::release_u32(&accounts.queued, 1);
                custody.insert(envelope, charge);
            }
        }
    }
    // Stop waits for every accepted request to reach an accounted delivery (´alg:wdguide:signing-stop´).
    if arena.retire_and_deliver(accounts) && !custody.pending() && custody_accounted {
        StopDisposition::AccountedStop
    } else {
        StopDisposition::AwaitCustody
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum StopDisposition {
    AwaitCustody,
    AccountedStop,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        WalletLifecycle,
        startup::{
            CleanupResult, StartupControl, StartupStage, StepResult, destroy_uninvoked, start_seed,
            workspace_count,
        },
    };
    use std::{
        cell::Cell,
        marker::PhantomData,
        rc::Rc,
        sync::{Barrier, mpsc},
        thread,
    };
    use wallet_rest_types::{
        CreateAnswer, EnumerationAnswer, ResolveCreationAnswer, ResolveRetirementAnswer,
        RestReport, RestoreAnswer, RetireAnswer,
    };

    fn d() -> Descriptor {
        Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &[0x02; 33]).unwrap()
    }
    fn d2() -> Descriptor {
        let mut bytes = [0x02; 33];
        bytes[32] = 0x03;
        Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &bytes).unwrap()
    }
    fn x() -> Descriptor {
        Descriptor::decode(
            b"single-key/v1",
            b"secp256k1-xonly/v1",
            &[1, 2],
            &[0x31; 32],
        )
        .unwrap()
    }
    fn limits() -> WalletLimits {
        WalletLimits {
            live_key_slots: 2,
            candidate_slots: 2,
            signing_request_slots: 2,
            durable_operation_slots: 2,
            queued_envelopes: 3,
            enumeration_rows: 2,
            retained_public_bytes: 4096,
            protected_mapping_bytes: 4096,
            selection_bytes: 32,
        }
    }
    fn make_permit(accounts: &Arc<Accounts>, descriptor: Descriptor, owner: u64) -> SigningPermit {
        let charge = u64::try_from(size_of::<AdmissionRecord>()).unwrap();
        Accounts::reserve_u64(
            &accounts.public_bytes,
            charge,
            accounts.limits.retained_public_bytes,
        )
        .unwrap();
        SigningPermit::new(Arc::new(AdmissionRecord::new(
            descriptor,
            owner,
            1,
            Arc::clone(accounts),
            charge,
        )))
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Signed(Signature),
        Refused(SigningRefusal),
        Unavailable,
        Retired(RetirementReport),
        RequestDropped(bool),
        CompletionDropped(bool),
        Visit(Descriptor),
        Finished(EnumerationResult),
        Opened(OpenStatus),
        StoreEntered,
        StoreReturned,
        IngressReentry,
        RetireReentry,
        Custody(CustodyAnswer),
        CustodyRequestDropped(bool),
        CustodyCompletionDropped(bool),
    }

    struct FakeRequest {
        descriptor: Descriptor,
        association: SigningPermit,
        writes: Vec<Vec<u8>>,
        calls: Arc<AtomicU32>,
        events: mpsc::Sender<Event>,
    }
    impl SigningRequest for FakeRequest {
        fn descriptor(&self) -> &Descriptor {
            self.calls.fetch_add(1, Ordering::AcqRel);
            &self.descriptor
        }
        fn permit(&self) -> &SigningPermit {
            self.calls.fetch_add(1, Ordering::AcqRel);
            &self.association
        }
        fn write_operand(&self, out: &mut Operand) {
            self.calls.fetch_add(1, Ordering::AcqRel);
            for bytes in &self.writes {
                out.write(bytes);
            }
        }
    }
    impl Drop for FakeRequest {
        fn drop(&mut self) {
            let _ = self
                .events
                .send(Event::RequestDropped(guard::on_wallet_thread()));
        }
    }

    struct FakeCompletion(mpsc::Sender<Event>);
    impl SigningCompletion for FakeCompletion {
        fn signed(self, signature: Signature) {
            let _ = self.0.send(Event::Signed(signature));
        }
        fn refused(self, why: SigningRefusal) {
            let _ = self.0.send(Event::Refused(why));
        }
        fn unavailable(self) {
            let _ = self.0.send(Event::Unavailable);
        }
        fn retired(self, report: RetirementReport) {
            let _ = self.0.send(Event::Retired(report));
        }
    }
    impl Drop for FakeCompletion {
        fn drop(&mut self) {
            let _ = self
                .0
                .send(Event::CompletionDropped(guard::on_wallet_thread()));
        }
    }

    struct FakeAdmission(mpsc::Sender<Result<SigningPermit, AdmissionRefusal>>);
    impl AdmissionCompletion for FakeAdmission {
        fn admitted(self, permit: SigningPermit) {
            let _ = self.0.send(Ok(permit));
        }
        fn refused(self, why: AdmissionRefusal) {
            let _ = self.0.send(Err(why));
        }
    }
    struct FakeSource {
        answer: Admission,
        calls: Arc<AtomicU32>,
    }
    impl AdmissionSource for FakeSource {
        fn query(&mut self, _: &Descriptor) -> Admission {
            self.calls.fetch_add(1, Ordering::AcqRel);
            self.answer
        }
    }

    struct FakeVisitor(mpsc::Sender<Event>);
    impl DescriptorVisitor for FakeVisitor {
        fn visit(&mut self, descriptor: &Descriptor) {
            let _ = self.0.send(Event::Visit(*descriptor));
        }
        fn finished(self, result: EnumerationResult) {
            let _ = self.0.send(Event::Finished(result));
        }
    }
    struct FakeLifecycle(mpsc::Sender<Event>);
    impl WalletLifecycle for FakeLifecycle {
        fn opened(self, status: OpenStatus) {
            let _ = self.0.send(Event::Opened(status));
        }
    }

    struct GenAuth(u8);
    struct RetireAuth;
    struct RenewAuth(u8);
    type TestFrozen = FrozenCustodyRequest<u8, GenAuth, RetireAuth, RenewAuth>;
    struct FakeCustodyRequest {
        frozen: Option<TestFrozen>,
        calls: Arc<AtomicU32>,
        events: mpsc::Sender<Event>,
    }
    impl CustodyRequest for FakeCustodyRequest {
        type Selection = u8;
        type GenerationAuthorization = GenAuth;
        type RetirementAuthorization = RetireAuth;
        type RenewUseAuthorization = RenewAuth;
        fn freeze(mut self) -> TestFrozen {
            self.calls.fetch_add(1, Ordering::AcqRel);
            self.frozen.take().unwrap()
        }
    }
    impl Drop for FakeCustodyRequest {
        fn drop(&mut self) {
            let _ = self
                .events
                .send(Event::CustodyRequestDropped(guard::on_wallet_thread()));
        }
    }
    struct FakeCustodyCompletion(mpsc::Sender<Event>);
    impl CustodyCompletion for FakeCustodyCompletion {
        fn completed(self, answer: CustodyAnswer) {
            let _ = self.0.send(Event::Custody(answer));
        }
    }
    impl Drop for FakeCustodyCompletion {
        fn drop(&mut self) {
            let _ = self
                .0
                .send(Event::CustodyCompletionDropped(guard::on_wallet_thread()));
        }
    }
    fn custody_envelope(
        frozen: TestFrozen,
        tx: &mpsc::Sender<Event>,
        calls: &Arc<AtomicU32>,
    ) -> CustodyEnvelope<FakeCustodyRequest, FakeCustodyCompletion> {
        CustodyEnvelope::new(
            FakeCustodyRequest {
                frozen: Some(frozen),
                calls: Arc::clone(calls),
                events: tx.clone(),
            },
            FakeCustodyCompletion(tx.clone()),
        )
    }
    type TestIngress = Ingress<
        FakeRequest,
        FakeCompletion,
        FakeAdmission,
        FakeVisitor,
        FakeCustodyRequest,
        FakeCustodyCompletion,
    >;
    type TestReceiver = Queue<
        FakeRequest,
        FakeCompletion,
        FakeAdmission,
        FakeVisitor,
        FakeCustodyRequest,
        FakeCustodyCompletion,
    >;
    struct ReentryVisitor {
        ingress: TestIngress,
        permit: SigningPermit,
        handle: RetireHandle,
        calls: Arc<AtomicU32>,
        events: mpsc::Sender<Event>,
    }
    impl DescriptorVisitor for ReentryVisitor {
        fn visit(&mut self, _: &Descriptor) {
            let rejected = self
                .ingress
                .submit(envelope(
                    &self.permit,
                    d(),
                    &[&[0x31; 32]],
                    &self.events,
                    &self.calls,
                ))
                .err()
                .unwrap();
            if rejected.reason() == IngressRefusal::Reentry {
                let _ = self.events.send(Event::IngressReentry);
            }
            guard::destroy(rejected.into_parts().1);
            if self.handle.request_retirement() == crate::RetirementControl::Reentry {
                let _ = self.events.send(Event::RetireReentry);
            }
        }
        fn finished(self, result: EnumerationResult) {
            let _ = self.events.send(Event::Finished(result));
        }
    }
    fn setup() -> (
        TestIngress,
        TestReceiver,
        SigningPermit,
        mpsc::Sender<Event>,
        mpsc::Receiver<Event>,
    ) {
        let (ingress, receiver) = TestIngress::new(17, limits()).unwrap();
        let permit = make_permit(&ingress.state.accounts, d(), 17);
        let (tx, rx) = mpsc::channel();
        (ingress, receiver, permit, tx, rx)
    }
    fn envelope(
        permit: &SigningPermit,
        descriptor: Descriptor,
        writes: &[&[u8]],
        tx: &mpsc::Sender<Event>,
        calls: &Arc<AtomicU32>,
    ) -> SigningEnvelope<FakeRequest, FakeCompletion> {
        SigningEnvelope::new(
            permit.clone(),
            FakeRequest {
                descriptor,
                association: permit.clone(),
                writes: writes.iter().map(|bytes| bytes.to_vec()).collect(),
                calls: Arc::clone(calls),
                events: tx.clone(),
            },
            FakeCompletion(tx.clone()),
        )
    }
    fn take_slot(
        receiver: &TestReceiver,
        accounts: &Accounts,
    ) -> RequestSlot<FakeRequest, FakeCompletion> {
        let QueueItem::Signing(queued) = receiver.try_recv().unwrap() else {
            panic!("expected signing envelope");
        };
        RequestSlot::from_queued(queued, 17, accounts)
    }
    fn known() -> Knowledge {
        Knowledge {
            catalogue: Catalogue::Present,
            retirement: RetirementKnowledge::Nonretired,
            program_admitted: true,
            admission_open: true,
            custody_phase: Some(CustodyPhase::Live),
            live_material: true,
        }
    }
    fn fake_signature() -> Signature {
        Signature::Ecdsa([0x42; 64])
    }

    /// ´test:unit:signing-operand-cases´
    #[test]
    fn signing_operand_cases() {
        for (writes, expected) in [
            (vec![], Err(SigningRefusal::MessageShapeMismatch)),
            (
                vec![vec![0x31; 31]],
                Err(SigningRefusal::MessageShapeMismatch),
            ),
            (vec![vec![0x31; 32]], Ok([0x31; 32])),
            (
                vec![vec![0x31; 33]],
                Err(SigningRefusal::MessageShapeMismatch),
            ),
            (
                vec![vec![0x31; 32], vec![0x31; 32]],
                Err(SigningRefusal::MessageShapeMismatch),
            ),
            (
                vec![vec![0x31; 31], vec![0x31; 32]],
                Err(SigningRefusal::MessageShapeMismatch),
            ),
        ] {
            let mut operand = Operand::new();
            for bytes in &writes {
                operand.write(bytes);
            }
            assert_eq!(operand.freeze(), expected);
        }
        let (ingress, receiver, permit, tx, _rx) = setup();
        ingress.ready();
        let calls = Arc::new(AtomicU32::new(0));
        let accepted = ingress.submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls));
        assert!(accepted.is_ok());
        assert_eq!(calls.load(Ordering::Acquire), 0);
        let mut slot = take_slot(&receiver, &ingress.state.accounts);
        guard::wallet_thread(|| slot.prepare());
        assert_eq!(calls.load(Ordering::Acquire), 3);
        assert_eq!(slot.operand, Some([0x31; 32]));
        assert!(slot.association);
        slot.ordinary = Some(Ordinary::Unavailable);
        slot.phase = Phase::AnswerReady;
        slot.ending = Ending::Accounted;
        slot.escape = Escape::NonEscape;
        assert!(guard::wallet_thread(
            || slot.deliver(&ingress.state.accounts)
        ));
        let mut mismatch = envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls);
        mismatch.request.association = make_permit(&ingress.state.accounts, d2(), 17);
        let _handle = ingress.submit(mismatch).ok().unwrap();
        let mut slot = take_slot(&receiver, &ingress.state.accounts);
        guard::wallet_thread(|| slot.prepare());
        assert!(!slot.association);
        assert_eq!(
            slot.validate(known()),
            Decision::Fault(SigningCause::InvalidPermit)
        );
        assert!(slot.deliver(&ingress.state.accounts));
    }

    /// ´test:unit:signing-ingress-cases´
    #[test]
    fn signing_ingress_cases() {
        let (ingress, receiver, permit, tx, _rx) = setup();
        let calls = Arc::new(AtomicU32::new(0));
        let make = || envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls);
        let rejected = ingress.submit(make()).err().unwrap();
        assert_eq!(rejected.reason(), IngressRefusal::OwnerStopped);
        guard::destroy(rejected.into_parts().1);
        ingress.ready();
        let reentry = guard::wallet_thread(|| ingress.submit(make()).err().unwrap());
        assert_eq!(reentry.reason(), IngressRefusal::Reentry);
        guard::destroy(reentry.into_parts().1);
        let foreign = make_permit(&ingress.state.accounts, d(), 99);
        let rejected = ingress
            .submit(envelope(&foreign, d(), &[&[0x31; 32]], &tx, &calls))
            .err()
            .unwrap();
        assert_eq!(rejected.reason(), IngressRefusal::InvalidPermit);
        guard::destroy(rejected.into_parts().1);
        let handle = ingress.submit(make()).ok().unwrap();
        assert_eq!(calls.load(Ordering::Acquire), 0);
        let (admission_tx, _admission_rx) = mpsc::channel();
        let admission = AdmissionEnvelope {
            request: AdmissionRequest::new(d()),
            completion: FakeAdmission(admission_tx),
        };
        assert!(ingress.submit_admission(admission).is_ok());
        let occupied = ingress.submit(make()).err().unwrap();
        assert_eq!(occupied.reason(), IngressRefusal::Busy);
        guard::destroy(occupied.into_parts().1);
        let mut slot = take_slot(&receiver, &ingress.state.accounts);
        assert_eq!(
            ingress.state.accounts.request_slots.load(Ordering::Acquire),
            1
        );
        slot.prepare();
        assert_eq!(slot.validate(known()), Decision::Execute);
        assert!(slot.start());
        assert!(slot.report(
            slot.reference,
            d(),
            Ending::Accounted,
            Escape::Exact(fake_signature()),
            None
        ));
        assert!(slot.deliver(&ingress.state.accounts));
        assert_eq!(
            handle.request_retirement(),
            crate::RetirementControl::TooLateToRequestRetirement
        );
        assert_eq!(
            ingress.state.accounts.request_slots.load(Ordering::Acquire),
            0
        );
        let first_reference = slot.reference;
        drop(slot);
        let retained = ingress.state.accounts.public_bytes.load(Ordering::Acquire);
        drop(handle);
        assert_eq!(
            ingress.state.accounts.public_bytes.load(Ordering::Acquire),
            retained - u64::try_from(size_of::<RequestControl>()).unwrap()
        );
        let QueueItem::Admission(admission, charge) = receiver.try_recv().unwrap() else {
            panic!("expected admission envelope");
        };
        Accounts::release_u32(&ingress.state.accounts.queued, 1);
        guard::destroy(admission);
        Accounts::release_u64(&ingress.state.accounts.public_bytes, charge);
        let next_handle = ingress.submit(make()).ok().unwrap();
        let mut next_slot = take_slot(&receiver, &ingress.state.accounts);
        assert_eq!(next_slot.reference.slot, first_reference.slot);
        assert_eq!(
            next_slot.reference.generation,
            first_reference.generation + 1
        );
        next_slot.prepare();
        assert_eq!(
            next_slot.validate(Knowledge {
                live_material: false,
                ..known()
            }),
            Decision::Ordinary(Ordinary::Unavailable)
        );
        assert!(next_slot.deliver(&ingress.state.accounts));
        drop(next_handle);
        for resource in &ingress.state.accounts.slots {
            resource.generation.store(u64::MAX, Ordering::Release);
        }
        let exhausted = ingress.submit(make()).err().unwrap();
        assert_eq!(exhausted.reason(), IngressRefusal::Allowance);
        guard::destroy(exhausted.into_parts().1);
        assert_eq!(
            Accounts::reserve_u32(&AtomicU32::new(u32::MAX), 1, u32::MAX),
            Err(IngressRefusal::Allowance)
        );
        assert_eq!(
            Accounts::reserve_u64(&AtomicU64::new(u64::MAX), 1, u64::MAX),
            Err(IngressRefusal::Allowance)
        );
        let mut zero = limits();
        zero.signing_request_slots = 0;
        let (zero_ingress, _zero_receiver) = TestIngress::new(17, zero).unwrap();
        zero_ingress.ready();
        let zero_permit = make_permit(&zero_ingress.state.accounts, d(), 17);
        let refused = zero_ingress
            .submit(envelope(&zero_permit, d(), &[&[0x31; 32]], &tx, &calls))
            .err()
            .unwrap();
        assert_eq!(refused.reason(), IngressRefusal::Allowance);
        guard::destroy(refused.into_parts().1);
        let mut one_queue = limits();
        one_queue.queued_envelopes = 1;
        let mut full_arena = RequestArena::new(one_queue).unwrap();
        let mut full_custody =
            CustodyArena::<FakeCustodyRequest, FakeCustodyCompletion>::new(one_queue).unwrap();
        let (full_ingress, full_receiver) = TestIngress::new(17, one_queue).unwrap();
        full_ingress.ready();
        let first_permit = make_permit(&full_ingress.state.accounts, d(), 17);
        let other_permit = make_permit(&full_ingress.state.accounts, d2(), 17);
        let _first_handle = full_ingress
            .submit(envelope(&first_permit, d(), &[&[0x31; 32]], &tx, &calls))
            .ok()
            .unwrap();
        let full = full_ingress
            .submit(envelope(&other_permit, d2(), &[&[0x31; 32]], &tx, &calls))
            .err()
            .unwrap();
        assert_eq!(full.reason(), IngressRefusal::Busy);
        guard::destroy(full.into_parts().1);
        let mut full_store = harmless_store(&tx);
        let mut full_storage = [None; 2];
        assert_eq!(
            guard::wallet_thread(|| stop(
                &full_ingress,
                &full_receiver,
                &mut full_arena,
                &mut full_custody,
                &mut full_store,
                &mut full_storage,
                true
            )),
            StopDisposition::AccountedStop
        );
        let exact_bytes = size_of::<AdmissionRecord>()
            .checked_add(size_of::<SigningEnvelope<FakeRequest, FakeCompletion>>())
            .unwrap()
            .checked_add(size_of::<RequestSlot<FakeRequest, FakeCompletion>>())
            .unwrap()
            .checked_add(size_of::<Operand>())
            .unwrap()
            .checked_add(size_of::<[u8; 64]>())
            .unwrap()
            .checked_add(size_of::<RequestControl>())
            .unwrap();
        let exact_bytes = u64::try_from(exact_bytes).unwrap();
        for (limit, expected) in [(exact_bytes, true), (exact_bytes - 1, false)] {
            let mut bounded = limits();
            bounded.retained_public_bytes = limit;
            let mut bounded_arena = RequestArena::new(bounded).unwrap();
            let mut bounded_custody =
                CustodyArena::<FakeCustodyRequest, FakeCustodyCompletion>::new(bounded).unwrap();
            let (bounded_ingress, bounded_receiver) = TestIngress::new(17, bounded).unwrap();
            bounded_ingress.ready();
            let bounded_permit = make_permit(&bounded_ingress.state.accounts, d(), 17);
            let result =
                bounded_ingress.submit(envelope(&bounded_permit, d(), &[&[0x31; 32]], &tx, &calls));
            assert_eq!(result.is_ok(), expected);
            if expected {
                let mut bounded_store = harmless_store(&tx);
                let mut bounded_storage = [None; 2];
                assert_eq!(
                    guard::wallet_thread(|| stop(
                        &bounded_ingress,
                        &bounded_receiver,
                        &mut bounded_arena,
                        &mut bounded_custody,
                        &mut bounded_store,
                        &mut bounded_storage,
                        true
                    )),
                    StopDisposition::AccountedStop
                );
            } else {
                let refused = result.err().unwrap();
                assert_eq!(refused.reason(), IngressRefusal::Allowance);
                guard::destroy(refused.into_parts().1);
                assert_eq!(
                    bounded_ingress
                        .state
                        .accounts
                        .request_slots
                        .load(Ordering::Acquire),
                    0
                );
                assert!(!bounded_permit.record().outstanding());
            }
        }
        ingress.stop();
        let stopped = ingress.submit(make()).err().unwrap();
        assert_eq!(stopped.reason(), IngressRefusal::OwnerStopped);
        guard::destroy(stopped.into_parts().1);
    }

    /// ´test:unit:signing-permit-cases´
    #[test]
    fn signing_permit_cases() {
        let accounts = Arc::new(Accounts::new(limits()).unwrap());
        let mut book = AdmissionBook::new(17, limits(), Arc::clone(&accounts)).unwrap();
        let calls = Arc::new(AtomicU32::new(0));
        let mut source = FakeSource {
            answer: Admission::Admitted,
            calls: Arc::clone(&calls),
        };
        let (tx, rx) = mpsc::channel();
        let facts = PermitFacts {
            catalogue: Catalogue::Present,
            retirement: RetirementKnowledge::Nonretired,
            phase: Some(CustodyPhase::Live),
            owner_open: true,
            old_work_unaccounted: false,
        };
        let issue = |book: &mut AdmissionBook, source: &mut FakeSource, facts| {
            book.issue(
                source,
                AdmissionEnvelope {
                    request: AdmissionRequest::new(d()),
                    completion: FakeAdmission(tx.clone()),
                },
                facts,
            );
            rx.try_recv().unwrap()
        };
        let old = issue(&mut book, &mut source, facts).unwrap();
        assert_eq!(old.descriptor(), &d());
        let alias = old.clone();
        assert_eq!(calls.load(Ordering::Acquire), 1);
        assert_eq!(old.record().claim(&old), Ok(()));
        assert_eq!(alias.record().claim(&alias), Err(IngressRefusal::Busy));
        assert_eq!(
            issue(&mut book, &mut source, facts).err(),
            Some(AdmissionRefusal::Busy)
        );
        old.record().release();
        let same = issue(&mut book, &mut source, facts).unwrap();
        assert_eq!(same.generation(), old.generation());
        assert_eq!(same.record().claim(&same), Ok(()));
        same.record().close();
        let before_held = calls.load(Ordering::Acquire);
        assert_eq!(
            issue(&mut book, &mut source, facts).err(),
            Some(AdmissionRefusal::Held)
        );
        assert_eq!(calls.load(Ordering::Acquire), before_held);
        same.record().release();
        assert_eq!(
            issue(
                &mut book,
                &mut source,
                PermitFacts {
                    old_work_unaccounted: true,
                    ..facts
                }
            )
            .err(),
            Some(AdmissionRefusal::Held)
        );
        let fresh = issue(&mut book, &mut source, facts).unwrap();
        assert_eq!(fresh.generation(), old.generation() + 1);
        assert!(!old.valid(17, d()));
        assert!(fresh.valid(17, d()));
        book.custody_retire_admitted(d());
        assert!(!fresh.valid(17, d()));
        assert_eq!(
            issue(
                &mut book,
                &mut source,
                PermitFacts {
                    phase: Some(CustodyPhase::Retiring),
                    ..facts
                }
            )
            .err(),
            Some(AdmissionRefusal::Held)
        );
        assert_eq!(
            issue(
                &mut book,
                &mut source,
                PermitFacts {
                    phase: Some(CustodyPhase::RetirementHeld),
                    ..facts
                }
            )
            .err(),
            Some(AdmissionRefusal::Held)
        );
        let renewed = issue(&mut book, &mut source, facts).unwrap();
        assert!(renewed.valid(17, d()));
        assert!(!fresh.valid(17, d()));
        assert_eq!(
            issue(
                &mut book,
                &mut source,
                PermitFacts {
                    catalogue: Catalogue::Invalid,
                    ..facts
                }
            )
            .err(),
            Some(AdmissionRefusal::InvalidDescriptor)
        );
        assert_eq!(
            issue(
                &mut book,
                &mut source,
                PermitFacts {
                    catalogue: Catalogue::Unknown,
                    ..facts
                }
            )
            .err(),
            Some(AdmissionRefusal::Held)
        );
        assert_eq!(
            issue(
                &mut book,
                &mut source,
                PermitFacts {
                    phase: Some(CustodyPhase::Retiring),
                    ..facts
                }
            )
            .err(),
            Some(AdmissionRefusal::Held)
        );
        for held_facts in [
            PermitFacts {
                catalogue: Catalogue::Absent,
                ..facts
            },
            PermitFacts {
                retirement: RetirementKnowledge::Unknown,
                ..facts
            },
            PermitFacts {
                retirement: RetirementKnowledge::Retired,
                ..facts
            },
            PermitFacts {
                phase: Some(CustodyPhase::RetirementHeld),
                ..facts
            },
            PermitFacts {
                owner_open: false,
                ..facts
            },
        ] {
            assert_eq!(
                issue(&mut book, &mut source, held_facts).err(),
                Some(AdmissionRefusal::Held)
            );
        }
        source.answer = Admission::Held;
        assert_eq!(
            issue(&mut book, &mut source, facts).err(),
            Some(AdmissionRefusal::Held)
        );
        assert!(!fresh.valid(99, d()));
        assert!(!fresh.valid(17, d2()));
        let mut no_records = limits();
        no_records.live_key_slots = 0;
        no_records.candidate_slots = 0;
        let empty_accounts = Arc::new(Accounts::new(no_records).unwrap());
        let mut empty_book = AdmissionBook::new(17, no_records, empty_accounts).unwrap();
        assert_eq!(
            issue(&mut empty_book, &mut source, facts).err(),
            Some(AdmissionRefusal::Allowance)
        );
        let max_accounts = Arc::new(Accounts::new(limits()).unwrap());
        let mut max_book = AdmissionBook::new(17, limits(), Arc::clone(&max_accounts)).unwrap();
        let charge = u64::try_from(size_of::<AdmissionRecord>()).unwrap();
        Accounts::reserve_u64(
            &max_accounts.public_bytes,
            charge,
            max_accounts.limits.retained_public_bytes,
        )
        .unwrap();
        let max_record = Arc::new(AdmissionRecord::new(
            d(),
            17,
            MAX_GENERATION,
            Arc::clone(&max_accounts),
            charge,
        ));
        max_record.close();
        max_book.records.push(Arc::clone(&max_record));
        assert_eq!(
            issue(&mut max_book, &mut source, facts).err(),
            Some(AdmissionRefusal::CounterExhausted)
        );
        let mut tight_limits = limits();
        tight_limits.retained_public_bytes = charge - 1;
        let tight_accounts = Arc::new(Accounts::new(tight_limits).unwrap());
        let mut tight_book =
            AdmissionBook::new(17, tight_limits, Arc::clone(&tight_accounts)).unwrap();
        let tight_calls = Arc::new(AtomicU32::new(0));
        let mut tight_source = FakeSource {
            answer: Admission::Admitted,
            calls: Arc::clone(&tight_calls),
        };
        assert_eq!(
            issue(&mut tight_book, &mut tight_source, facts).err(),
            Some(AdmissionRefusal::Allowance)
        );
        assert_eq!(tight_calls.load(Ordering::Acquire), 0);
        let held_accounts = Arc::new(Accounts::new(limits()).unwrap());
        let mut held_book = AdmissionBook::new(17, limits(), Arc::clone(&held_accounts)).unwrap();
        let mut held_source = FakeSource {
            answer: Admission::Held,
            calls: Arc::new(AtomicU32::new(0)),
        };
        assert_eq!(
            issue(&mut held_book, &mut held_source, facts).err(),
            Some(AdmissionRefusal::Held)
        );
        assert_eq!(held_accounts.public_bytes.load(Ordering::Acquire), 0);
        struct ClaimingSource(SigningPermit);
        impl AdmissionSource for ClaimingSource {
            fn query(&mut self, _: &Descriptor) -> Admission {
                assert_eq!(self.0.record().claim(&self.0), Ok(()));
                Admission::Admitted
            }
        }
        let mut claiming = ClaimingSource(renewed.clone());
        book.issue(
            &mut claiming,
            AdmissionEnvelope {
                request: AdmissionRequest::new(d()),
                completion: FakeAdmission(tx.clone()),
            },
            facts,
        );
        let alias = rx.try_recv().unwrap().unwrap();
        assert_eq!(alias.generation(), renewed.generation());
        assert!(alias.valid(17, d()));
        renewed.record().release();
        for (program_admitted, custody_phase, expected) in [
            (true, CustodyPhase::Retiring, SigningRefusal::SigningHeld),
            (
                false,
                CustodyPhase::Retiring,
                SigningRefusal::ProgramNotAdmitted,
            ),
            (true, CustodyPhase::Live, SigningRefusal::SigningHeld),
        ] {
            let (ingress, queue, _permit, tx, rx) = setup();
            let mut admission_book =
                AdmissionBook::new(17, limits(), Arc::clone(&ingress.state.accounts)).unwrap();
            let mut source = FakeSource {
                answer: Admission::Admitted,
                calls: Arc::new(AtomicU32::new(0)),
            };
            let (admission_tx, admission_rx) = mpsc::channel();
            guard::wallet_thread(|| {
                admission_book.issue(
                    &mut source,
                    AdmissionEnvelope {
                        request: AdmissionRequest::new(d()),
                        completion: FakeAdmission(admission_tx),
                    },
                    facts,
                )
            });
            let fresh = admission_rx.recv().unwrap().unwrap();
            ingress.ready();
            let calls = Arc::new(AtomicU32::new(0));
            let _handle = ingress
                .submit(envelope(&fresh, d(), &[&[0x31; 32]], &tx, &calls))
                .ok()
                .unwrap();
            admission_book.custody_retire_admitted(d());
            let mut slot = take_slot(&queue, &ingress.state.accounts);
            guard::wallet_thread(|| {
                slot.prepare();
                assert_eq!(
                    slot.validate(Knowledge {
                        program_admitted,
                        custody_phase: Some(custody_phase),
                        ..known()
                    }),
                    Decision::Ordinary(Ordinary::Refused(expected))
                );
                assert!(slot.deliver(&ingress.state.accounts));
            });
            assert!(
                rx.try_iter()
                    .any(|event| matches!(event, Event::Refused(reason) if reason == expected))
            );
        }
    }

    /// ´test:unit:signing-precedence-cases´
    #[test]
    fn signing_precedence_cases() {
        let table = [
            (
                Knowledge {
                    catalogue: Catalogue::Absent,
                    retirement: RetirementKnowledge::Retired,
                    program_admitted: false,
                    admission_open: false,
                    custody_phase: None,
                    live_material: false,
                },
                Decision::Ordinary(Ordinary::Refused(SigningRefusal::UnknownDescriptor)),
            ),
            (
                Knowledge {
                    catalogue: Catalogue::Present,
                    retirement: RetirementKnowledge::Retired,
                    program_admitted: false,
                    admission_open: false,
                    custody_phase: None,
                    live_material: false,
                },
                Decision::Ordinary(Ordinary::Refused(SigningRefusal::RetiredDescriptor)),
            ),
            (
                Knowledge {
                    program_admitted: false,
                    admission_open: false,
                    live_material: false,
                    ..known()
                },
                Decision::Ordinary(Ordinary::Refused(SigningRefusal::ProgramNotAdmitted)),
            ),
            (
                Knowledge {
                    admission_open: false,
                    live_material: false,
                    ..known()
                },
                Decision::Ordinary(Ordinary::Refused(SigningRefusal::SigningHeld)),
            ),
            (
                Knowledge {
                    live_material: false,
                    ..known()
                },
                Decision::Ordinary(Ordinary::Unavailable),
            ),
            (
                Knowledge {
                    catalogue: Catalogue::Unknown,
                    ..known()
                },
                Decision::Fault(SigningCause::CustodyStateUnknown),
            ),
            (
                Knowledge {
                    catalogue: Catalogue::Invalid,
                    ..known()
                },
                Decision::Fault(SigningCause::CustodyStateUnknown),
            ),
            (
                Knowledge {
                    retirement: RetirementKnowledge::Unknown,
                    ..known()
                },
                Decision::Fault(SigningCause::CustodyStateUnknown),
            ),
        ];
        for (facts, expected) in table {
            let (ingress, receiver, permit, tx, _rx) = setup();
            ingress.ready();
            let calls = Arc::new(AtomicU32::new(0));
            let _handle = ingress
                .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
                .ok()
                .unwrap();
            let mut slot = take_slot(&receiver, &ingress.state.accounts);
            slot.prepare();
            assert_eq!(slot.validate(facts), expected);
            assert!(slot.deliver(&ingress.state.accounts));
        }
        let (ingress, receiver, permit, tx, _rx) = setup();
        ingress.ready();
        let calls = Arc::new(AtomicU32::new(0));
        let _handle = ingress
            .submit(envelope(&permit, d(), &[&[0x31; 31]], &tx, &calls))
            .ok()
            .unwrap();
        let mut slot = take_slot(&receiver, &ingress.state.accounts);
        slot.prepare();
        assert_eq!(
            slot.validate(Knowledge {
                admission_open: false,
                live_material: false,
                ..known()
            }),
            Decision::Ordinary(Ordinary::Refused(SigningRefusal::MessageShapeMismatch))
        );
        assert!(slot.deliver(&ingress.state.accounts));
        let (ingress, receiver, permit, tx, _rx) = setup();
        ingress.ready();
        let calls = Arc::new(AtomicU32::new(0));
        let _handle = ingress
            .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
            .ok()
            .unwrap();
        let mut slot = take_slot(&receiver, &ingress.state.accounts);
        slot.prepare();
        slot.association = false;
        assert_eq!(
            slot.validate(Knowledge {
                catalogue: Catalogue::Absent,
                ..known()
            }),
            Decision::Fault(SigningCause::InvalidPermit)
        );
        assert!(slot.deliver(&ingress.state.accounts));
        let (ingress, queue, permit, tx, rx) = setup();
        ingress.ready();
        let calls = Arc::new(AtomicU32::new(0));
        let _handle = ingress
            .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
            .ok()
            .unwrap();
        let mut slot = take_slot(&queue, &ingress.state.accounts);
        guard::wallet_thread(|| {
            slot.prepare();
            assert_eq!(
                slot.validate(Knowledge {
                    live_material: false,
                    ..known()
                }),
                Decision::Ordinary(Ordinary::Unavailable)
            );
            assert!(!slot.report(
                slot.reference,
                d(),
                Ending::Accounted,
                Escape::Exact(fake_signature()),
                None,
            ));
            assert!(slot.deliver(&ingress.state.accounts));
        });
        assert!(rx.try_iter().any(|event| event == Event::Unavailable));
    }

    /// ´test:unit:signing-lifecycle-cases´
    #[test]
    fn signing_lifecycle_cases() {
        assert_eq!(
            RequestRef {
                slot: 0,
                generation: u64::MAX
            }
            .next(),
            None
        );
        for phase in [
            Phase::Queued,
            Phase::Reserved,
            Phase::Running,
            Phase::FaultHeld,
            Phase::AnswerReady,
        ] {
            let (ingress, receiver, permit, tx, rx) = setup();
            ingress.ready();
            let calls = Arc::new(AtomicU32::new(0));
            let handle = ingress
                .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
                .ok()
                .unwrap();
            let mut slot = take_slot(&receiver, &ingress.state.accounts);
            if phase != Phase::Queued {
                slot.prepare();
            }
            if matches!(phase, Phase::Reserved | Phase::Running | Phase::FaultHeld) {
                assert_eq!(slot.validate(known()), Decision::Execute);
            }
            if matches!(phase, Phase::Running | Phase::FaultHeld) {
                assert!(slot.start());
            }
            if phase == Phase::FaultHeld {
                slot.fault(SigningCause::Protection);
            }
            if phase == Phase::AnswerReady {
                assert_eq!(
                    slot.validate(Knowledge {
                        live_material: false,
                        ..known()
                    }),
                    Decision::Ordinary(Ordinary::Unavailable)
                );
            }
            assert_eq!(
                handle.request_retirement(),
                if phase == Phase::FaultHeld {
                    crate::RetirementControl::AlreadyRequested
                } else {
                    crate::RetirementControl::Requested
                }
            );
            slot.retirement_progress();
            if matches!(phase, Phase::Running | Phase::FaultHeld) {
                assert!(slot.report(
                    slot.reference,
                    d(),
                    Ending::Outstanding,
                    Escape::Exact(fake_signature()),
                    None
                ));
                assert!(!slot.deliver(&ingress.state.accounts));
                assert!(slot.report(
                    slot.reference,
                    d(),
                    Ending::Accounted,
                    Escape::Unestablished,
                    None
                ));
            }
            assert!(slot.deliver(&ingress.state.accounts));
            let retired = rx
                .try_iter()
                .find_map(|event| {
                    if let Event::Retired(report) = event {
                        Some(report)
                    } else {
                        None
                    }
                })
                .unwrap();
            let expected = if matches!(phase, Phase::Running | Phase::FaultHeld) {
                Retirement::Settled(fake_signature())
            } else {
                Retirement::RefusedWithoutSignature
            };
            assert_eq!(retired.retirement(), expected);
            assert_eq!(
                retired.cause(),
                if phase == Phase::FaultHeld {
                    Some(SigningCause::Protection)
                } else {
                    None
                }
            );
            assert!(!slot.deliver(&ingress.state.accounts));
            assert!(!slot.report(
                slot.reference,
                d(),
                Ending::Accounted,
                Escape::Exact(fake_signature()),
                None
            ));
        }
        for escape in [
            Escape::Exact(fake_signature()),
            Escape::NonEscape,
            Escape::Unestablished,
        ] {
            let (ingress, receiver, permit, tx, rx) = setup();
            ingress.ready();
            let calls = Arc::new(AtomicU32::new(0));
            let handle = ingress
                .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
                .ok()
                .unwrap();
            let mut slot = take_slot(&receiver, &ingress.state.accounts);
            slot.prepare();
            assert_eq!(slot.validate(known()), Decision::Execute);
            assert!(slot.start());
            assert_eq!(
                handle.request_retirement(),
                crate::RetirementControl::Requested
            );
            assert!(slot.report(slot.reference, d(), Ending::Outstanding, escape, None));
            assert!(!slot.deliver(&ingress.state.accounts));
            assert!(slot.report(
                slot.reference,
                d(),
                Ending::Accounted,
                Escape::Unestablished,
                None
            ));
            assert!(slot.deliver(&ingress.state.accounts));
            let report = rx
                .try_iter()
                .find_map(|event| {
                    if let Event::Retired(report) = event {
                        Some(report)
                    } else {
                        None
                    }
                })
                .unwrap();
            let expected = match escape {
                Escape::Exact(signature) => Retirement::Settled(signature),
                Escape::NonEscape => Retirement::RefusedWithoutSignature,
                Escape::Unestablished => Retirement::QuiescentOutcomeUnknown,
            };
            assert_eq!(report.retirement(), expected);
        }
        let (ingress, receiver, permit, tx, _rx) = setup();
        ingress.ready();
        let calls = Arc::new(AtomicU32::new(0));
        let _handle = ingress
            .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
            .ok()
            .unwrap();
        let mut slot = take_slot(&receiver, &ingress.state.accounts);
        slot.prepare();
        assert_eq!(slot.validate(known()), Decision::Execute);
        assert!(slot.start());
        let original = slot.reference;
        assert!(!slot.report(
            RequestRef {
                generation: 2,
                ..original
            },
            d(),
            Ending::Accounted,
            Escape::Exact(fake_signature()),
            None
        ));
        assert!(!slot.report(
            original,
            d2(),
            Ending::Accounted,
            Escape::Exact(fake_signature()),
            None
        ));
        assert_eq!(slot.phase, Phase::Running);
        assert!(slot.report(
            original,
            d(),
            Ending::Accounted,
            Escape::NonEscape,
            Some(SigningCause::Primitive)
        ));
        assert!(slot.deliver(&ingress.state.accounts));
        for cause in [
            SigningCause::InvalidPermit,
            SigningCause::StaleReference,
            SigningCause::CounterExhausted,
            SigningCause::CustodyStateUnknown,
            SigningCause::Protection,
            SigningCause::Entropy,
            SigningCause::Primitive,
            SigningCause::ObservationBoundary,
            SigningCause::CompletionUnconfirmed,
        ] {
            let (ingress, receiver, permit, tx, rx) = setup();
            ingress.ready();
            let calls = Arc::new(AtomicU32::new(0));
            let _handle = ingress
                .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
                .ok()
                .unwrap();
            let mut slot = take_slot(&receiver, &ingress.state.accounts);
            slot.prepare();
            assert_eq!(slot.validate(known()), Decision::Execute);
            assert!(slot.start());
            slot.fault(cause);
            assert_eq!(slot.phase, Phase::FaultHeld);
            assert!(!slot.deliver(&ingress.state.accounts));
            assert!(slot.report(
                slot.reference,
                d(),
                Ending::Accounted,
                Escape::Unestablished,
                None
            ));
            assert!(slot.deliver(&ingress.state.accounts));
            let reports: Vec<_> = rx
                .try_iter()
                .filter_map(|event| {
                    if let Event::Retired(report) = event {
                        Some(report)
                    } else {
                        None
                    }
                })
                .collect();
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].cause(), Some(cause));
            assert_eq!(reports[0].retirement(), Retirement::QuiescentOutcomeUnknown);
        }
        let (ingress, receiver, permit, tx, rx) = setup();
        ingress.ready();
        let calls = Arc::new(AtomicU32::new(0));
        let _handle = ingress
            .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
            .ok()
            .unwrap();
        let mut slot = take_slot(&receiver, &ingress.state.accounts);
        slot.prepare();
        assert_eq!(slot.validate(known()), Decision::Execute);
        assert!(slot.start());
        assert!(slot.report(
            slot.reference,
            d(),
            Ending::Accounted,
            Escape::Exact(Signature::Bip340([0x42; 64])),
            None
        ));
        assert_eq!(slot.cause, Some(SigningCause::Primitive));
        assert!(slot.deliver(&ingress.state.accounts));
        assert!(!rx.try_iter().any(|event| matches!(event, Event::Signed(_))));
    }

    /// ´test:unit:signing-arbitration-cases´
    #[test]
    fn signing_arbitration_cases() {
        let (ingress, receiver, permit, tx, rx) = setup();
        ingress.ready();
        let calls = Arc::new(AtomicU32::new(0));
        let handle = ingress
            .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
            .ok()
            .unwrap();
        let mut slot = take_slot(&receiver, &ingress.state.accounts);
        slot.prepare();
        assert_eq!(
            slot.validate(Knowledge {
                live_material: false,
                ..known()
            }),
            Decision::Ordinary(Ordinary::Unavailable)
        );
        let first = Arc::new(Barrier::new(2));
        let done = Arc::new(Barrier::new(2));
        thread::scope(|scope| {
            let first_worker = Arc::clone(&first);
            let done_worker = Arc::clone(&done);
            let worker_handle = handle.clone();
            scope.spawn(move || {
                first_worker.wait();
                assert_eq!(
                    worker_handle.request_retirement(),
                    crate::RetirementControl::Requested
                );
                done_worker.wait();
            });
            first.wait();
            done.wait();
            assert_eq!(
                handle.request_retirement(),
                crate::RetirementControl::AlreadyRequested
            );
            assert!(slot.deliver(&ingress.state.accounts));
        });
        assert!(rx.try_iter().any(|event| matches!(event, Event::Retired(report) if report.retirement() == Retirement::RefusedWithoutSignature)));
        assert_eq!(
            handle.request_retirement(),
            crate::RetirementControl::TooLateToRequestRetirement
        );
        let (ingress, receiver, permit, tx, rx) = setup();
        ingress.ready();
        let calls = Arc::new(AtomicU32::new(0));
        let handle = ingress
            .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
            .ok()
            .unwrap();
        let mut slot = take_slot(&receiver, &ingress.state.accounts);
        slot.prepare();
        assert_eq!(
            slot.validate(Knowledge {
                live_material: false,
                ..known()
            }),
            Decision::Ordinary(Ordinary::Unavailable)
        );
        assert!(slot.deliver(&ingress.state.accounts));
        let release = Arc::new(Barrier::new(2));
        thread::scope(|scope| {
            let worker_handle = handle.clone();
            let worker_release = Arc::clone(&release);
            scope.spawn(move || {
                worker_release.wait();
                assert_eq!(
                    worker_handle.request_retirement(),
                    crate::RetirementControl::TooLateToRequestRetirement
                );
            });
            release.wait();
        });
        assert!(rx.try_iter().any(|event| event == Event::Unavailable));
        assert_eq!(slot.control.select_delivery(), None);
        let next_handle = ingress
            .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
            .ok()
            .unwrap();
        let mut next_slot = take_slot(&receiver, &ingress.state.accounts);
        assert_eq!(
            next_slot.reference.generation,
            slot.reference.generation + 1
        );
        assert_eq!(
            handle.request_retirement(),
            crate::RetirementControl::TooLateToRequestRetirement
        );
        assert!(!next_slot.control.retirement_requested());
        next_slot.prepare();
        assert_eq!(
            next_slot.validate(Knowledge {
                live_material: false,
                ..known()
            }),
            Decision::Ordinary(Ordinary::Unavailable)
        );
        assert!(next_slot.deliver(&ingress.state.accounts));
        assert_eq!(
            next_handle.request_retirement(),
            crate::RetirementControl::TooLateToRequestRetirement
        );
    }

    /// ´test:unit:signing-drop-cases´
    #[test]
    fn signing_drop_cases() {
        let (ingress, receiver, permit, tx, rx) = setup();
        ingress.ready();
        let calls = Arc::new(AtomicU32::new(0));
        let handle = ingress
            .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
            .ok()
            .unwrap();
        drop(handle);
        let state = Arc::clone(&ingress.state);
        drop(ingress);
        assert_eq!(state.state.load(Ordering::Acquire), STOPPED);
        let mut slot = take_slot(&receiver, &state.accounts);
        guard::wallet_thread(|| {
            slot.prepare();
            assert_eq!(
                slot.validate(Knowledge {
                    live_material: false,
                    ..known()
                }),
                Decision::Ordinary(Ordinary::Unavailable)
            );
            assert!(slot.deliver(&state.accounts));
        });
        let events: Vec<_> = rx.try_iter().collect();
        assert!(events.contains(&Event::RequestDropped(true)));
        assert!(events.contains(&Event::Unavailable));
        assert!(events.contains(&Event::CompletionDropped(true)));
        assert_eq!(state.accounts.request_slots.load(Ordering::Acquire), 0);
        let (ingress, receiver, permit, tx, rx) = setup();
        let mut arena = RequestArena::new(limits()).unwrap();
        let mut custody =
            CustodyArena::<FakeCustodyRequest, FakeCustodyCompletion>::new(limits()).unwrap();
        ingress.ready();
        let calls = Arc::new(AtomicU32::new(0));
        let _handle = ingress
            .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
            .ok()
            .unwrap();
        let mut store = harmless_store(&tx);
        let mut storage = [None; 2];
        assert_eq!(
            guard::wallet_thread(|| stop(
                &ingress,
                &receiver,
                &mut arena,
                &mut custody,
                &mut store,
                &mut storage,
                false
            )),
            StopDisposition::AwaitCustody
        );
        assert!(rx.try_iter().any(|event| matches!(event, Event::Retired(report) if report.retirement() == Retirement::RefusedWithoutSignature)));
        assert_eq!(
            guard::wallet_thread(|| stop(
                &ingress,
                &receiver,
                &mut arena,
                &mut custody,
                &mut store,
                &mut storage,
                true
            )),
            StopDisposition::AccountedStop
        );
        let (ingress, receiver, permit, tx, rx) = setup();
        let mut arena = RequestArena::new(limits()).unwrap();
        let mut custody =
            CustodyArena::<FakeCustodyRequest, FakeCustodyCompletion>::new(limits()).unwrap();
        ingress.ready();
        let calls = Arc::new(AtomicU32::new(0));
        let _handle = ingress
            .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
            .ok()
            .unwrap();
        let mut slot = take_slot(&receiver, &ingress.state.accounts);
        slot.prepare();
        assert_eq!(slot.validate(known()), Decision::Execute);
        assert!(slot.start());
        let reference = slot.reference;
        arena.insert(slot);
        let mut store = harmless_store(&tx);
        let mut storage = [None; 2];
        assert_eq!(
            guard::wallet_thread(|| stop(
                &ingress,
                &receiver,
                &mut arena,
                &mut custody,
                &mut store,
                &mut storage,
                true
            )),
            StopDisposition::AwaitCustody
        );
        assert!(
            rx.try_iter()
                .all(|event| !matches!(event, Event::Retired(_)))
        );
        let active = arena.get_mut(reference).unwrap();
        assert!(active.report(
            reference,
            d(),
            Ending::Accounted,
            Escape::Exact(fake_signature()),
            None
        ));
        assert_eq!(
            guard::wallet_thread(|| stop(
                &ingress,
                &receiver,
                &mut arena,
                &mut custody,
                &mut store,
                &mut storage,
                true
            )),
            StopDisposition::AccountedStop
        );
        assert!(rx.try_iter().any(|event| matches!(event, Event::Retired(report) if report.retirement() == Retirement::Settled(fake_signature()))));
        let (ingress, queue, _permit, tx, rx) = setup();
        let mut arena = RequestArena::new(limits()).unwrap();
        let mut custody =
            CustodyArena::<FakeCustodyRequest, FakeCustodyCompletion>::new(limits()).unwrap();
        let mut store = harmless_store(&tx);
        let mut storage = [None; 2];
        ingress.ready();
        ingress
            .submit_discovery(DiscoveryEnvelope {
                query: DescriptorType::SingleKeyV1,
                limits: CollectionLimits::new(2, 130),
                allowance: RestAllowance::new(2, 130),
                visitor: FakeVisitor(tx),
            })
            .ok()
            .unwrap();
        assert_eq!(
            guard::wallet_thread(|| stop(
                &ingress,
                &queue,
                &mut arena,
                &mut custody,
                &mut store,
                &mut storage,
                true,
            )),
            StopDisposition::AccountedStop
        );
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            vec![
                Event::StoreEntered,
                Event::StoreReturned,
                Event::Visit(d()),
                Event::Finished(EnumerationResult::Complete),
            ]
        );
    }

    struct FakeRow<'a>(PhantomData<&'a Rc<()>>);
    struct FakeSink<'a>(PhantomData<&'a Rc<()>>);
    #[derive(Copy, Clone)]
    enum StoreMode {
        Good,
        Empty,
        Bad,
        Failed,
    }
    struct FakeStore {
        mode: StoreMode,
        events: mpsc::Sender<Event>,
        blocked: Option<mpsc::Receiver<()>>,
        _local: Rc<()>,
    }
    fn harmless_store(tx: &mpsc::Sender<Event>) -> FakeStore {
        FakeStore {
            mode: StoreMode::Good,
            events: tx.clone(),
            blocked: None,
            _local: Rc::new(()),
        }
    }
    impl<'a> KeyStore<FakeRow<'a>, FakeSink<'a>, u8> for FakeStore {
        type RetirementAuthorization = ();
        fn insert(
            &mut self,
            _: &Descriptor,
            _: &u8,
            _: RestAllowance,
            _: &mut FakeRow<'a>,
        ) -> RestReport<CreateAnswer> {
            RestReport::new(CreateAnswer::Unknown, None)
        }
        fn for_each(
            &mut self,
            _: DescriptorType,
            _: RestAllowance,
            mut rows: wallet_rest_types::DescriptorRows<'_, '_>,
        ) -> EnumerationAnswer {
            let _ = self.events.send(Event::StoreEntered);
            if let Some(blocked) = &self.blocked {
                let _ = blocked.recv();
            }
            match self.mode {
                StoreMode::Good => {
                    let _ = rows.push(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &[0x02; 33]);
                }
                StoreMode::Empty => (),
                StoreMode::Bad => {
                    let _ = rows.push(b"single-key/v1", b"secp256k1-full/v1", &[1, 3], &[0x02; 33]);
                }
                StoreMode::Failed => {
                    return EnumerationAnswer::Failed(EnumerationFailure::StorageUnavailable);
                }
            }
            let _ = self.events.send(Event::StoreReturned);
            EnumerationAnswer::Complete
        }
        fn load(
            &mut self,
            _: &Descriptor,
            _: RestAllowance,
            _: &mut FakeSink<'a>,
        ) -> RestReport<RestoreAnswer> {
            RestReport::new(RestoreAnswer::Unresolved, None)
        }
        fn resolve(
            &mut self,
            _: &Descriptor,
            _: &u8,
            _: RestAllowance,
            _: &mut FakeSink<'a>,
        ) -> RestReport<ResolveCreationAnswer> {
            RestReport::new(ResolveCreationAnswer::Unresolved, None)
        }
        fn retire(&mut self, _: &Descriptor, _: &(), _: RestAllowance) -> RestReport<RetireAnswer> {
            RestReport::new(RetireAnswer::Unresolved, None)
        }
        fn resolve_retirement(
            &mut self,
            _: &Descriptor,
            _: RestAllowance,
        ) -> RestReport<ResolveRetirementAnswer> {
            RestReport::new(ResolveRetirementAnswer::Unresolved, None)
        }
    }

    /// ´test:unit:signing-discovery-cases´
    #[test]
    fn signing_discovery_cases() {
        assert_eq!(x().program(), Program::Bip340V1);
        for (mode, expected) in [
            (StoreMode::Good, EnumerationResult::Complete),
            (StoreMode::Empty, EnumerationResult::Complete),
            (
                StoreMode::Bad,
                EnumerationResult::Failed(EnumerationFailure::InvalidStoredDescriptor),
            ),
            (
                StoreMode::Failed,
                EnumerationResult::Failed(EnumerationFailure::StorageUnavailable),
            ),
        ] {
            let (tx, rx) = mpsc::channel();
            let mut store = FakeStore {
                mode,
                events: tx.clone(),
                blocked: None,
                _local: Rc::new(()),
            };
            let mut storage = [None; 2];
            guard::wallet_thread(|| {
                discover::<FakeStore, FakeRow<'_>, FakeSink<'_>, u8, FakeVisitor>(
                    &mut store,
                    DiscoveryEnvelope {
                        query: DescriptorType::SingleKeyV1,
                        limits: CollectionLimits::new(2, 130),
                        allowance: RestAllowance::new(2, 130),
                        visitor: FakeVisitor(tx.clone()),
                    },
                    &mut storage,
                )
            });
            let events: Vec<_> = rx.try_iter().collect();
            assert!(events.contains(&Event::StoreReturned) || matches!(mode, StoreMode::Failed));
            assert_eq!(
                events
                    .iter()
                    .filter(|event| matches!(event, Event::Visit(_)))
                    .count(),
                usize::from(matches!(mode, StoreMode::Good))
            );
            assert_eq!(
                events
                    .iter()
                    .filter(|event| matches!(event, Event::Finished(_)))
                    .count(),
                1
            );
            assert_eq!(events.last(), Some(&Event::Finished(expected)));
            if matches!(mode, StoreMode::Good) {
                let returned = events
                    .iter()
                    .position(|event| *event == Event::StoreReturned)
                    .unwrap();
                let visited = events
                    .iter()
                    .position(|event| matches!(event, Event::Visit(_)))
                    .unwrap();
                assert!(returned < visited);
            }
        }
        let (ingress, _receiver, _permit, tx, _rx) = setup();
        ingress.ready();
        let refused = ingress
            .submit_discovery(DiscoveryEnvelope {
                query: DescriptorType::SingleKeyV1,
                limits: CollectionLimits::new(3, 195),
                allowance: RestAllowance::new(3, 195),
                visitor: FakeVisitor(tx),
            })
            .err()
            .unwrap();
        assert_eq!(refused.reason(), IngressRefusal::Allowance);
        guard::destroy(refused.into_parts().1);
    }

    /// ´test:unit:signing-thread-cases´
    #[test]
    fn signing_thread_cases() {
        struct ThreadPacket {
            ingress: TestIngress,
            queue: TestReceiver,
            arena: RequestArena<FakeRequest, FakeCompletion>,
            custody: CustodyArena<FakeCustodyRequest, FakeCustodyCompletion>,
            events: mpsc::Sender<Event>,
            release: mpsc::Receiver<()>,
            entered: mpsc::Sender<()>,
            stopped: mpsc::Sender<StopDisposition>,
        }
        fn run_thread(packet: ThreadPacket) {
            let ThreadPacket {
                ingress,
                queue,
                mut arena,
                mut custody,
                events,
                release,
                entered,
                stopped,
            } = packet;
            let _local = Rc::new(());
            let mut store = FakeStore {
                mode: StoreMode::Good,
                events: events.clone(),
                blocked: Some(release),
                _local,
            };
            let QueueItem::Discovery(envelope, charge) = queue.recv().unwrap() else {
                panic!("expected discovery envelope");
            };
            Accounts::release_u32(&ingress.state.accounts.queued, 1);
            let mut storage = [None; 2];
            let _ = entered.send(());
            discover::<FakeStore, FakeRow<'_>, FakeSink<'_>, u8, FakeVisitor>(
                &mut store,
                envelope,
                &mut storage,
            );
            Accounts::release_u64(&ingress.state.accounts.public_bytes, charge);
            let result = stop(
                &ingress,
                &queue,
                &mut arena,
                &mut custody,
                &mut store,
                &mut storage,
                true,
            );
            let _ = stopped.send(result);
        }
        let mut bounded = limits();
        bounded.queued_envelopes = 1;
        let (ingress, receiver) = TestIngress::new(17, bounded).unwrap();
        let arena = RequestArena::new(bounded).unwrap();
        let custody =
            CustodyArena::<FakeCustodyRequest, FakeCustodyCompletion>::new(bounded).unwrap();
        let permit = make_permit(&ingress.state.accounts, d(), 17);
        let (tx, rx) = mpsc::channel();
        assert!(matches!(
            ingress.state.startup_state(),
            StartupState::NotReady
        ));
        ingress.ready();
        assert!(matches!(ingress.state.startup_state(), StartupState::Ready));
        let (release_tx, release_rx) = mpsc::channel();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (stopped_tx, stopped_rx) = mpsc::channel();
        let worker = guard::spawn_wallet_thread(
            ThreadPacket {
                ingress: ingress.clone(),
                queue: receiver,
                arena,
                custody,
                events: tx.clone(),
                release: release_rx,
                entered: entered_tx,
                stopped: stopped_tx,
            },
            run_thread,
        );
        ingress
            .submit_discovery(DiscoveryEnvelope {
                query: DescriptorType::SingleKeyV1,
                limits: CollectionLimits::new(2, 130),
                allowance: RestAllowance::new(2, 130),
                visitor: FakeVisitor(tx.clone()),
            })
            .ok()
            .unwrap();
        entered_rx.recv().unwrap();
        assert_eq!(rx.recv().unwrap(), Event::StoreEntered);
        let calls = Arc::new(AtomicU32::new(0));
        let handle = ingress
            .submit(envelope(&permit, d(), &[&[0x31; 32]], &tx, &calls))
            .ok()
            .unwrap();
        let (admission_tx, _admission_rx) = mpsc::channel();
        let saturated = ingress
            .submit_admission(AdmissionEnvelope {
                request: AdmissionRequest::new(d()),
                completion: FakeAdmission(admission_tx),
            })
            .err()
            .unwrap();
        assert_eq!(saturated.reason(), IngressRefusal::Busy);
        guard::destroy(saturated.into_parts().1);
        assert_eq!(
            handle.request_retirement(),
            crate::RetirementControl::Requested
        );
        assert!(rx.try_recv().is_err());
        ingress.stop();
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        assert_eq!(stopped_rx.recv().unwrap(), StopDisposition::AccountedStop);
        let events: Vec<_> = rx.try_iter().collect();
        assert!(events.contains(&Event::Finished(EnumerationResult::Complete)));
        assert!(events.iter().any(|event| matches!(event, Event::Retired(report) if report.retirement() == Retirement::RefusedWithoutSignature)));
        let (callback_tx, callback_rx) = mpsc::channel();
        let mut callback_store = FakeStore {
            mode: StoreMode::Good,
            events: callback_tx.clone(),
            blocked: None,
            _local: Rc::new(()),
        };
        let mut storage = [None; 2];
        guard::wallet_thread(|| {
            discover::<FakeStore, FakeRow<'_>, FakeSink<'_>, u8, ReentryVisitor>(
                &mut callback_store,
                DiscoveryEnvelope {
                    query: DescriptorType::SingleKeyV1,
                    limits: CollectionLimits::new(2, 130),
                    allowance: RestAllowance::new(2, 130),
                    visitor: ReentryVisitor {
                        ingress: ingress.clone(),
                        permit: permit.clone(),
                        handle: handle.clone(),
                        calls: Arc::clone(&calls),
                        events: callback_tx.clone(),
                    },
                },
                &mut storage,
            )
        });
        let callback_events: Vec<_> = callback_rx.try_iter().collect();
        assert!(callback_events.contains(&Event::IngressReentry));
        assert!(callback_events.contains(&Event::RetireReentry));
    }

    /// ´test:unit:signing-startup-cases´
    #[test]
    fn signing_startup_cases() {
        for (signing, durable, expected) in [
            (0, 0, Err(crate::StartupCause::Configuration)),
            (0, 1, Ok(1)),
            (2, 0, Err(crate::StartupCause::Configuration)),
            (2, 3, Ok(3)),
            (u32::MAX, 1, Err(crate::StartupCause::Configuration)),
        ] {
            let mut bounded = limits();
            bounded.signing_request_slots = signing;
            bounded.durable_operation_slots = durable;
            assert_eq!(workspace_count(bounded), expected);
        }
        for signing in [0, 2] {
            let mut bounded = limits();
            bounded.signing_request_slots = signing;
            bounded.durable_operation_slots = 0;
            let mut control = StartupControl::new();
            assert_eq!(
                control.step(StepResult::Complete),
                StartupStage::Configuration
            );
            assert_eq!(
                workspace_count(bounded),
                Err(crate::StartupCause::Configuration)
            );
            let configuration = match workspace_count(bounded) {
                Ok(_) => StepResult::Complete,
                Err(cause) => StepResult::Refused(cause),
            };
            assert_eq!(control.step(configuration), StartupStage::Cleanup);
            control.begin_cleanup(0, false);
            assert_eq!(control.finish_cleanup(), Some(OpenStatus::Configuration));
            let (tx, rx) = mpsc::channel();
            let published = Cell::new(0);
            assert_eq!(
                guard::wallet_thread(|| control.notify(FakeLifecycle(tx), || {
                    published.set(published.get() + 1);
                })),
                StartupState::Failed
            );
            assert_eq!(control.stage(), StartupStage::Failed);
            assert_eq!(published.get(), 0);
            assert_eq!(
                rx.try_iter().collect::<Vec<_>>(),
                vec![Event::Opened(OpenStatus::Configuration)]
            );
        }

        let positive_durable = WalletLimits {
            durable_operation_slots: 1,
            ..limits()
        };
        let all_other_zero = WalletLimits {
            live_key_slots: 0,
            candidate_slots: 0,
            signing_request_slots: 0,
            durable_operation_slots: 1,
            queued_envelopes: 0,
            enumeration_rows: 0,
            retained_public_bytes: 0,
            protected_mapping_bytes: 0,
            selection_bytes: 0,
        };
        for (bounded, expected_count) in [
            (
                WalletLimits {
                    live_key_slots: 0,
                    ..positive_durable
                },
                3,
            ),
            (
                WalletLimits {
                    candidate_slots: 0,
                    ..positive_durable
                },
                3,
            ),
            (
                WalletLimits {
                    signing_request_slots: 0,
                    ..positive_durable
                },
                1,
            ),
            (
                WalletLimits {
                    queued_envelopes: 0,
                    ..positive_durable
                },
                3,
            ),
            (
                WalletLimits {
                    enumeration_rows: 0,
                    ..positive_durable
                },
                3,
            ),
            (
                WalletLimits {
                    retained_public_bytes: 0,
                    ..positive_durable
                },
                3,
            ),
            (
                WalletLimits {
                    protected_mapping_bytes: 0,
                    ..positive_durable
                },
                3,
            ),
            (
                WalletLimits {
                    selection_bytes: 0,
                    ..positive_durable
                },
                3,
            ),
            (all_other_zero, 1),
        ] {
            let mut control = StartupControl::new();
            assert_eq!(
                control.step(StepResult::Complete),
                StartupStage::Configuration
            );
            assert_eq!(workspace_count(bounded), Ok(expected_count));
            assert_eq!(control.step(StepResult::Complete), StartupStage::Allowance);
            let (ingress, _queue) = TestIngress::new(17, bounded).unwrap();
            let _requests = RequestArena::<FakeRequest, FakeCompletion>::new(bounded).unwrap();
            let _book =
                AdmissionBook::new(17, bounded, Arc::clone(&ingress.state.accounts)).unwrap();
            let _custody =
                CustodyArena::<FakeCustodyRequest, FakeCustodyCompletion>::new(bounded).unwrap();
            for stage in [
                StartupStage::Protection,
                StartupStage::Workspace,
                StartupStage::Integration,
                StartupStage::Notification,
            ] {
                assert_eq!(control.step(StepResult::Complete), stage);
            }
            let (tx, rx) = mpsc::channel();
            assert_eq!(
                guard::wallet_thread(|| control.notify(FakeLifecycle(tx), || ingress.ready())),
                StartupState::Ready
            );
            assert_eq!(ingress.state.startup_state(), StartupState::Ready);
            assert_eq!(
                rx.try_iter().collect::<Vec<_>>(),
                vec![Event::Opened(OpenStatus::Ready)]
            );
        }
        for (configuration, allowance, protection, expected) in [
            (false, false, false, OpenStatus::Configuration),
            (true, false, false, OpenStatus::Allowance),
            (true, true, false, OpenStatus::Protection),
            (true, true, true, OpenStatus::Ready),
        ] {
            let (tx, rx) = mpsc::channel();
            let mut control = StartupControl::new();
            assert_eq!(control.step(StepResult::Pending), StartupStage::Seed);
            assert_eq!(
                control.step(StepResult::Complete),
                StartupStage::Configuration
            );
            let status = if !configuration {
                assert_eq!(
                    control.step(StepResult::Refused(crate::StartupCause::Configuration)),
                    StartupStage::Cleanup
                );
                OpenStatus::Configuration
            } else {
                assert_eq!(control.step(StepResult::Complete), StartupStage::Allowance);
                if !allowance {
                    assert_eq!(
                        control.step(StepResult::Refused(crate::StartupCause::Allowance)),
                        StartupStage::Cleanup
                    );
                    OpenStatus::Allowance
                } else {
                    assert_eq!(control.step(StepResult::Complete), StartupStage::Protection);
                    if !protection {
                        assert_eq!(
                            control.step(StepResult::Refused(crate::StartupCause::Protection)),
                            StartupStage::Cleanup
                        );
                        OpenStatus::Protection
                    } else {
                        assert_eq!(control.step(StepResult::Complete), StartupStage::Workspace);
                        assert_eq!(
                            control.step(StepResult::Complete),
                            StartupStage::Integration
                        );
                        assert_eq!(
                            control.step(StepResult::Complete),
                            StartupStage::Notification
                        );
                        OpenStatus::Ready
                    }
                }
            };
            assert_eq!(status, expected);
            if status != OpenStatus::Ready {
                control.begin_cleanup(0, false);
                assert_eq!(control.finish_cleanup(), Some(status));
            }
            let state = guard::wallet_thread(|| control.notify(FakeLifecycle(tx), || {}));
            assert_eq!(
                state,
                if status == OpenStatus::Ready {
                    StartupState::Ready
                } else {
                    StartupState::Failed
                }
            );
            assert_eq!(
                rx.try_iter().collect::<Vec<_>>(),
                vec![Event::Opened(status)]
            );
        }

        for (workspace_result, expected) in [
            (
                StepResult::Refused(crate::StartupCause::Allowance),
                OpenStatus::Allowance,
            ),
            (
                StepResult::Refused(crate::StartupCause::Protection),
                OpenStatus::Protection,
            ),
        ] {
            let mut control = StartupControl::new();
            for _ in 0..4 {
                control.step(StepResult::Complete);
            }
            assert_eq!(control.stage(), StartupStage::Workspace);
            assert_eq!(control.step(StepResult::Pending), StartupStage::Workspace);
            assert_eq!(control.step(workspace_result), StartupStage::Cleanup);
            control.begin_cleanup(0, false);
            assert_eq!(control.finish_cleanup(), Some(expected));
        }

        struct ReadyLifecycle<'a> {
            ingress: &'a TestIngress,
            forwarded: mpsc::Sender<()>,
            accepted: mpsc::Receiver<()>,
        }
        impl WalletLifecycle for ReadyLifecycle<'_> {
            fn opened(self, status: OpenStatus) {
                assert_eq!(status, OpenStatus::Ready);
                assert_eq!(self.ingress.state.startup_state(), StartupState::Ready);
                let (visitor_tx, _visitor_rx) = mpsc::channel();
                let rejected = self
                    .ingress
                    .submit_discovery(DiscoveryEnvelope {
                        query: DescriptorType::SingleKeyV1,
                        limits: CollectionLimits::new(2, 130),
                        allowance: RestAllowance::new(2, 130),
                        visitor: FakeVisitor(visitor_tx),
                    })
                    .err()
                    .unwrap();
                assert_eq!(rejected.reason(), IngressRefusal::Reentry);
                guard::destroy(rejected.into_parts().1);
                self.forwarded.send(()).unwrap();
                self.accepted.recv().unwrap();
                assert_eq!(
                    self.ingress.state.accounts.queued.load(Ordering::Acquire),
                    1
                );
            }
        }
        let (ingress, queue) = TestIngress::new(17, limits()).unwrap();
        let (events_tx, events_rx) = mpsc::channel();
        let (forwarded_tx, forwarded_rx) = mpsc::channel();
        let (accepted_tx, accepted_rx) = mpsc::channel();
        let mut control = StartupControl::new();
        for _ in 0..6 {
            control.step(StepResult::Complete);
        }
        assert_eq!(control.stage(), StartupStage::Notification);
        thread::scope(|scope| {
            let handle = ingress.clone();
            let events = events_tx.clone();
            scope.spawn(move || {
                forwarded_rx.recv().unwrap();
                handle
                    .submit_discovery(DiscoveryEnvelope {
                        query: DescriptorType::SingleKeyV1,
                        limits: CollectionLimits::new(2, 130),
                        allowance: RestAllowance::new(2, 130),
                        visitor: FakeVisitor(events),
                    })
                    .ok()
                    .unwrap();
                accepted_tx.send(()).unwrap();
            });
            assert_eq!(
                guard::wallet_thread(|| control.notify(
                    ReadyLifecycle {
                        ingress: &ingress,
                        forwarded: forwarded_tx,
                        accepted: accepted_rx,
                    },
                    || ingress.ready(),
                )),
                StartupState::Ready
            );
        });
        assert!(events_rx.try_recv().is_err());
        let QueueItem::Discovery(envelope, charge) = queue.try_recv().unwrap() else {
            panic!("expected accepted discovery envelope");
        };
        Accounts::release_u32(&ingress.state.accounts.queued, 1);
        let mut store = harmless_store(&events_tx);
        let mut storage = [None; 2];
        guard::wallet_thread(|| {
            discover::<FakeStore, FakeRow<'_>, FakeSink<'_>, u8, FakeVisitor>(
                &mut store,
                envelope,
                &mut storage,
            );
        });
        Accounts::release_u64(&ingress.state.accounts.public_bytes, charge);
        assert!(
            events_rx
                .try_iter()
                .any(|event| matches!(event, Event::Finished(_)))
        );

        struct LocalInitializer(Rc<Cell<u32>>);
        impl Drop for LocalInitializer {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        fn seed(packet: (mpsc::Sender<Event>, Rc<Cell<u32>>)) -> (FakeLifecycle, LocalInitializer) {
            (FakeLifecycle(packet.0), LocalInitializer(packet.1))
        }
        let destroyed = Rc::new(Cell::new(0));
        let (tx, rx) = mpsc::channel();
        guard::wallet_thread(|| {
            let (lifecycle, initializer) = start_seed((tx, Rc::clone(&destroyed)), seed);
            destroy_uninvoked(initializer);
            let mut control = StartupControl::new();
            control.step(StepResult::Complete);
            control.step(StepResult::Refused(crate::StartupCause::Configuration));
            control.begin_cleanup(0, false);
            assert_eq!(control.finish_cleanup(), Some(OpenStatus::Configuration));
            assert_eq!(control.notify(lifecycle, || {}), StartupState::Failed);
        });
        assert_eq!(destroyed.get(), 1);
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            vec![Event::Opened(OpenStatus::Configuration)]
        );

        struct Remainder(Rc<Cell<u32>>);
        impl Drop for Remainder {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        struct FailedInitialization {
            closes: Rc<Cell<u32>>,
            drops: Rc<Cell<u32>>,
            unconfirmed: bool,
        }
        impl crate::InitializationFailure for FailedInitialization {
            type Remainder = Remainder;
            fn close(self) -> crate::ConsumerClose<Remainder> {
                self.closes.set(self.closes.get() + 1);
                if self.unconfirmed {
                    crate::ConsumerClose::Unconfirmed(Remainder(self.drops))
                } else {
                    crate::ConsumerClose::Closed
                }
            }
        }
        for (consumer_unconfirmed, wallet_result, expected) in [
            (false, CleanupResult::Accounted, OpenStatus::Integration),
            (
                true,
                CleanupResult::Accounted,
                OpenStatus::CleanupUnconfirmed {
                    cause: crate::StartupCause::Integration,
                },
            ),
            (
                false,
                CleanupResult::Unconfirmed,
                OpenStatus::CleanupUnconfirmed {
                    cause: crate::StartupCause::Integration,
                },
            ),
            (
                false,
                CleanupResult::OwnershipRefused,
                OpenStatus::CleanupUnconfirmed {
                    cause: crate::StartupCause::Integration,
                },
            ),
            (
                true,
                CleanupResult::Unconfirmed,
                OpenStatus::CleanupUnconfirmed {
                    cause: crate::StartupCause::Integration,
                },
            ),
            (
                true,
                CleanupResult::OwnershipRefused,
                OpenStatus::CleanupUnconfirmed {
                    cause: crate::StartupCause::Integration,
                },
            ),
        ] {
            let closes = Rc::new(Cell::new(0));
            let drops = Rc::new(Cell::new(0));
            let mut control = StartupControl::new();
            for _ in 0..5 {
                control.step(StepResult::Complete);
            }
            assert_eq!(control.stage(), StartupStage::Integration);
            control.step(StepResult::Refused(crate::StartupCause::Integration));
            control.begin_cleanup(1, true);
            assert_eq!(control.finish_cleanup(), None);
            assert!(!control.wallet_cleanup(CleanupResult::Pending));
            assert!(control.wallet_cleanup(wallet_result));
            assert_eq!(control.finish_cleanup(), None);
            let remainder = guard::wallet_thread(|| {
                control.consumer_cleanup(FailedInitialization {
                    closes: Rc::clone(&closes),
                    drops: Rc::clone(&drops),
                    unconfirmed: consumer_unconfirmed,
                })
            });
            assert_eq!(closes.get(), 1);
            assert_eq!(control.finish_cleanup(), Some(expected));
            assert_eq!(
                control.retain_failed_owner(),
                matches!(expected, OpenStatus::CleanupUnconfirmed { .. })
            );
            assert_eq!(drops.get(), 0);
            if let Some(remainder) = remainder {
                guard::wallet_thread(|| guard::destroy(remainder));
                assert_eq!(drops.get(), 1);
            }
        }
        for (completes, cause) in [
            (1, crate::StartupCause::Configuration),
            (2, crate::StartupCause::Allowance),
            (3, crate::StartupCause::Protection),
            (4, crate::StartupCause::Allowance),
            (4, crate::StartupCause::Protection),
        ] {
            let mut control = StartupControl::new();
            for _ in 0..completes {
                control.step(StepResult::Complete);
            }
            assert_eq!(
                control.step(StepResult::Refused(cause)),
                StartupStage::Cleanup
            );
            control.begin_cleanup(1, false);
            assert!(control.wallet_cleanup(CleanupResult::Unconfirmed));
            assert_eq!(
                control.finish_cleanup(),
                Some(OpenStatus::CleanupUnconfirmed { cause })
            );
        }
    }

    /// ´test:unit:signing-custody-envelope-cases´
    #[test]
    fn signing_custody_envelope_cases() {
        let mut bounded = limits();
        bounded.queued_envelopes = 1;
        bounded.durable_operation_slots = 1;
        let (ingress, queue) = TestIngress::new(17, bounded).unwrap();
        let (tx, rx) = mpsc::channel();
        let calls = Arc::new(AtomicU32::new(0));
        ingress.ready();
        ingress
            .submit_custody(custody_envelope(
                TestFrozen::Generate {
                    spec: wallet_custody::GenerationSpec::new(
                        DescriptorType::SingleKeyV1,
                        wallet_descriptor_types::KeyType::FullV1,
                        Program::EcdsaV1,
                    )
                    .unwrap(),
                    selection: 7,
                    authorization: GenAuth(11),
                    allowance: RestAllowance::new(1, 64),
                },
                &tx,
                &calls,
            ))
            .ok()
            .unwrap();
        assert_eq!(calls.load(Ordering::Acquire), 0);
        let rejected = ingress
            .submit_custody(custody_envelope(
                TestFrozen::Restore {
                    descriptor: d(),
                    allowance: RestAllowance::new(2, 128),
                },
                &tx,
                &calls,
            ))
            .err()
            .unwrap();
        assert_eq!(rejected.reason(), IngressRefusal::Busy);
        let (_, unaccepted) = rejected.into_parts();
        drop(unaccepted);
        assert_eq!(calls.load(Ordering::Acquire), 0);
        let QueueItem::Custody(envelope, charge) = queue.try_recv().unwrap() else {
            panic!("expected custody envelope");
        };
        Accounts::release_u32(&ingress.state.accounts.queued, 1);
        let mut arena =
            CustodyArena::<FakeCustodyRequest, FakeCustodyCompletion>::new(bounded).unwrap();
        let index = arena.insert(envelope, charge);
        guard::wallet_thread(|| arena.freeze(index));
        assert_eq!(calls.load(Ordering::Acquire), 1);
        let Some(CustodySlot::Frozen {
            request:
                TestFrozen::Generate {
                    selection,
                    authorization,
                    allowance,
                    ..
                },
            ..
        }) = arena.slots[index].as_ref()
        else {
            panic!("expected frozen Generate");
        };
        assert_eq!(
            (*selection, authorization.0, *allowance),
            (7, 11, RestAllowance::new(1, 64))
        );
        guard::wallet_thread(|| {
            arena.finish(
                index,
                CustodyAnswer::Refused(wallet_custody::CustodyCause::Unsupported),
                &ingress.state.accounts,
            )
        });
        assert!(!arena.pending());
        assert_eq!(
            ingress.state.accounts.custody_slots.load(Ordering::Acquire),
            0
        );
        let events: Vec<_> = rx.try_iter().collect();
        assert!(events.contains(&Event::CustodyRequestDropped(true)));
        assert!(events.contains(&Event::Custody(CustodyAnswer::Refused(
            wallet_custody::CustodyCause::Unsupported
        ))));
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, Event::Custody(_)))
                .count(),
            1
        );
        assert!(events.contains(&Event::CustodyCompletionDropped(true)));

        let mut no_selection = limits();
        no_selection.selection_bytes = 0;
        let (refusing, _queue) = TestIngress::new(17, no_selection).unwrap();
        refusing.ready();
        let rejected = refusing
            .submit_custody(custody_envelope(
                TestFrozen::Retire {
                    descriptor: d(),
                    authorization: RetireAuth,
                    allowance: RestAllowance::new(1, 64),
                },
                &tx,
                &calls,
            ))
            .err()
            .unwrap();
        assert_eq!(rejected.reason(), IngressRefusal::Allowance);
        assert_eq!(calls.load(Ordering::Acquire), 1);
        drop(rejected.into_parts().1);

        let mut bounded = limits();
        bounded.queued_envelopes = 2;
        bounded.durable_operation_slots = 1;
        let (ingress, queue) = TestIngress::new(17, bounded).unwrap();
        let (tx, rx) = mpsc::channel();
        let freezes = Arc::new(AtomicU32::new(0));
        ingress.ready();
        ingress
            .submit_custody(custody_envelope(
                TestFrozen::Stop {
                    allowance: RestAllowance::new(1, 64),
                },
                &tx,
                &freezes,
            ))
            .ok()
            .unwrap();
        let rejected = ingress
            .submit_custody(custody_envelope(
                TestFrozen::Stop {
                    allowance: RestAllowance::new(1, 64),
                },
                &tx,
                &freezes,
            ))
            .err()
            .unwrap();
        assert_eq!(rejected.reason(), IngressRefusal::Allowance);
        let CustodyEnvelope {
            request,
            completion,
        } = rejected.into_parts().1;
        assert!(matches!(
            request.frozen.as_ref(),
            Some(TestFrozen::Stop { .. })
        ));
        assert_eq!(freezes.load(Ordering::Acquire), 0);
        guard::wallet_thread(|| {
            guard::destroy(request);
            guard::destroy(completion);
        });
        let dropped: Vec<_> = rx.try_iter().collect();
        assert!(dropped.contains(&Event::CustodyRequestDropped(true)));
        assert!(dropped.contains(&Event::CustodyCompletionDropped(true)));
        let QueueItem::Custody(envelope, charge) = queue.try_recv().unwrap() else {
            panic!("expected first Stop envelope");
        };
        Accounts::release_u32(&ingress.state.accounts.queued, 1);
        let mut arena =
            CustodyArena::<FakeCustodyRequest, FakeCustodyCompletion>::new(bounded).unwrap();
        let index = arena.insert(envelope, charge);
        guard::wallet_thread(|| {
            arena.freeze(index);
            arena.finish(
                index,
                CustodyAnswer::Refused(wallet_custody::CustodyCause::Unsupported),
                &ingress.state.accounts,
            );
        });
    }

    /// ´test:unit:signing-custody-order-cases´
    #[test]
    fn signing_custody_order_cases() {
        for accepted in [false, true] {
            let (ingress, queue, _permit, tx, rx) = setup();
            let calls = Arc::new(AtomicU32::new(0));
            let freezes = Arc::new(AtomicU32::new(0));
            let mut book =
                AdmissionBook::new(17, limits(), Arc::clone(&ingress.state.accounts)).unwrap();
            let mut source = FakeSource {
                answer: Admission::Admitted,
                calls: Arc::new(AtomicU32::new(0)),
            };
            let (admission_tx, admission_rx) = mpsc::channel();
            guard::wallet_thread(|| {
                book.issue(
                    &mut source,
                    AdmissionEnvelope {
                        request: AdmissionRequest::new(d()),
                        completion: FakeAdmission(admission_tx),
                    },
                    PermitFacts {
                        catalogue: Catalogue::Present,
                        retirement: RetirementKnowledge::Nonretired,
                        phase: Some(CustodyPhase::Live),
                        owner_open: true,
                        old_work_unaccounted: false,
                    },
                )
            });
            let old = admission_rx.recv().unwrap().unwrap();
            ingress.ready();
            let _handle = ingress
                .submit(envelope(&old, d(), &[&[0x31; 32]], &tx, &calls))
                .ok()
                .unwrap();
            ingress
                .submit_custody(custody_envelope(
                    TestFrozen::Retire {
                        descriptor: d(),
                        authorization: RetireAuth,
                        allowance: RestAllowance::new(1, 64),
                    },
                    &tx,
                    &freezes,
                ))
                .ok()
                .unwrap();
            let mut slot = take_slot(&queue, &ingress.state.accounts);
            let QueueItem::Custody(envelope, charge) = queue.try_recv().unwrap() else {
                panic!("expected custody Retire");
            };
            Accounts::release_u32(&ingress.state.accounts.queued, 1);
            let mut custody =
                CustodyArena::<FakeCustodyRequest, FakeCustodyCompletion>::new(limits()).unwrap();
            let index = custody.insert(envelope, charge);
            guard::wallet_thread(|| custody.freeze(index));
            assert!(old.valid(17, d()));
            if accepted {
                custody.accept(index, &book);
                assert!(!old.valid(17, d()));
                guard::wallet_thread(|| {
                    slot.prepare();
                    assert_eq!(
                        slot.validate(Knowledge {
                            custody_phase: Some(CustodyPhase::Retiring),
                            ..known()
                        }),
                        Decision::Ordinary(Ordinary::Refused(SigningRefusal::SigningHeld))
                    );
                    assert!(slot.deliver(&ingress.state.accounts));
                });
                guard::wallet_thread(|| {
                    custody.finish(
                        index,
                        CustodyAnswer::RetirementHeld(
                            wallet_custody::RetirementDisposition::ConfirmedFailure,
                        ),
                        &ingress.state.accounts,
                    )
                });
                let (admission_tx, admission_rx) = mpsc::channel();
                guard::wallet_thread(|| {
                    book.issue(
                        &mut source,
                        AdmissionEnvelope {
                            request: AdmissionRequest::new(d()),
                            completion: FakeAdmission(admission_tx),
                        },
                        PermitFacts {
                            phase: Some(CustodyPhase::RetirementHeld),
                            ..PermitFacts {
                                catalogue: Catalogue::Present,
                                retirement: RetirementKnowledge::Nonretired,
                                phase: Some(CustodyPhase::Live),
                                owner_open: true,
                                old_work_unaccounted: false,
                            }
                        },
                    )
                });
                assert_eq!(
                    admission_rx.recv().unwrap().err(),
                    Some(AdmissionRefusal::Held)
                );
                ingress
                    .submit_custody(custody_envelope(
                        TestFrozen::RenewUse {
                            descriptor: d(),
                            authorization: RenewAuth(13),
                            allowance: RestAllowance::new(1, 64),
                        },
                        &tx,
                        &freezes,
                    ))
                    .ok()
                    .unwrap();
                let QueueItem::Custody(envelope, charge) = queue.try_recv().unwrap() else {
                    panic!("expected custody RenewUse");
                };
                Accounts::release_u32(&ingress.state.accounts.queued, 1);
                let index = custody.insert(envelope, charge);
                guard::wallet_thread(|| custody.freeze(index));
                let Some(CustodySlot::Frozen {
                    request: TestFrozen::RenewUse { authorization, .. },
                    ..
                }) = custody.slots[index].as_ref()
                else {
                    panic!("expected frozen RenewUse");
                };
                assert_eq!(authorization.0, 13);
                custody.accept(index, &book);
                assert!(!old.valid(17, d()));
                guard::wallet_thread(|| {
                    custody.finish(index, CustodyAnswer::Ready(d()), &ingress.state.accounts)
                });
                let (admission_tx, admission_rx) = mpsc::channel();
                guard::wallet_thread(|| {
                    book.issue(
                        &mut source,
                        AdmissionEnvelope {
                            request: AdmissionRequest::new(d()),
                            completion: FakeAdmission(admission_tx),
                        },
                        PermitFacts {
                            catalogue: Catalogue::Present,
                            retirement: RetirementKnowledge::Nonretired,
                            phase: Some(CustodyPhase::Live),
                            owner_open: true,
                            old_work_unaccounted: false,
                        },
                    )
                });
                let fresh = admission_rx.recv().unwrap().unwrap();
                assert_eq!(fresh.generation(), old.generation() + 1);
                assert!(!old.valid(17, d()));
            } else {
                guard::wallet_thread(|| {
                    custody.finish(
                        index,
                        CustodyAnswer::Refused(wallet_custody::CustodyCause::Unsupported),
                        &ingress.state.accounts,
                    )
                });
                assert!(old.valid(17, d()));
                guard::wallet_thread(|| {
                    slot.prepare();
                    assert_eq!(slot.validate(known()), Decision::Execute);
                    assert!(slot.start());
                    assert!(slot.report(
                        slot.reference,
                        d(),
                        Ending::Accounted,
                        Escape::NonEscape,
                        Some(SigningCause::Primitive)
                    ));
                    assert!(slot.deliver(&ingress.state.accounts));
                });
            }
            assert_eq!(
                freezes.load(Ordering::Acquire),
                if accepted { 2 } else { 1 }
            );
            assert!(
                rx.try_iter()
                    .any(|event| matches!(event, Event::Custody(_)))
            );
        }
    }
}
