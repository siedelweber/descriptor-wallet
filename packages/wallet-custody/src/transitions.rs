use crate::{
    CustodyAnswer, CustodyCause, CustodyOperation, CustodyPhase, GenerationSpec,
    RetirementDisposition,
};
use wallet_descriptor_types::{Descriptor, KeyType};
use wallet_rest_types::{
    CreateAnswer, ResolveCreationAnswer, ResolveRetirementAnswer, RestFailure, RestReport,
    RestoreAnswer, RetireAnswer,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Material {
    Absent,
    Candidate,
    Established,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Entry {
    descriptor: Descriptor,
    phase: CustodyPhase,
    disposition: Option<RetirementDisposition>,
    material: Material,
    nonretirement: bool,
    public_bytes: u64,
    protected_bytes: u64,
    candidate_slot: bool,
    cleanup_attempted: bool,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Reservations {
    candidate: u32,
    live: u32,
    operation: u32,
    public_bytes: u64,
    protected_bytes: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct RestRef {
    slot: u32,
    generation: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum WorkKind {
    Acquire,
    Insert,
    ResolveCreation,
    PrepareRestore,
    Load,
    Retire,
    ResolveRetirement,
    Drain,
    Cleanup,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Next {
    Work(WorkKind),
    Wait,
    Complete(CustodyAnswer),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Recorded {
    Create(RestReport<CreateAnswer>),
    ResolveCreation(RestReport<ResolveCreationAnswer>),
    Restore(RestReport<RestoreAnswer>),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Context {
    reference: RestRef,
    operation: CustodyOperation,
    work: WorkKind,
    recorded: Option<Recorded>,
    cleanup_answer: Option<CustodyAnswer>,
    cleanup_destination: bool,
    reserved: Reservations,
    limits: Reservations,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Transition {
    entry: Option<Entry>,
    context: Option<Context>,
    account: Reservations,
    stranded: Reservations,
    closed: bool,
    next_reference: RestRef,
    failure: Option<RestFailure>,
    next: Next,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Admission {
    reference: RestRef,
    subject_matches: bool,
    authorization: bool,
    limits: Reservations,
    protected_bytes: u64,
    loans_outstanding: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Ending {
    Outstanding,
    Accounted,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Validation {
    Pending,
    Valid,
    InvalidScalar,
    PublicMismatch,
    InvalidStoredState,
    Entropy,
    Protection,
}

impl Validation {
    fn cause(self) -> Option<CustodyCause> {
        match self {
            Self::Pending | Self::Valid => None,
            Self::InvalidScalar => Some(CustodyCause::InvalidScalar),
            Self::PublicMismatch => Some(CustodyCause::PublicMismatch),
            Self::InvalidStoredState => Some(CustodyCause::InvalidStoredState),
            Self::Entropy => Some(CustodyCause::Entropy),
            Self::Protection => Some(CustodyCause::Protection),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Reply {
    reference: RestRef,
    subject: Descriptor,
    generation_spec: Option<GenerationSpec>,
    ending: Ending,
    validation: Validation,
    destination: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Cleanup {
    Outstanding,
    OwnershipRefused,
    Erased { unlocked: bool, unmapped: bool },
}

fn reserve(
    account: Reservations,
    delta: Reservations,
    limits: Reservations,
) -> Result<Reservations, CustodyCause> {
    let next = Reservations {
        candidate: account
            .candidate
            .checked_add(delta.candidate)
            .ok_or(CustodyCause::Allowance)?,
        live: account
            .live
            .checked_add(delta.live)
            .ok_or(CustodyCause::Allowance)?,
        operation: account
            .operation
            .checked_add(delta.operation)
            .ok_or(CustodyCause::Allowance)?,
        public_bytes: account
            .public_bytes
            .checked_add(delta.public_bytes)
            .ok_or(CustodyCause::Allowance)?,
        protected_bytes: account
            .protected_bytes
            .checked_add(delta.protected_bytes)
            .ok_or(CustodyCause::Allowance)?,
    };
    if next.candidate > limits.candidate
        || next.live > limits.live
        || next.operation > limits.operation
        || next.public_bytes > limits.public_bytes
        || next.protected_bytes > limits.protected_bytes
    {
        return Err(CustodyCause::Allowance);
    }
    Ok(next)
}

fn release(account: Reservations, delta: Reservations) -> Result<Reservations, CustodyCause> {
    Ok(Reservations {
        candidate: account
            .candidate
            .checked_sub(delta.candidate)
            .ok_or(CustodyCause::InvalidStoredState)?,
        live: account
            .live
            .checked_sub(delta.live)
            .ok_or(CustodyCause::InvalidStoredState)?,
        operation: account
            .operation
            .checked_sub(delta.operation)
            .ok_or(CustodyCause::InvalidStoredState)?,
        public_bytes: account
            .public_bytes
            .checked_sub(delta.public_bytes)
            .ok_or(CustodyCause::InvalidStoredState)?,
        protected_bytes: account
            .protected_bytes
            .checked_sub(delta.protected_bytes)
            .ok_or(CustodyCause::InvalidStoredState)?,
    })
}

fn operation_charge() -> Reservations {
    Reservations {
        operation: 1,
        ..Reservations::default()
    }
}

fn checked_public_charge(lengths: [usize; 4]) -> Result<u64, CustodyCause> {
    let metadata =
        u64::try_from(std::mem::size_of::<Entry>()).map_err(|_| CustodyCause::Allowance)?;
    lengths.into_iter().try_fold(metadata, |sum, length| {
        let length = u64::try_from(length).map_err(|_| CustodyCause::Allowance)?;
        sum.checked_add(length).ok_or(CustodyCause::Allowance)
    })
}

fn generation_public_charge(spec: GenerationSpec) -> Result<u64, CustodyCause> {
    checked_public_charge([
        spec.descriptor_type().as_bytes().len(),
        spec.key_type().as_bytes().len(),
        spec.program().as_bytes().len(),
        match spec.key_type() {
            KeyType::FullV1 => 33,
            KeyType::XOnlyV1 => 32,
        },
    ])
}

fn entry_charge(
    descriptor: Descriptor,
    protected_bytes: u64,
    candidate: bool,
) -> Result<Reservations, CustodyCause> {
    let fields = descriptor.fields();
    let public_bytes = checked_public_charge([
        fields.descriptor_type().len(),
        fields.key_type().len(),
        fields.signing_program().len(),
        fields.public_data().len(),
    ])?;
    Ok(Reservations {
        candidate: u32::from(candidate),
        live: u32::from(!candidate),
        public_bytes,
        protected_bytes,
        ..Reservations::default()
    })
}

fn held_entry(entry: Entry) -> Reservations {
    Reservations {
        candidate: u32::from(entry.candidate_slot),
        live: u32::from(!entry.candidate_slot),
        public_bytes: entry.public_bytes,
        protected_bytes: entry.protected_bytes,
        ..Reservations::default()
    }
}

fn discard_entry(mut transition: Transition) -> Transition {
    if let Some(entry) = transition.entry
        && let Ok(account) = release(transition.account, held_entry(entry))
    {
        transition.account = account;
        transition.entry = None;
    }
    transition
}

fn promote_entry(mut transition: Transition) -> Transition {
    if let (Some(entry), Some(context)) = (&mut transition.entry, &mut transition.context)
        && entry.candidate_slot
        && context.reserved.live > 0
    {
        context.reserved.live -= 1;
        match release(
            transition.account,
            Reservations {
                candidate: 1,
                ..Reservations::default()
            },
        ) {
            Ok(account) => transition.account = account,
            Err(_) => {
                transition.stranded.candidate = transition.stranded.candidate.saturating_add(1);
            }
        }
        entry.candidate_slot = false;
    }
    transition
}

fn establish(
    mut transition: Transition,
    descriptor: Descriptor,
    fold_destination: bool,
) -> Transition {
    if transition.entry.is_some_and(|entry| entry.candidate_slot) {
        transition = promote_entry(transition);
    }
    let Some(context) = &mut transition.context else {
        return transition;
    };
    let reserved = context.reserved;
    if let Some(entry) = &mut transition.entry {
        entry.material = Material::Established;
        entry.phase = CustodyPhase::Live;
        entry.disposition = None;
        entry.nonretirement = true;
        if fold_destination {
            if let Some(bytes) = entry.protected_bytes.checked_add(reserved.protected_bytes) {
                entry.protected_bytes = bytes;
            } else {
                transition.stranded.protected_bytes = transition
                    .stranded
                    .protected_bytes
                    .saturating_add(reserved.protected_bytes);
            }
            context.reserved.protected_bytes = 0;
        }
    } else {
        transition.entry = Some(Entry {
            descriptor,
            phase: CustodyPhase::Live,
            disposition: None,
            material: Material::Established,
            nonretirement: true,
            public_bytes: reserved.public_bytes,
            protected_bytes: reserved.protected_bytes,
            candidate_slot: false,
            cleanup_attempted: false,
        });
        context.reserved = Reservations::default();
    }
    transition
}

fn subject(operation: CustodyOperation) -> Option<Descriptor> {
    match operation {
        CustodyOperation::Generate(_) | CustodyOperation::Stop => None,
        CustodyOperation::Restore(d)
        | CustodyOperation::ResolveCreation(d)
        | CustodyOperation::Retire(d)
        | CustodyOperation::ResolveRetirement(d)
        | CustodyOperation::RenewUse(d) => Some(d),
    }
}

fn allowed(entry: Option<Entry>, operation: CustodyOperation) -> bool {
    matches!(
        (entry.map(|e| e.phase), operation),
        (
            None,
            CustodyOperation::Generate(_)
                | CustodyOperation::Restore(_)
                | CustodyOperation::ResolveCreation(_),
        ) | (
            Some(CustodyPhase::CreationUnknown),
            CustodyOperation::ResolveCreation(_)
        ) | (
            Some(CustodyPhase::StoredNotLive),
            CustodyOperation::Restore(_)
        ) | (Some(CustodyPhase::Live), CustodyOperation::Retire(_))
            | (
                Some(CustodyPhase::Retiring),
                CustodyOperation::ResolveRetirement(_)
            )
            | (
                Some(CustodyPhase::RetirementHeld),
                CustodyOperation::RenewUse(_) | CustodyOperation::Retire(_),
            )
    )
}

fn complete(mut transition: Transition, answer: CustodyAnswer) -> Transition {
    if let Some(context) = transition.context {
        let delta = Reservations {
            operation: 1,
            ..context.reserved
        };
        if let Ok(account) = release(transition.account, delta) {
            transition.account = account;
        }
    }
    transition.context = None;
    transition.next = Next::Complete(answer);
    transition
}

fn refuse(mut transition: Transition, cause: CustodyCause) -> Transition {
    transition.next = Next::Complete(CustodyAnswer::Refused(cause));
    transition
}

// New-request refusal precedes phase, authorization and reservation checks (´alg:wdguide:custody-begin´).
fn begin(mut transition: Transition, operation: CustodyOperation, facts: Admission) -> Transition {
    if operation == CustodyOperation::Stop {
        transition.closed = true;
        if transition.context.is_some() {
            transition.next = Next::Wait;
            return transition;
        }
        let state = StopState {
            explicit: true,
            cursor: 0,
            outstanding: false,
            unconfirmed: false,
            closed: true,
            account: transition.account,
        };
        let (state, entry, next) = stop(state, 0, transition.entry, facts.loans_outstanding, None);
        transition.entry = entry;
        transition.account = state.account;
        transition.next = next;
        return transition;
    }
    if transition.closed
        || !facts.subject_matches
        || facts.reference != transition.next_reference
        || facts.reference.generation == u64::MAX
        || transition.context.is_some()
    {
        return refuse(transition, CustodyCause::StaleOperation);
    }
    if let (Some(entry), Some(d)) = (transition.entry, subject(operation))
        && entry.descriptor != d
    {
        return refuse(transition, CustodyCause::StaleOperation);
    }
    if !allowed(transition.entry, operation) {
        return refuse(transition, CustodyCause::StaleOperation);
    }
    if matches!(
        operation,
        CustodyOperation::Generate(_) | CustodyOperation::Retire(_) | CustodyOperation::RenewUse(_)
    ) && !facts.authorization
    {
        return refuse(transition, CustodyCause::Unsupported);
    }
    let mut charge = operation_charge();
    if transition.entry.is_some()
        && matches!(
            operation,
            CustodyOperation::Restore(_) | CustodyOperation::ResolveCreation(_)
        )
    {
        charge.protected_bytes = facts.protected_bytes;
    }
    if let Some(d) = subject(operation) {
        if transition.entry.is_none() {
            match entry_charge(
                d,
                facts.protected_bytes,
                matches!(operation, CustodyOperation::ResolveCreation(_)),
            ) {
                Ok(extra) => {
                    charge.candidate = extra.candidate;
                    charge.live = extra.live;
                    charge.public_bytes = extra.public_bytes;
                    charge.protected_bytes = extra.protected_bytes;
                }
                Err(cause) => return refuse(transition, cause),
            }
        }
    } else if let CustodyOperation::Generate(spec) = operation {
        charge.candidate = 1;
        charge.protected_bytes = facts.protected_bytes;
        charge.public_bytes = match generation_public_charge(spec) {
            Ok(bytes) => bytes,
            Err(cause) => return refuse(transition, cause),
        };
    }
    // Reserve the future live slot before work so an accounted result cannot lose capacity (´alg:wdesign:reserve´), (´bound:wdguide:custody-reservations´).
    if matches!(
        operation,
        CustodyOperation::Generate(_) | CustodyOperation::ResolveCreation(_)
    ) {
        charge.live = match charge.live.checked_add(1) {
            Some(count) => count,
            None => return refuse(transition, CustodyCause::Allowance),
        };
    }
    transition.account = match reserve(transition.account, charge, facts.limits) {
        Ok(account) => account,
        Err(cause) => return refuse(transition, cause),
    };
    let work = match operation {
        CustodyOperation::Generate(_) => WorkKind::Acquire,
        CustodyOperation::Restore(_) => WorkKind::PrepareRestore,
        CustodyOperation::ResolveCreation(_) => WorkKind::ResolveCreation,
        CustodyOperation::Retire(_) => WorkKind::Drain,
        CustodyOperation::ResolveRetirement(_) => WorkKind::ResolveRetirement,
        CustodyOperation::RenewUse(_) => WorkKind::Drain,
        CustodyOperation::Stop => return transition,
    };
    transition.context = Some(Context {
        reference: facts.reference,
        operation,
        work,
        recorded: None,
        cleanup_answer: None,
        cleanup_destination: false,
        reserved: Reservations {
            operation: 0,
            ..charge
        },
        limits: facts.limits,
    });
    transition.next_reference.generation += 1;
    if matches!(operation, CustodyOperation::ResolveCreation(_)) && transition.entry.is_none() {
        let Some(d) = subject(operation) else {
            return wait(transition);
        };
        transition.entry = Some(Entry {
            descriptor: d,
            phase: CustodyPhase::CreationUnknown,
            disposition: None,
            material: Material::Absent,
            nonretirement: false,
            public_bytes: charge.public_bytes,
            protected_bytes: 0,
            candidate_slot: true,
            cleanup_attempted: false,
        });
        if let Some(context) = &mut transition.context {
            context.reserved.candidate = 0;
            context.reserved.public_bytes = 0;
        }
    }
    if matches!(operation, CustodyOperation::Retire(_))
        && let Some(entry) = &mut transition.entry
    {
        entry.phase = CustodyPhase::Retiring;
        entry.disposition = None;
    }
    if matches!(operation, CustodyOperation::RenewUse(_)) {
        return renew_use(transition, facts.authorization, facts.loans_outstanding);
    }
    transition.next = Next::Work(work);
    transition
}

fn associated(transition: &Transition, reply: Reply, work: WorkKind) -> bool {
    let Some(context) = transition.context else {
        return false;
    };
    let subject_matches = match subject(context.operation)
        .or_else(|| transition.entry.map(|entry| entry.descriptor))
    {
        Some(descriptor) => descriptor == reply.subject && reply.generation_spec.is_none(),
        None => {
            matches!(context.operation, CustodyOperation::Generate(spec) if reply.generation_spec == Some(spec) && work == WorkKind::Cleanup)
        }
    };
    context.reference == reply.reference
        && context.work == work
        && subject_matches
        && reply.ending == Ending::Accounted
}

// Carrier construction checks the retained operation, not a public request or store answer (´judg:wdguide:custody-carrier-construction´).
pub(crate) fn carrier_associated(
    transition: &Transition,
    reference: RestRef,
    descriptor: Descriptor,
    work: WorkKind,
) -> bool {
    let Some(context) = transition.context else {
        return false;
    };
    if context.reference != reference || context.work != work || transition.next != Next::Work(work)
    {
        return false;
    }
    match (work, context.operation) {
        (WorkKind::Insert, CustodyOperation::Generate(_)) => {
            transition.entry.is_some_and(|entry| {
                entry.descriptor == descriptor && entry.material == Material::Candidate
            })
        }
        (WorkKind::Load, CustodyOperation::Restore(subject)) => {
            subject == descriptor
                && transition
                    .entry
                    .is_none_or(|entry| entry.descriptor == descriptor)
        }
        (WorkKind::ResolveCreation, CustodyOperation::ResolveCreation(subject)) => {
            subject == descriptor
                && transition
                    .entry
                    .is_some_and(|entry| entry.descriptor == descriptor)
        }
        _ => false,
    }
}

fn wait(mut transition: Transition) -> Transition {
    transition.next = Next::Wait;
    transition
}

fn schedule_cleanup(
    mut transition: Transition,
    answer: CustodyAnswer,
    destination: bool,
    destination_only: bool,
) -> Transition {
    let has_material = !destination_only
        && transition
            .entry
            .is_some_and(|entry| entry.material != Material::Absent);
    if !has_material && !destination {
        return complete(transition, answer);
    }
    if let Some(context) = &mut transition.context {
        context.work = WorkKind::Cleanup;
        context.cleanup_answer = Some(answer);
        context.cleanup_destination = destination;
    }
    transition.next = Next::Work(WorkKind::Cleanup);
    transition
}

fn acquired(
    mut transition: Transition,
    reply: Reply,
    derived: Option<Descriptor>,
    collision: bool,
    material_acquired: bool,
) -> Transition {
    let Some(context) = transition.context else {
        return wait(transition);
    };
    if context.work != WorkKind::Acquire
        || context.reference != reply.reference
        || reply.ending == Ending::Outstanding
    {
        return wait(transition);
    }
    let CustodyOperation::Generate(spec) = context.operation else {
        return wait(transition);
    };
    if reply.generation_spec != Some(spec) {
        return wait(transition);
    }
    if reply.validation == Validation::Pending {
        return wait(transition);
    }
    if let Some(cause) = reply.validation.cause() {
        return schedule_cleanup(
            transition,
            CustodyAnswer::Refused(cause),
            material_acquired,
            false,
        );
    }
    let Some(d) = derived else {
        return schedule_cleanup(
            transition,
            CustodyAnswer::Refused(CustodyCause::InvalidStoredState),
            material_acquired,
            false,
        );
    };
    if d.descriptor_type() != spec.descriptor_type()
        || d.key_type() != spec.key_type()
        || d.program() != spec.program()
    {
        return schedule_cleanup(
            transition,
            CustodyAnswer::Refused(CustodyCause::Unsupported),
            material_acquired,
            false,
        );
    }
    if collision {
        return schedule_cleanup(
            transition,
            CustodyAnswer::Refused(CustodyCause::InvalidStoredState),
            material_acquired,
            false,
        );
    }
    if d != reply.subject {
        return wait(transition);
    }
    let public_bytes = match entry_charge(d, 0, true) {
        Ok(charge) => charge.public_bytes,
        Err(cause) => {
            return schedule_cleanup(
                transition,
                CustodyAnswer::Refused(cause),
                material_acquired,
                false,
            );
        }
    };
    let Some(context) = transition.context else {
        return wait(transition);
    };
    if public_bytes != context.reserved.public_bytes {
        return schedule_cleanup(
            transition,
            CustodyAnswer::Refused(CustodyCause::InvalidStoredState),
            material_acquired,
            false,
        );
    }
    transition.entry = Some(Entry {
        descriptor: d,
        phase: CustodyPhase::Creating,
        disposition: None,
        material: Material::Candidate,
        nonretirement: false,
        public_bytes,
        protected_bytes: context.reserved.protected_bytes,
        candidate_slot: true,
        cleanup_attempted: false,
    });
    if let Some(context) = &mut transition.context {
        context.work = WorkKind::Insert;
        context.reserved = Reservations {
            live: context.reserved.live,
            ..Reservations::default()
        };
    }
    transition.next = Next::Work(WorkKind::Insert);
    transition
}

fn check_report(
    transition: &mut Transition,
    reply: Reply,
    work: WorkKind,
    recorded: Recorded,
) -> bool {
    if !associated(transition, reply, work) {
        return false;
    }
    let Some(context) = transition.context.as_mut() else {
        return false;
    };
    if context.recorded.is_some_and(|prior| prior != recorded) {
        return false;
    }
    context.recorded = Some(recorded);
    true
}

fn created(
    mut transition: Transition,
    reply: Reply,
    report: RestReport<CreateAnswer>,
) -> Transition {
    if !check_report(
        &mut transition,
        reply,
        WorkKind::Insert,
        Recorded::Create(report),
    ) {
        return wait(transition);
    }
    transition.failure = report.failure();
    let d = reply.subject;
    match report.answer() {
        CreateAnswer::NotSubmitted => {
            schedule_cleanup(transition, CustodyAnswer::NotLive, false, false)
        }
        CreateAnswer::ConfirmedFailure => {
            if let Some(entry) = &mut transition.entry {
                entry.phase = CustodyPhase::Burned;
            }
            schedule_cleanup(transition, CustodyAnswer::NotLive, false, false)
        }
        CreateAnswer::Unknown => {
            if let Some(entry) = &mut transition.entry {
                entry.phase = CustodyPhase::CreationUnknown;
            }
            complete(
                transition,
                CustodyAnswer::Unresolved(d, CustodyPhase::CreationUnknown),
            )
        }
        CreateAnswer::Committed => match reply.validation {
            Validation::Pending => wait(transition),
            Validation::Valid => {
                transition = promote_entry(transition);
                if let Some(entry) = &mut transition.entry {
                    entry.phase = CustodyPhase::Live;
                    entry.material = Material::Established;
                    entry.disposition = None;
                    entry.nonretirement = true;
                }
                complete(transition, CustodyAnswer::Ready(d))
            }
            invalid => {
                let Some(cause) = invalid.cause() else {
                    return wait(transition);
                };
                transition = promote_entry(transition);
                if let Some(entry) = &mut transition.entry {
                    entry.phase = CustodyPhase::StoredNotLive;
                }
                schedule_cleanup(transition, CustodyAnswer::Refused(cause), false, false)
            }
        },
    }
}

fn creation_resolved(
    mut transition: Transition,
    reply: Reply,
    report: RestReport<ResolveCreationAnswer>,
) -> Transition {
    if !check_report(
        &mut transition,
        reply,
        WorkKind::ResolveCreation,
        Recorded::ResolveCreation(report),
    ) {
        return wait(transition);
    }
    transition.failure = report.failure();
    let d = reply.subject;
    match report.answer() {
        ResolveCreationAnswer::SelectedPair => match reply.validation {
            Validation::Pending => wait(transition),
            Validation::Valid => {
                let surviving = transition
                    .entry
                    .is_some_and(|entry| entry.material != Material::Absent);
                transition = establish(transition, d, !surviving);
                if surviving {
                    schedule_cleanup(transition, CustodyAnswer::Ready(d), reply.destination, true)
                } else {
                    complete(transition, CustodyAnswer::Ready(d))
                }
            }
            invalid => {
                let Some(cause) = invalid.cause() else {
                    return wait(transition);
                };
                schedule_cleanup(
                    transition,
                    CustodyAnswer::Refused(cause),
                    reply.destination,
                    true,
                )
            }
        },
        ResolveCreationAnswer::AbortedOrAbsent => {
            if let Some(entry) = &mut transition.entry
                && entry.material != Material::Absent
            {
                entry.phase = CustodyPhase::Burned;
            }
            if transition
                .entry
                .is_some_and(|entry| entry.material == Material::Absent)
            {
                transition = discard_entry(transition);
            }
            schedule_cleanup(transition, CustodyAnswer::NotLive, false, false)
        }
        ResolveCreationAnswer::StrayRow
        | ResolveCreationAnswer::Contradictory
        | ResolveCreationAnswer::Unresolved => complete(
            transition,
            CustodyAnswer::Unresolved(d, CustodyPhase::CreationUnknown),
        ),
    }
}

fn restore_prepared(mut transition: Transition, reply: Reply) -> Transition {
    if !associated(&transition, reply, WorkKind::PrepareRestore) {
        return wait(transition);
    }
    match reply.validation {
        Validation::Pending => wait(transition),
        Validation::Valid => {
            if let Some(context) = &mut transition.context {
                context.work = WorkKind::Load;
            }
            transition.next = Next::Work(WorkKind::Load);
            transition
        }
        Validation::Protection => schedule_cleanup(
            transition,
            CustodyAnswer::Refused(CustodyCause::Protection),
            reply.destination,
            true,
        ),
        _ => schedule_cleanup(
            transition,
            CustodyAnswer::Refused(CustodyCause::InvalidStoredState),
            reply.destination,
            true,
        ),
    }
}

fn restored(
    mut transition: Transition,
    reply: Reply,
    report: RestReport<RestoreAnswer>,
) -> Transition {
    if !check_report(
        &mut transition,
        reply,
        WorkKind::Load,
        Recorded::Restore(report),
    ) {
        return wait(transition);
    }
    transition.failure = report.failure();
    let d = reply.subject;
    match report.answer() {
        RestoreAnswer::SelectedPair => match reply.validation {
            Validation::Pending => wait(transition),
            Validation::Valid => {
                transition = establish(transition, d, true);
                complete(transition, CustodyAnswer::Ready(d))
            }
            invalid => {
                let Some(cause) = invalid.cause() else {
                    return wait(transition);
                };
                if let Some(entry) = &mut transition.entry {
                    entry.phase = CustodyPhase::StoredNotLive;
                } else if let Some(context) = &mut transition.context {
                    transition.entry = Some(Entry {
                        descriptor: d,
                        phase: CustodyPhase::StoredNotLive,
                        disposition: None,
                        material: Material::Absent,
                        nonretirement: false,
                        public_bytes: context.reserved.public_bytes,
                        protected_bytes: 0,
                        candidate_slot: false,
                        cleanup_attempted: false,
                    });
                    context.reserved.live = 0;
                    context.reserved.public_bytes = 0;
                }
                schedule_cleanup(
                    transition,
                    CustodyAnswer::Refused(cause),
                    reply.destination,
                    true,
                )
            }
        },
        RestoreAnswer::Missing => {
            schedule_cleanup(transition, CustodyAnswer::NotLive, reply.destination, true)
        }
        RestoreAnswer::Retired => {
            if let Some(entry) = &mut transition.entry {
                entry.phase = CustodyPhase::Retired;
            }
            transition = discard_entry(transition);
            schedule_cleanup(transition, CustodyAnswer::Retired, reply.destination, true)
        }
        RestoreAnswer::InvalidStoredState => schedule_cleanup(
            transition,
            CustodyAnswer::Refused(CustodyCause::InvalidStoredState),
            reply.destination,
            true,
        ),
        RestoreAnswer::Unresolved => schedule_cleanup(
            transition,
            CustodyAnswer::Unresolved(d, CustodyPhase::StoredNotLive),
            reply.destination,
            true,
        ),
    }
}

fn drained(mut transition: Transition, reply: Reply) -> Transition {
    if !associated(&transition, reply, WorkKind::Drain)
        || !transition
            .context
            .is_some_and(|context| matches!(context.operation, CustodyOperation::Retire(_)))
    {
        return wait(transition);
    }
    if let Some(context) = &mut transition.context {
        context.work = WorkKind::Retire;
    }
    transition.next = Next::Work(WorkKind::Retire);
    transition
}

fn retire_effect(mut transition: Transition, reply: Reply, answer: RetireAnswer) -> Transition {
    match answer {
        RetireAnswer::NotSubmitted
        | RetireAnswer::ConfirmedFailure
        | RetireAnswer::EstablishedNotRetired => {
            let disposition = match answer {
                RetireAnswer::NotSubmitted => RetirementDisposition::NotSubmitted,
                RetireAnswer::ConfirmedFailure => RetirementDisposition::ConfirmedFailure,
                _ => RetirementDisposition::EstablishedNotRetired,
            };
            if let Some(entry) = &mut transition.entry {
                entry.phase = CustodyPhase::RetirementHeld;
                entry.disposition = Some(disposition);
                if disposition == RetirementDisposition::EstablishedNotRetired {
                    entry.nonretirement = true;
                }
            }
            complete(transition, CustodyAnswer::RetirementHeld(disposition))
        }
        RetireAnswer::EstablishedRetired => {
            if let Some(entry) = &mut transition.entry {
                entry.phase = CustodyPhase::Retired;
            }
            schedule_cleanup(transition, CustodyAnswer::Retired, false, false)
        }
        RetireAnswer::Unresolved => complete(
            transition,
            CustodyAnswer::Unresolved(reply.subject, CustodyPhase::Retiring),
        ),
    }
}

fn retired(transition: Transition, reply: Reply, report: RestReport<RetireAnswer>) -> Transition {
    if !associated(&transition, reply, WorkKind::Retire) {
        return wait(transition);
    }
    let mut transition = transition;
    transition.failure = report.failure();
    retire_effect(transition, reply, *report.answer())
}

fn retirement_resolved(
    transition: Transition,
    reply: Reply,
    report: RestReport<ResolveRetirementAnswer>,
) -> Transition {
    if !associated(&transition, reply, WorkKind::ResolveRetirement) {
        return wait(transition);
    }
    let mut transition = transition;
    transition.failure = report.failure();
    let answer = match report.answer() {
        ResolveRetirementAnswer::EstablishedRetired => RetireAnswer::EstablishedRetired,
        ResolveRetirementAnswer::EstablishedNotRetired => RetireAnswer::EstablishedNotRetired,
        ResolveRetirementAnswer::Unresolved => RetireAnswer::Unresolved,
    };
    retire_effect(transition, reply, answer)
}

fn renew_use(
    mut transition: Transition,
    authorization: bool,
    loans_outstanding: bool,
) -> Transition {
    if !matches!((transition.context, transition.entry),
        (Some(Context { operation: CustodyOperation::RenewUse(d), .. }), Some(entry)) if d == entry.descriptor)
    {
        return wait(transition);
    }
    let Some(entry) = transition.entry else {
        return complete(
            transition,
            CustodyAnswer::Refused(CustodyCause::InvalidStoredState),
        );
    };
    if entry.phase != CustodyPhase::RetirementHeld {
        return complete(
            transition,
            CustodyAnswer::Refused(CustodyCause::StaleOperation),
        );
    }
    if !authorization {
        return complete(
            transition,
            CustodyAnswer::Refused(CustodyCause::Unsupported),
        );
    }
    if loans_outstanding {
        return wait(transition);
    }
    let Some(disposition) = entry.disposition else {
        return complete(
            transition,
            CustodyAnswer::Refused(CustodyCause::InvalidStoredState),
        );
    };
    if entry.material != Material::Established
        || (disposition != RetirementDisposition::EstablishedNotRetired && !entry.nonretirement)
    {
        return complete(
            transition,
            CustodyAnswer::Refused(CustodyCause::InvalidStoredState),
        );
    }
    if let Some(entry) = &mut transition.entry {
        entry.phase = CustodyPhase::Live;
        entry.disposition = None;
        entry.nonretirement = true;
    }
    complete(transition, CustodyAnswer::Ready(entry.descriptor))
}

// An unconfirmed unmap keeps its reservation even after another cleanup fact (´alg:wdguide:custody-cleanup´).
fn cleaned(mut transition: Transition, reply: Reply, result: Cleanup) -> Transition {
    if !associated(&transition, reply, WorkKind::Cleanup) {
        return wait(transition);
    }
    if result == Cleanup::Outstanding {
        return wait(transition);
    }
    let Some(context) = transition.context else {
        return wait(transition);
    };
    let Some(answer) = context.cleanup_answer else {
        return wait(transition);
    };
    let unmap = matches!(result, Cleanup::Erased { unmapped: true, .. });
    let confirmed = matches!(
        result,
        Cleanup::Erased {
            unlocked: true,
            unmapped: true
        }
    );
    let mut release_fault = false;
    if context.cleanup_destination {
        if !unmap && let Some(context) = &mut transition.context {
            transition.stranded.protected_bytes = transition
                .stranded
                .protected_bytes
                .saturating_add(context.reserved.protected_bytes);
            context.reserved.protected_bytes = 0;
        }
    } else if let Some(entry) = &mut transition.entry {
        entry.cleanup_attempted = true;
        if matches!(result, Cleanup::Erased { .. }) {
            entry.material = Material::Absent;
        }
        if unmap {
            let delta = Reservations {
                protected_bytes: entry.protected_bytes,
                ..Reservations::default()
            };
            if let Ok(account) = release(transition.account, delta) {
                transition.account = account;
                entry.protected_bytes = 0;
            } else {
                release_fault = true;
            }
        }
    }
    if !context.cleanup_destination
        && unmap
        && matches!(answer, CustodyAnswer::NotLive | CustodyAnswer::Retired)
    {
        transition = discard_entry(transition);
    }
    if confirmed && !release_fault {
        complete(transition, answer)
    } else {
        complete(
            transition,
            CustodyAnswer::CompletionUnconfirmed(CustodyCause::Protection),
        )
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct StopState {
    explicit: bool,
    cursor: u32,
    outstanding: bool,
    unconfirmed: bool,
    closed: bool,
    account: Reservations,
}

fn stop(
    mut state: StopState,
    slot: u32,
    entry: Option<Entry>,
    pending: bool,
    result: Option<Cleanup>,
) -> (StopState, Option<Entry>, Next) {
    state.closed = true;
    if slot != state.cursor {
        return (state, entry, Next::Wait);
    }
    if pending {
        state.outstanding = true;
        return (state, entry, Next::Wait);
    }
    state.outstanding = false;
    let mut entry = entry;
    if let Some(current) = &mut entry
        && current.material != Material::Absent
        && !current.cleanup_attempted
    {
        match result {
            None => return (state, entry, Next::Work(WorkKind::Cleanup)),
            Some(Cleanup::Outstanding) => return (state, entry, Next::Wait),
            Some(Cleanup::OwnershipRefused) => {
                current.cleanup_attempted = true;
                state.unconfirmed = true;
            }
            Some(Cleanup::Erased { unlocked, unmapped }) => {
                current.cleanup_attempted = true;
                current.material = Material::Absent;
                if !unlocked || !unmapped {
                    state.unconfirmed = true;
                }
                if unmapped {
                    match release(
                        state.account,
                        Reservations {
                            protected_bytes: current.protected_bytes,
                            ..Reservations::default()
                        },
                    ) {
                        Ok(account) => {
                            state.account = account;
                            current.protected_bytes = 0;
                        }
                        Err(_) => state.unconfirmed = true,
                    }
                    if current.phase == CustodyPhase::Live {
                        current.phase = CustodyPhase::StoredNotLive;
                    }
                }
            }
        }
    }
    if let Some(current) = entry
        && current.material == Material::Absent
        && current.protected_bytes == 0
        && matches!(
            current.phase,
            CustodyPhase::Candidate
                | CustodyPhase::Creating
                | CustodyPhase::Retired
                | CustodyPhase::Burned
        )
    {
        match release(state.account, held_entry(current)) {
            Ok(account) => {
                state.account = account;
                entry = None;
            }
            Err(_) => state.unconfirmed = true,
        }
    }
    state.cursor = match state.cursor.checked_add(1) {
        Some(next) => next,
        None => {
            state.outstanding = true;
            return (state, entry, Next::Wait);
        }
    };
    (state, entry, Next::Wait)
}

fn stop_finished(state: StopState) -> Option<Next> {
    if state.outstanding || !state.explicit {
        if state.outstanding {
            Some(Next::Wait)
        } else {
            None
        }
    } else if state.unconfirmed {
        Some(Next::Complete(CustodyAnswer::CompletionUnconfirmed(
            CustodyCause::Protection,
        )))
    } else {
        Some(Next::Complete(CustodyAnswer::Stopped))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        FrozenCustodyRequest, GenerationSpec,
        execution::{ProtectedSink, ScalarOwnerRef, SealedRow},
        request,
    };
    use std::{marker::PhantomData, rc::Rc};
    use wallet_descriptor_types::{DescriptorType, KeyType, Program};
    use wallet_rest_types::{
        DescriptorRows, EnumerationAnswer, KeyStore, RestAllowance, RestCause, RestPhase,
    };
    use wallet_secret_memory::{
        credential::OperationsProtection,
        socket::{StdTcpReadHalf, StdTcpWriteHalf, StdUnixReadHalf, StdUnixWriteHalf},
        wallet_key::{
            Completion, FullScalar, KeyProtection, Release, TransferOutcome, TransferReport,
            XOnlyScalar,
        },
    };

    fn d() -> Descriptor {
        let mut bytes = [0; 33];
        bytes[0] = 2;
        Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &bytes).unwrap()
    }

    fn d2() -> Descriptor {
        let mut bytes = [0; 33];
        bytes[0] = 2;
        bytes[32] = 1;
        Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &bytes).unwrap()
    }

    fn reference() -> RestRef {
        RestRef {
            slot: 0,
            generation: 1,
        }
    }

    fn limits() -> Reservations {
        Reservations {
            candidate: 10,
            live: 10,
            operation: 10,
            public_bytes: 4096,
            protected_bytes: 4096,
        }
    }

    fn empty() -> Transition {
        Transition {
            entry: None,
            context: None,
            account: Reservations::default(),
            stranded: Reservations::default(),
            closed: false,
            next_reference: reference(),
            failure: None,
            next: Next::Wait,
        }
    }

    fn admission() -> Admission {
        Admission {
            reference: reference(),
            subject_matches: true,
            authorization: true,
            limits: limits(),
            protected_bytes: 32,
            loans_outstanding: false,
        }
    }

    fn entry(phase: CustodyPhase) -> Entry {
        Entry {
            descriptor: d(),
            phase,
            disposition: Some(RetirementDisposition::NotSubmitted),
            material: match phase {
                CustodyPhase::Candidate
                | CustodyPhase::Creating
                | CustodyPhase::CreationUnknown => Material::Candidate,
                CustodyPhase::StoredNotLive | CustodyPhase::Retired | CustodyPhase::Burned => {
                    Material::Absent
                }
                _ => Material::Established,
            },
            nonretirement: true,
            public_bytes: 0,
            protected_bytes: 0,
            candidate_slot: matches!(
                phase,
                CustodyPhase::Candidate | CustodyPhase::Creating | CustodyPhase::CreationUnknown
            ),
            cleanup_attempted: false,
        }
    }

    fn state(operation: CustodyOperation, work: WorkKind, phase: CustodyPhase) -> Transition {
        let candidate_slot = matches!(
            phase,
            CustodyPhase::Candidate | CustodyPhase::Creating | CustodyPhase::CreationUnknown
        );
        let pending_live = candidate_slot
            && matches!(
                operation,
                CustodyOperation::Generate(_) | CustodyOperation::ResolveCreation(_)
            );
        Transition {
            entry: Some(entry(phase)),
            context: Some(Context {
                reference: reference(),
                operation,
                work,
                recorded: None,
                cleanup_answer: None,
                cleanup_destination: false,
                reserved: Reservations {
                    live: u32::from(pending_live),
                    ..Reservations::default()
                },
                limits: limits(),
            }),
            account: Reservations {
                candidate: u32::from(candidate_slot),
                live: u32::from(!candidate_slot) + u32::from(pending_live),
                operation: 1,
                ..Reservations::default()
            },
            stranded: Reservations::default(),
            closed: false,
            next_reference: RestRef {
                slot: 0,
                generation: 2,
            },
            failure: None,
            next: Next::Wait,
        }
    }

    fn reply(validation: Validation) -> Reply {
        Reply {
            reference: reference(),
            subject: d(),
            generation_spec: None,
            ending: Ending::Accounted,
            validation,
            destination: false,
        }
    }

    fn generation_reply(validation: Validation, spec: GenerationSpec) -> Reply {
        Reply {
            generation_spec: Some(spec),
            ..reply(validation)
        }
    }

    /// ´test:unit:custody-begin-cases´
    #[test]
    fn custody_begin_cases() {
        let spec = GenerationSpec::new(
            DescriptorType::SingleKeyV1,
            KeyType::FullV1,
            Program::EcdsaV1,
        )
        .unwrap();
        let operations = [
            CustodyOperation::Generate(spec),
            CustodyOperation::Restore(d()),
            CustodyOperation::ResolveCreation(d()),
            CustodyOperation::Retire(d()),
            CustodyOperation::ResolveRetirement(d()),
            CustodyOperation::RenewUse(d()),
            CustodyOperation::Stop,
        ];
        let allowance = RestAllowance::new(1, 64);
        let frozen = [
            FrozenCustodyRequest::Generate {
                spec,
                selection: 7u8,
                authorization: (),
                allowance,
            },
            FrozenCustodyRequest::Restore {
                descriptor: d(),
                allowance,
            },
            FrozenCustodyRequest::ResolveCreation {
                descriptor: d(),
                selection: 7,
                allowance,
            },
            FrozenCustodyRequest::Retire {
                descriptor: d(),
                authorization: (),
                allowance,
            },
            FrozenCustodyRequest::ResolveRetirement {
                descriptor: d(),
                allowance,
            },
            FrozenCustodyRequest::RenewUse {
                descriptor: d(),
                authorization: (),
                allowance,
            },
            FrozenCustodyRequest::Stop { allowance },
        ];
        let phases = [
            None,
            Some(CustodyPhase::Candidate),
            Some(CustodyPhase::Creating),
            Some(CustodyPhase::CreationUnknown),
            Some(CustodyPhase::StoredNotLive),
            Some(CustodyPhase::Live),
            Some(CustodyPhase::Retiring),
            Some(CustodyPhase::RetirementHeld),
            Some(CustodyPhase::Retired),
            Some(CustodyPhase::Burned),
        ];
        let stale = Next::Complete(CustodyAnswer::Refused(CustodyCause::StaleOperation));
        let cleanup = Next::Work(WorkKind::Cleanup);
        let expected = [
            [
                Next::Work(WorkKind::Acquire),
                Next::Work(WorkKind::PrepareRestore),
                Next::Work(WorkKind::ResolveCreation),
                stale,
                stale,
                stale,
                Next::Wait,
            ],
            [stale, stale, stale, stale, stale, stale, cleanup],
            [stale, stale, stale, stale, stale, stale, cleanup],
            [
                stale,
                stale,
                Next::Work(WorkKind::ResolveCreation),
                stale,
                stale,
                stale,
                cleanup,
            ],
            [
                stale,
                Next::Work(WorkKind::PrepareRestore),
                stale,
                stale,
                stale,
                stale,
                Next::Wait,
            ],
            [
                stale,
                stale,
                stale,
                Next::Work(WorkKind::Drain),
                stale,
                stale,
                cleanup,
            ],
            [
                stale,
                stale,
                stale,
                stale,
                Next::Work(WorkKind::ResolveRetirement),
                stale,
                cleanup,
            ],
            [
                stale,
                stale,
                stale,
                Next::Work(WorkKind::Drain),
                stale,
                Next::Complete(CustodyAnswer::Ready(d())),
                cleanup,
            ],
            [stale, stale, stale, stale, stale, stale, Next::Wait],
            [stale, stale, stale, stale, stale, stale, Next::Wait],
        ];
        for (row, phase) in phases.into_iter().enumerate() {
            for (column, operation) in operations.into_iter().enumerate() {
                let mut initial = empty();
                initial.entry = phase.map(entry);
                let translated = request::operation(&frozen[column]);
                assert_eq!(translated, operation);
                let result = begin(initial, translated, admission());
                assert_eq!(
                    result.next, expected[row][column],
                    "row {row} column {column}"
                );
            }
        }
        let mut facts = admission();
        facts.subject_matches = false;
        facts.authorization = false;
        facts.limits = Reservations::default();
        assert_eq!(
            begin(empty(), CustodyOperation::Generate(spec), facts).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::StaleOperation))
        );
        facts.subject_matches = true;
        assert_eq!(
            begin(empty(), CustodyOperation::Generate(spec), facts).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::Unsupported))
        );
        facts.authorization = true;
        assert_eq!(
            begin(empty(), CustodyOperation::Generate(spec), facts).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::Allowance))
        );
        facts = admission();
        facts.limits.public_bytes = 0;
        assert_eq!(
            begin(empty(), CustodyOperation::Restore(d()), facts).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::Allowance))
        );
        assert_eq!(
            begin(empty(), CustodyOperation::Generate(spec), facts).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::Allowance))
        );
        let mut live = empty();
        live.entry = Some(entry(CustodyPhase::Live));
        facts = admission();
        facts.authorization = false;
        assert_eq!(
            begin(live, CustodyOperation::Retire(d()), facts).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::Unsupported))
        );
        facts.authorization = true;
        assert_eq!(
            begin(live, CustodyOperation::Retire(d2()), facts).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::StaleOperation))
        );
        let stopped = begin(empty(), CustodyOperation::Stop, admission());
        assert!(stopped.closed);
        let mut stop_facts = admission();
        stop_facts.loans_outstanding = true;
        let waiting_stop = begin(live, CustodyOperation::Stop, stop_facts);
        assert!(waiting_stop.closed);
        assert_eq!(waiting_stop.next, Next::Wait);
        assert_eq!(waiting_stop.entry, live.entry);
        assert_eq!(
            begin(stopped, CustodyOperation::Generate(spec), admission()).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::StaleOperation))
        );
        facts = admission();
        facts.reference.generation = u64::MAX;
        assert_eq!(
            begin(empty(), CustodyOperation::Generate(spec), facts).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::StaleOperation))
        );
        let mut active = state(
            CustodyOperation::Restore(d()),
            WorkKind::Load,
            CustodyPhase::StoredNotLive,
        );
        let prior = active.context;
        active = begin(active, CustodyOperation::Retire(d()), admission());
        assert_eq!(active.context, prior);
    }

    /// ´test:unit:custody-acquisition-cases´
    #[test]
    fn custody_acquisition_cases() {
        let spec = GenerationSpec::new(
            DescriptorType::SingleKeyV1,
            KeyType::FullV1,
            Program::EcdsaV1,
        )
        .unwrap();
        let start = begin(empty(), CustodyOperation::Generate(spec), admission());
        assert_eq!(start.next, Next::Work(WorkKind::Acquire));
        assert_eq!(start.account.live, 1);
        assert_eq!(start.context.unwrap().reserved.live, 1);
        assert_eq!(
            start.account.public_bytes,
            u64::try_from(std::mem::size_of::<Entry>()).unwrap() + 65
        );
        for (validation, cause) in [
            (Validation::Entropy, CustodyCause::Entropy),
            (Validation::Protection, CustodyCause::Protection),
            (Validation::InvalidScalar, CustodyCause::InvalidScalar),
        ] {
            let no_home = acquired(
                start,
                generation_reply(validation, spec),
                None,
                false,
                false,
            );
            assert_eq!(no_home.next, Next::Complete(CustodyAnswer::Refused(cause)));
            let with_home = acquired(start, generation_reply(validation, spec), None, false, true);
            assert_eq!(with_home.next, Next::Work(WorkKind::Cleanup));
            let ended = cleaned(
                with_home,
                generation_reply(Validation::Valid, spec),
                Cleanup::Erased {
                    unlocked: true,
                    unmapped: true,
                },
            );
            assert_eq!(ended.next, Next::Complete(CustodyAnswer::Refused(cause)));
            assert_eq!(ended.account, Reservations::default());
        }
        assert_eq!(
            acquired(
                start,
                generation_reply(Validation::Pending, spec),
                None,
                false,
                false
            )
            .next,
            Next::Wait
        );
        let mut outstanding = generation_reply(Validation::Valid, spec);
        outstanding.ending = Ending::Outstanding;
        assert_eq!(
            acquired(start, outstanding, Some(d()), false, true).next,
            Next::Wait
        );
        assert_eq!(
            acquired(
                start,
                generation_reply(Validation::Valid, spec),
                Some(d()),
                true,
                true
            )
            .next,
            Next::Work(WorkKind::Cleanup)
        );
        let inserted = acquired(
            start,
            generation_reply(Validation::Valid, spec),
            Some(d()),
            false,
            true,
        );
        assert_eq!(inserted.next, Next::Work(WorkKind::Insert));
        assert_eq!(inserted.entry.unwrap().phase, CustodyPhase::Creating);
        let public_charge = u64::try_from(std::mem::size_of::<Entry>()).unwrap() + 65;
        assert_eq!(inserted.account.public_bytes, public_charge);
        assert_eq!(inserted.entry.unwrap().public_bytes, public_charge);
        assert_eq!(inserted.account.candidate, 1);
        assert_eq!(inserted.account.live, 1);
        assert_eq!(inserted.context.unwrap().reserved.live, 1);
        assert_eq!(inserted.account.protected_bytes, 32);
        let mut single_live = limits();
        single_live.live = 1;
        assert_eq!(
            reserve(
                inserted.account,
                Reservations {
                    live: 1,
                    ..Reservations::default()
                },
                single_live
            ),
            Err(CustodyCause::Allowance)
        );
        let xonly = GenerationSpec::new(
            DescriptorType::SingleKeyV1,
            KeyType::XOnlyV1,
            Program::Bip340V1,
        )
        .unwrap();
        let xstart = begin(empty(), CustodyOperation::Generate(xonly), admission());
        assert_eq!(
            acquired(
                start,
                generation_reply(Validation::Valid, xonly),
                Some(d()),
                false,
                true
            )
            .next,
            Next::Wait
        );
        let partial = acquired(
            start,
            generation_reply(Validation::Entropy, spec),
            None,
            false,
            true,
        );
        assert_eq!(
            cleaned(
                partial,
                generation_reply(Validation::Valid, xonly),
                Cleanup::Erased {
                    unlocked: true,
                    unmapped: true
                }
            )
            .next,
            Next::Wait
        );
        assert_eq!(
            acquired(
                xstart,
                generation_reply(Validation::Valid, xonly),
                Some(d()),
                false,
                true
            )
            .context
            .unwrap()
            .cleanup_answer,
            Some(CustodyAnswer::Refused(CustodyCause::Unsupported))
        );
    }

    /// ´test:unit:custody-creation-cases´
    #[test]
    fn custody_creation_cases() {
        let spec = GenerationSpec::new(
            DescriptorType::SingleKeyV1,
            KeyType::FullV1,
            Program::EcdsaV1,
        )
        .unwrap();
        let base = state(
            CustodyOperation::Generate(spec),
            WorkKind::Insert,
            CustodyPhase::Creating,
        );
        let diagnostic = RestFailure::new(RestPhase::TransactionEnd, RestCause::Unavailable);
        for (answer, expected) in [
            (CreateAnswer::NotSubmitted, Next::Work(WorkKind::Cleanup)),
            (
                CreateAnswer::ConfirmedFailure,
                Next::Work(WorkKind::Cleanup),
            ),
            (
                CreateAnswer::Unknown,
                Next::Complete(CustodyAnswer::Unresolved(
                    d(),
                    CustodyPhase::CreationUnknown,
                )),
            ),
            (
                CreateAnswer::Committed,
                Next::Complete(CustodyAnswer::Ready(d())),
            ),
        ] {
            let result = created(
                base,
                reply(Validation::Valid),
                RestReport::new(answer, Some(diagnostic)),
            );
            assert_eq!(result.next, expected);
            assert_eq!(result.failure, Some(diagnostic));
            if answer == CreateAnswer::Unknown {
                assert_eq!(result.entry.unwrap().phase, CustodyPhase::CreationUnknown);
                assert_eq!(result.account.candidate, 1);
                assert_eq!(result.account.live, 0);
                assert_eq!(result.account.operation, 0);
            }
            if answer == CreateAnswer::Committed {
                assert_eq!(result.account.candidate, 0);
                assert_eq!(result.account.live, 1);
            }
            if answer == CreateAnswer::ConfirmedFailure {
                assert_eq!(result.entry.unwrap().phase, CustodyPhase::Burned);
            }
        }
        assert_eq!(
            created(
                base,
                reply(Validation::Pending),
                RestReport::new(CreateAnswer::Committed, None)
            )
            .next,
            Next::Wait
        );
        assert_eq!(
            created(
                base,
                reply(Validation::Protection),
                RestReport::new(CreateAnswer::Committed, None)
            )
            .next,
            Next::Work(WorkKind::Cleanup)
        );
        let mut capacity_one = base;
        capacity_one.context.as_mut().unwrap().limits.live = 1;
        let committed = created(
            capacity_one,
            reply(Validation::Valid),
            RestReport::new(CreateAnswer::Committed, None),
        );
        assert_eq!(committed.next, Next::Complete(CustodyAnswer::Ready(d())));
        assert_eq!(committed.account.live, 1);
        let invalid = created(
            capacity_one,
            reply(Validation::Protection),
            RestReport::new(CreateAnswer::Committed, None),
        );
        assert_eq!(invalid.entry.unwrap().phase, CustodyPhase::StoredNotLive);
        assert!(!invalid.entry.unwrap().candidate_slot);
        assert_eq!(invalid.account.live, 1);
        assert_eq!(
            invalid.context.unwrap().cleanup_answer,
            Some(CustodyAnswer::Refused(CustodyCause::Protection))
        );
        let ended = cleaned(
            invalid,
            reply(Validation::Valid),
            Cleanup::Erased {
                unlocked: true,
                unmapped: true,
            },
        );
        assert_eq!(
            ended.next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::Protection))
        );
        assert_eq!(ended.entry.unwrap().phase, CustodyPhase::StoredNotLive);
        assert_eq!(ended.account.live, 1);
        let mut faulty_account = base;
        faulty_account.account.operation = 0;
        let uncertain = created(
            faulty_account,
            reply(Validation::Valid),
            RestReport::new(CreateAnswer::Unknown, None),
        );
        assert_eq!(
            uncertain.next,
            Next::Complete(CustodyAnswer::Unresolved(
                d(),
                CustodyPhase::CreationUnknown
            ))
        );
        assert_eq!(uncertain.context, None);
        assert_eq!(uncertain.account, faulty_account.account);
        let mut outstanding = reply(Validation::Valid);
        outstanding.ending = Ending::Outstanding;
        for answer in [CreateAnswer::Unknown, CreateAnswer::ConfirmedFailure] {
            assert_eq!(
                created(base, outstanding, RestReport::new(answer, None)).next,
                Next::Wait
            );
        }
    }

    /// ´test:unit:custody-resolution-cases´
    #[test]
    fn custody_resolution_cases() {
        let base = state(
            CustodyOperation::ResolveCreation(d()),
            WorkKind::ResolveCreation,
            CustodyPhase::CreationUnknown,
        );
        let selected = RestReport::new(ResolveCreationAnswer::SelectedPair, None);
        assert_eq!(
            creation_resolved(base, reply(Validation::Pending), selected).next,
            Next::Wait
        );
        assert_eq!(
            creation_resolved(base, reply(Validation::Valid), selected).next,
            Next::Complete(CustodyAnswer::Ready(d()))
        );
        assert_eq!(
            creation_resolved(base, reply(Validation::PublicMismatch), selected).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::PublicMismatch))
        );
        let mut staged = base;
        staged.entry.as_mut().unwrap().protected_bytes = 32;
        staged.context.as_mut().unwrap().reserved.protected_bytes = 32;
        staged.account.protected_bytes = 64;
        let mut valid_staging = reply(Validation::Valid);
        valid_staging.destination = true;
        let staging_cleanup = creation_resolved(staged, valid_staging, selected);
        assert_eq!(staging_cleanup.next, Next::Work(WorkKind::Cleanup));
        assert_eq!(staging_cleanup.entry.unwrap().phase, CustodyPhase::Live);
        assert_eq!(staging_cleanup.entry.unwrap().protected_bytes, 32);
        assert_eq!(
            staging_cleanup.context.unwrap().reserved.protected_bytes,
            32
        );
        let ready = cleaned(
            staging_cleanup,
            reply(Validation::Valid),
            Cleanup::Erased {
                unlocked: true,
                unmapped: true,
            },
        );
        assert_eq!(ready.next, Next::Complete(CustodyAnswer::Ready(d())));
        assert_eq!(ready.account.protected_bytes, 32);
        let mut destination = reply(Validation::PublicMismatch);
        destination.destination = true;
        let pending_cleanup = creation_resolved(base, destination, selected);
        assert_eq!(pending_cleanup.next, Next::Work(WorkKind::Cleanup));
        let retained = cleaned(
            pending_cleanup,
            reply(Validation::Valid),
            Cleanup::Erased {
                unlocked: true,
                unmapped: true,
            },
        );
        assert_eq!(retained.entry.unwrap().material, Material::Candidate);
        assert_eq!(retained.entry.unwrap().phase, CustodyPhase::CreationUnknown);
        let mut absent = base;
        absent.entry.as_mut().unwrap().material = Material::Absent;
        let mut protected_fill = reply(Validation::Valid);
        protected_fill.destination = true;
        assert_eq!(
            creation_resolved(absent, protected_fill, selected).next,
            Next::Complete(CustodyAnswer::Ready(d()))
        );
        for answer in [
            ResolveCreationAnswer::StrayRow,
            ResolveCreationAnswer::Contradictory,
            ResolveCreationAnswer::Unresolved,
        ] {
            assert_eq!(
                creation_resolved(
                    base,
                    reply(Validation::Valid),
                    RestReport::new(answer, None)
                )
                .next,
                Next::Complete(CustodyAnswer::Unresolved(
                    d(),
                    CustodyPhase::CreationUnknown
                ))
            );
        }
        assert_eq!(
            creation_resolved(
                base,
                reply(Validation::Valid),
                RestReport::new(ResolveCreationAnswer::AbortedOrAbsent, None)
            )
            .next,
            Next::Work(WorkKind::Cleanup)
        );
        assert_eq!(
            creation_resolved(
                absent,
                reply(Validation::Valid),
                RestReport::new(ResolveCreationAnswer::AbortedOrAbsent, None)
            )
            .next,
            Next::Complete(CustodyAnswer::NotLive)
        );
        let mut stale = reply(Validation::Valid);
        stale.reference.generation = 2;
        assert_eq!(creation_resolved(base, stale, selected).next, Next::Wait);
        let after_loss = begin(empty(), CustodyOperation::ResolveCreation(d()), admission());
        assert_eq!(after_loss.entry.unwrap().material, Material::Absent);
        assert_eq!(after_loss.next, Next::Work(WorkKind::ResolveCreation));
        assert_eq!(
            creation_resolved(after_loss, protected_fill, selected).next,
            Next::Complete(CustodyAnswer::Ready(d()))
        );
    }

    /// ´test:unit:custody-restoration-cases´
    #[test]
    fn custody_restoration_cases() {
        let base = state(
            CustodyOperation::Restore(d()),
            WorkKind::PrepareRestore,
            CustodyPhase::StoredNotLive,
        );
        assert_eq!(
            restore_prepared(base, reply(Validation::Pending)).next,
            Next::Wait
        );
        assert_eq!(
            restore_prepared(base, reply(Validation::InvalidStoredState)).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::InvalidStoredState))
        );
        let loaded = restore_prepared(base, reply(Validation::Valid));
        assert_eq!(loaded.next, Next::Work(WorkKind::Load));
        let selected = RestReport::new(RestoreAnswer::SelectedPair, None);
        assert_eq!(
            restored(loaded, reply(Validation::Pending), selected).next,
            Next::Wait
        );
        assert_eq!(
            restored(loaded, reply(Validation::Valid), selected).next,
            Next::Complete(CustodyAnswer::Ready(d()))
        );
        for (validation, cause) in [
            (
                Validation::InvalidStoredState,
                CustodyCause::InvalidStoredState,
            ),
            (Validation::InvalidScalar, CustodyCause::InvalidScalar),
            (Validation::PublicMismatch, CustodyCause::PublicMismatch),
            (Validation::Protection, CustodyCause::Protection),
            (Validation::Entropy, CustodyCause::Entropy),
        ] {
            let mut facts = reply(validation);
            facts.destination = true;
            assert_eq!(
                restored(loaded, facts, selected).context.unwrap().work,
                WorkKind::Cleanup
            );
            assert_eq!(validation.cause(), Some(cause));
        }
        for (answer, expected) in [
            (RestoreAnswer::Missing, CustodyAnswer::NotLive),
            (RestoreAnswer::Retired, CustodyAnswer::Retired),
            (
                RestoreAnswer::InvalidStoredState,
                CustodyAnswer::Refused(CustodyCause::InvalidStoredState),
            ),
            (
                RestoreAnswer::Unresolved,
                CustodyAnswer::Unresolved(d(), CustodyPhase::StoredNotLive),
            ),
        ] {
            assert_eq!(
                restored(
                    loaded,
                    reply(Validation::Valid),
                    RestReport::new(answer, None)
                )
                .next,
                Next::Complete(expected)
            );
        }
        let retired = restored(
            loaded,
            reply(Validation::Valid),
            RestReport::new(RestoreAnswer::Retired, None),
        );
        assert_eq!(retired.entry, None);
        assert_eq!(retired.account.live, 0);
        let mut retired_destination = reply(Validation::Valid);
        retired_destination.destination = true;
        let retirement_cleanup = restored(
            loaded,
            retired_destination,
            RestReport::new(RestoreAnswer::Retired, None),
        );
        assert_eq!(retirement_cleanup.entry, None);
        assert_eq!(retirement_cleanup.next, Next::Work(WorkKind::Cleanup));
        assert_eq!(
            cleaned(
                retirement_cleanup,
                reply(Validation::Valid),
                Cleanup::Erased {
                    unlocked: true,
                    unmapped: true
                }
            )
            .next,
            Next::Complete(CustodyAnswer::Retired)
        );
        let new_attempt = begin(empty(), CustodyOperation::Restore(d()), admission());
        assert_eq!(new_attempt.next, Next::Work(WorkKind::PrepareRestore));
        let new_loaded = restore_prepared(new_attempt, reply(Validation::Valid));
        let mut protected_fill = reply(Validation::Valid);
        protected_fill.destination = true;
        assert_eq!(
            restored(new_loaded, protected_fill, selected).next,
            Next::Complete(CustodyAnswer::Ready(d()))
        );
        let missing = restored(
            new_loaded,
            reply(Validation::Valid),
            RestReport::new(RestoreAnswer::Missing, None),
        );
        assert_eq!(missing.entry, None);
        assert_eq!(missing.account, Reservations::default());
        let mut invalid_fill = reply(Validation::InvalidStoredState);
        invalid_fill.destination = true;
        let installed = restored(new_loaded, invalid_fill, selected);
        assert_eq!(installed.next, Next::Work(WorkKind::Cleanup));
        assert_eq!(installed.entry.unwrap().phase, CustodyPhase::StoredNotLive);
        assert_eq!(installed.entry.unwrap().material, Material::Absent);
        assert!(!installed.entry.unwrap().candidate_slot);
        assert_eq!(installed.account.live, 1);
        assert_eq!(
            installed.entry.unwrap().public_bytes,
            new_attempt.context.unwrap().reserved.public_bytes
        );
        assert_eq!(installed.context.unwrap().reserved.live, 0);
        assert_eq!(installed.context.unwrap().reserved.public_bytes, 0);
        let installed = cleaned(
            installed,
            reply(Validation::Valid),
            Cleanup::Erased {
                unlocked: true,
                unmapped: true,
            },
        );
        assert_eq!(
            installed.next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::InvalidStoredState))
        );
        assert_eq!(installed.entry.unwrap().phase, CustodyPhase::StoredNotLive);
        assert_eq!(installed.account.live, 1);
        let mut later = admission();
        later.reference = installed.next_reference;
        let later_restore = begin(installed, CustodyOperation::Restore(d()), later);
        assert_eq!(later_restore.next, Next::Work(WorkKind::PrepareRestore));
        assert_eq!(later_restore.account.live, 1);
    }

    /// ´test:unit:custody-retirement-cases´
    #[test]
    fn custody_retirement_cases() {
        let mut initial = empty();
        initial.entry = Some(entry(CustodyPhase::Live));
        let started = begin(initial, CustodyOperation::Retire(d()), admission());
        assert_eq!(started.entry.unwrap().phase, CustodyPhase::Retiring);
        assert_eq!(started.next, Next::Work(WorkKind::Drain));
        let mut outstanding = reply(Validation::Valid);
        outstanding.ending = Ending::Outstanding;
        assert_eq!(drained(started, outstanding).next, Next::Wait);
        let ready = drained(started, reply(Validation::Valid));
        assert_eq!(ready.next, Next::Work(WorkKind::Retire));
        for (answer, expected) in [
            (
                RetireAnswer::NotSubmitted,
                Next::Complete(CustodyAnswer::RetirementHeld(
                    RetirementDisposition::NotSubmitted,
                )),
            ),
            (
                RetireAnswer::ConfirmedFailure,
                Next::Complete(CustodyAnswer::RetirementHeld(
                    RetirementDisposition::ConfirmedFailure,
                )),
            ),
            (
                RetireAnswer::EstablishedNotRetired,
                Next::Complete(CustodyAnswer::RetirementHeld(
                    RetirementDisposition::EstablishedNotRetired,
                )),
            ),
            (
                RetireAnswer::EstablishedRetired,
                Next::Work(WorkKind::Cleanup),
            ),
            (
                RetireAnswer::Unresolved,
                Next::Complete(CustodyAnswer::Unresolved(d(), CustodyPhase::Retiring)),
            ),
        ] {
            assert_eq!(
                retired(
                    ready,
                    reply(Validation::Valid),
                    RestReport::new(answer, None)
                )
                .next,
                expected
            );
        }
        let diagnostic = RestFailure::new(RestPhase::TransactionEnd, RestCause::Unavailable);
        for answer in [RetireAnswer::NotSubmitted, RetireAnswer::ConfirmedFailure] {
            let result = retired(
                ready,
                reply(Validation::Valid),
                RestReport::new(answer, Some(diagnostic)),
            );
            assert_eq!(result.failure, Some(diagnostic));
            assert_eq!(result.entry.unwrap().phase, CustodyPhase::RetirementHeld);
            assert_eq!(result.entry.unwrap().material, Material::Established);
            let mut fresh = result;
            fresh.next_reference = RestRef {
                slot: 0,
                generation: 2,
            };
            let mut facts = admission();
            facts.reference = fresh.next_reference;
            let reopened_retirement = begin(fresh, CustodyOperation::Retire(d()), facts);
            assert_eq!(reopened_retirement.next, Next::Work(WorkKind::Drain));
            assert_eq!(reopened_retirement.entry.unwrap().disposition, None);
        }
        let mut no_prior = ready;
        no_prior.entry.as_mut().unwrap().nonretirement = false;
        let established = retired(
            no_prior,
            reply(Validation::Valid),
            RestReport::new(RetireAnswer::EstablishedNotRetired, None),
        );
        assert!(established.entry.unwrap().nonretirement);
        let no_effect = retired(
            no_prior,
            reply(Validation::Valid),
            RestReport::new(RetireAnswer::NotSubmitted, None),
        );
        assert!(!no_effect.entry.unwrap().nonretirement);
        let resolution = state(
            CustodyOperation::ResolveRetirement(d()),
            WorkKind::ResolveRetirement,
            CustodyPhase::Retiring,
        );
        for (answer, expected) in [
            (
                ResolveRetirementAnswer::EstablishedRetired,
                Next::Work(WorkKind::Cleanup),
            ),
            (
                ResolveRetirementAnswer::EstablishedNotRetired,
                Next::Complete(CustodyAnswer::RetirementHeld(
                    RetirementDisposition::EstablishedNotRetired,
                )),
            ),
            (
                ResolveRetirementAnswer::Unresolved,
                Next::Complete(CustodyAnswer::Unresolved(d(), CustodyPhase::Retiring)),
            ),
        ] {
            assert_eq!(
                retirement_resolved(
                    resolution,
                    reply(Validation::Valid),
                    RestReport::new(answer, None)
                )
                .next,
                expected
            );
        }
    }

    /// ´test:unit:custody-renew-cases´
    #[test]
    fn custody_renew_cases() {
        for disposition in [
            RetirementDisposition::EstablishedNotRetired,
            RetirementDisposition::NotSubmitted,
            RetirementDisposition::ConfirmedFailure,
        ] {
            let mut initial = state(
                CustodyOperation::RenewUse(d()),
                WorkKind::Drain,
                CustodyPhase::RetirementHeld,
            );
            initial.entry.as_mut().unwrap().disposition = Some(disposition);
            assert_eq!(
                renew_use(initial, true, false).next,
                Next::Complete(CustodyAnswer::Ready(d()))
            );
            assert_eq!(
                renew_use(initial, false, false).next,
                Next::Complete(CustodyAnswer::Refused(CustodyCause::Unsupported))
            );
            assert_eq!(renew_use(initial, true, true).next, Next::Wait);
            initial.entry.as_mut().unwrap().nonretirement = false;
            let expected = if disposition == RetirementDisposition::EstablishedNotRetired {
                Next::Complete(CustodyAnswer::Ready(d()))
            } else {
                Next::Complete(CustodyAnswer::Refused(CustodyCause::InvalidStoredState))
            };
            assert_eq!(renew_use(initial, true, false).next, expected);
        }
        let mut missing = state(
            CustodyOperation::RenewUse(d()),
            WorkKind::Drain,
            CustodyPhase::RetirementHeld,
        );
        missing.entry.as_mut().unwrap().disposition = None;
        assert_eq!(
            renew_use(missing, true, false).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::InvalidStoredState))
        );
        let waiting_renew = state(
            CustodyOperation::RenewUse(d()),
            WorkKind::Drain,
            CustodyPhase::RetirementHeld,
        );
        let wrong_drain = drained(waiting_renew, reply(Validation::Valid));
        assert_eq!(wrong_drain.next, Next::Wait);
        assert_eq!(wrong_drain.context, waiting_renew.context);
        let retiring = state(
            CustodyOperation::Retire(d()),
            WorkKind::Drain,
            CustodyPhase::RetirementHeld,
        );
        let wrong_renew = renew_use(retiring, true, false);
        assert_eq!(wrong_renew.next, Next::Wait);
        assert_eq!(wrong_renew.context, retiring.context);
        missing.entry.as_mut().unwrap().material = Material::Absent;
        assert_eq!(
            renew_use(missing, true, false).next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::InvalidStoredState))
        );
    }

    /// ´test:unit:custody-ending-cases´
    #[test]
    fn custody_ending_cases() {
        let base = state(
            CustodyOperation::Restore(d()),
            WorkKind::Load,
            CustodyPhase::StoredNotLive,
        );
        let report = RestReport::new(RestoreAnswer::SelectedPair, None);
        let mut wrong = reply(Validation::Valid);
        wrong.subject = d2();
        assert_eq!(restored(base, wrong, report).context, base.context);
        wrong.subject = d();
        wrong.reference.generation = 2;
        assert_eq!(restored(base, wrong, report).next, Next::Wait);
        wrong = reply(Validation::Valid);
        wrong.ending = Ending::Outstanding;
        assert_eq!(restored(base, wrong, report).next, Next::Wait);
        let accepted = restored(base, reply(Validation::Valid), report);
        assert_eq!(accepted.next, Next::Complete(CustodyAnswer::Ready(d())));
        assert_eq!(accepted.context, None);
        let replay = restored(accepted, reply(Validation::Valid), report);
        assert_eq!(replay.next, Next::Wait);
        assert_eq!(replay.context, None);
        assert_eq!(replay.account, accepted.account);
        let mut cleaning = state(
            CustodyOperation::Retire(d()),
            WorkKind::Cleanup,
            CustodyPhase::Retired,
        );
        cleaning.context.as_mut().unwrap().cleanup_answer = Some(CustodyAnswer::Retired);
        cleaning.entry.as_mut().unwrap().protected_bytes = 32;
        cleaning.account.protected_bytes = 32;
        assert_eq!(
            cleaned(cleaning, reply(Validation::Valid), Cleanup::Outstanding).next,
            Next::Wait
        );
        assert_eq!(
            cleaned(
                cleaning,
                reply(Validation::Valid),
                Cleanup::OwnershipRefused
            )
            .next,
            Next::Complete(CustodyAnswer::CompletionUnconfirmed(
                CustodyCause::Protection
            ))
        );
        for unlocked in [false, true] {
            for unmapped in [false, true] {
                let result = cleaned(
                    cleaning,
                    reply(Validation::Valid),
                    Cleanup::Erased { unlocked, unmapped },
                );
                assert_eq!(
                    result.account.protected_bytes,
                    if unmapped { 0 } else { 32 }
                );
                assert_eq!(
                    result.next,
                    if unlocked && unmapped {
                        Next::Complete(CustodyAnswer::Retired)
                    } else {
                        Next::Complete(CustodyAnswer::CompletionUnconfirmed(
                            CustodyCause::Protection,
                        ))
                    }
                );
            }
        }
        let mut burned = state(
            CustodyOperation::Generate(
                GenerationSpec::new(
                    DescriptorType::SingleKeyV1,
                    KeyType::FullV1,
                    Program::EcdsaV1,
                )
                .unwrap(),
            ),
            WorkKind::Cleanup,
            CustodyPhase::Burned,
        );
        burned.entry.as_mut().unwrap().material = Material::Candidate;
        burned.entry.as_mut().unwrap().candidate_slot = true;
        burned.account.live = 0;
        burned.account.candidate = 1;
        burned.context.as_mut().unwrap().cleanup_answer = Some(CustodyAnswer::NotLive);
        assert_eq!(
            cleaned(
                burned,
                reply(Validation::Valid),
                Cleanup::Erased {
                    unlocked: true,
                    unmapped: true
                }
            )
            .entry,
            None
        );
        let mut destination = state(
            CustodyOperation::Restore(d()),
            WorkKind::Cleanup,
            CustodyPhase::StoredNotLive,
        );
        destination.context.as_mut().unwrap().cleanup_answer =
            Some(CustodyAnswer::Refused(CustodyCause::PublicMismatch));
        destination.context.as_mut().unwrap().cleanup_destination = true;
        destination
            .context
            .as_mut()
            .unwrap()
            .reserved
            .protected_bytes = 32;
        destination.account.protected_bytes = 32;
        let erased_destination = cleaned(
            destination,
            reply(Validation::Valid),
            Cleanup::Erased {
                unlocked: true,
                unmapped: true,
            },
        );
        assert_eq!(erased_destination.entry, destination.entry);
        assert_eq!(erased_destination.account.protected_bytes, 0);
        assert_eq!(
            erased_destination.next,
            Next::Complete(CustodyAnswer::Refused(CustodyCause::PublicMismatch))
        );
        let refused_destination = cleaned(
            destination,
            reply(Validation::Valid),
            Cleanup::OwnershipRefused,
        );
        assert_eq!(refused_destination.entry, destination.entry);
        assert_eq!(refused_destination.stranded.protected_bytes, 32);
        assert_eq!(refused_destination.account.protected_bytes, 32);
        let mut overflow_stranded = destination;
        overflow_stranded.stranded.protected_bytes = u64::MAX;
        let retained = cleaned(
            overflow_stranded,
            reply(Validation::Valid),
            Cleanup::OwnershipRefused,
        );
        assert_eq!(retained.stranded.protected_bytes, u64::MAX);
        assert_eq!(retained.account.protected_bytes, 32);
        assert_eq!(retained.context, None);
        assert_eq!(
            retained.next,
            Next::Complete(CustodyAnswer::CompletionUnconfirmed(
                CustodyCause::Protection
            ))
        );
        let mut faulty_unmap = cleaning;
        faulty_unmap.account.protected_bytes = 0;
        let unconfirmed = cleaned(
            faulty_unmap,
            reply(Validation::Valid),
            Cleanup::Erased {
                unlocked: true,
                unmapped: true,
            },
        );
        assert_eq!(
            unconfirmed.next,
            Next::Complete(CustodyAnswer::CompletionUnconfirmed(
                CustodyCause::Protection
            ))
        );
        assert_eq!(unconfirmed.account.protected_bytes, 0);
        assert_eq!(unconfirmed.entry.unwrap().protected_bytes, 32);
        assert_eq!(unconfirmed.context, None);
        let mut faulty_discard = cleaning;
        faulty_discard.entry.as_mut().unwrap().protected_bytes = 0;
        faulty_discard.account.protected_bytes = 0;
        faulty_discard.account.live = 0;
        let retained_retired = cleaned(
            faulty_discard,
            reply(Validation::Valid),
            Cleanup::Erased {
                unlocked: true,
                unmapped: true,
            },
        );
        assert_eq!(
            retained_retired.next,
            Next::Complete(CustodyAnswer::Retired)
        );
        assert_eq!(retained_retired.entry.unwrap().phase, CustodyPhase::Retired);
        assert_eq!(retained_retired.account.live, 0);
        assert_eq!(retained_retired.context, None);
        let max = limits();
        assert_eq!(reserve(Reservations::default(), max, max), Ok(max));
        assert_eq!(
            reserve(max, operation_charge(), max),
            Err(CustodyCause::Allowance)
        );
        assert_eq!(
            release(Reservations::default(), operation_charge()),
            Err(CustodyCause::InvalidStoredState)
        );
        let mut overflow = max;
        overflow.public_bytes = u64::MAX;
        assert_eq!(
            reserve(
                overflow,
                Reservations {
                    public_bytes: 1,
                    ..Reservations::default()
                },
                overflow
            ),
            Err(CustodyCause::Allowance)
        );
    }

    /// ´test:unit:custody-stop-cases´
    #[test]
    fn custody_stop_cases() {
        let initial = StopState {
            explicit: true,
            cursor: 0,
            outstanding: false,
            unconfirmed: false,
            closed: false,
            account: Reservations::default(),
        };
        assert!(stop(initial, 0, None, false, None).0.closed);
        for (phase, expected) in [
            (CustodyPhase::Candidate, Next::Work(WorkKind::Cleanup)),
            (CustodyPhase::Creating, Next::Work(WorkKind::Cleanup)),
            (CustodyPhase::CreationUnknown, Next::Work(WorkKind::Cleanup)),
            (CustodyPhase::StoredNotLive, Next::Wait),
            (CustodyPhase::Live, Next::Work(WorkKind::Cleanup)),
            (CustodyPhase::Retiring, Next::Work(WorkKind::Cleanup)),
            (CustodyPhase::RetirementHeld, Next::Work(WorkKind::Cleanup)),
            (CustodyPhase::Retired, Next::Wait),
            (CustodyPhase::Burned, Next::Wait),
        ] {
            let (state, _, next) = stop(initial, 0, Some(entry(phase)), false, None);
            assert!(state.closed);
            assert_eq!(next, expected);
        }
        for phase in [CustodyPhase::Creating, CustodyPhase::Retiring] {
            let (waiting, retained, next) = stop(initial, 0, Some(entry(phase)), true, None);
            assert_eq!(next, Next::Wait);
            assert_eq!(waiting.cursor, 0);
            let (_, _, resumed) = stop(waiting, 0, retained, false, None);
            assert_eq!(resumed, Next::Work(WorkKind::Cleanup));
        }
        let (unconfirmed, _, _) = stop(
            initial,
            0,
            Some(entry(CustodyPhase::Live)),
            false,
            Some(Cleanup::OwnershipRefused),
        );
        assert_eq!(
            stop_finished(unconfirmed),
            Some(Next::Complete(CustodyAnswer::CompletionUnconfirmed(
                CustodyCause::Protection
            )))
        );
        let (after_later, _, _) = stop(
            unconfirmed,
            1,
            Some(entry(CustodyPhase::Live)),
            false,
            Some(Cleanup::Erased {
                unlocked: true,
                unmapped: true,
            }),
        );
        assert!(after_later.unconfirmed);
        assert_eq!(after_later.cursor, 2);
        assert_eq!(
            stop_finished(after_later),
            Some(Next::Complete(CustodyAnswer::CompletionUnconfirmed(
                CustodyCause::Protection
            )))
        );
        let (confirmed, _, _) = stop(
            initial,
            0,
            Some(entry(CustodyPhase::Live)),
            false,
            Some(Cleanup::Erased {
                unlocked: true,
                unmapped: true,
            }),
        );
        assert_eq!(
            stop_finished(confirmed),
            Some(Next::Complete(CustodyAnswer::Stopped))
        );
        assert_eq!(
            stop_finished(StopState {
                explicit: false,
                ..confirmed
            }),
            None
        );
    }

    struct FakeRow<'a> {
        marker: &'a mut u8,
        _local: Rc<()>,
    }
    struct FakeSink<'a> {
        marker: &'a mut u8,
        _local: Rc<()>,
    }
    #[derive(Copy, Clone)]
    struct Selection(u8);
    struct Authorization;
    struct FakeStore(PhantomData<Rc<()>>);

    impl<'a> KeyStore<FakeRow<'a>, FakeSink<'a>, Selection> for FakeStore {
        type RetirementAuthorization = Authorization;
        fn insert(
            &mut self,
            _: &Descriptor,
            selection: &Selection,
            _: RestAllowance,
            row: &mut FakeRow<'a>,
        ) -> RestReport<CreateAnswer> {
            *row.marker = selection.0;
            RestReport::new(CreateAnswer::Committed, None)
        }
        fn for_each(
            &mut self,
            _: DescriptorType,
            _: RestAllowance,
            _: DescriptorRows<'_, '_>,
        ) -> EnumerationAnswer {
            EnumerationAnswer::Complete
        }
        fn load(
            &mut self,
            _: &Descriptor,
            _: RestAllowance,
            sink: &mut FakeSink<'a>,
        ) -> RestReport<RestoreAnswer> {
            *sink.marker = 9;
            RestReport::new(RestoreAnswer::SelectedPair, None)
        }
        fn resolve(
            &mut self,
            _: &Descriptor,
            selection: &Selection,
            _: RestAllowance,
            sink: &mut FakeSink<'a>,
        ) -> RestReport<ResolveCreationAnswer> {
            *sink.marker = selection.0;
            RestReport::new(ResolveCreationAnswer::SelectedPair, None)
        }
        fn retire(
            &mut self,
            _: &Descriptor,
            _: &Authorization,
            _: RestAllowance,
        ) -> RestReport<RetireAnswer> {
            RestReport::new(RetireAnswer::NotSubmitted, None)
        }
        fn resolve_retirement(
            &mut self,
            _: &Descriptor,
            _: RestAllowance,
        ) -> RestReport<ResolveRetirementAnswer> {
            RestReport::new(ResolveRetirementAnswer::Unresolved, None)
        }
    }

    fn require_store<T>()
    where
        for<'loan> T: KeyStore<
                FakeRow<'loan>,
                FakeSink<'loan>,
                Selection,
                RetirementAuthorization = Authorization,
            >,
    {
    }

    /// ´test:unit:custody-store-contract´
    #[test]
    fn custody_store_contract() {
        require_store::<FakeStore>();
        let mut store = FakeStore(PhantomData);
        let mut marker = 0;
        let mut row = FakeRow {
            marker: &mut marker,
            _local: Rc::new(()),
        };
        let allowance = RestAllowance::new(1, 66);
        let created_report = store.insert(&d(), &Selection(7), allowance, &mut row);
        assert_eq!(marker, 7);
        let spec = GenerationSpec::new(
            DescriptorType::SingleKeyV1,
            KeyType::FullV1,
            Program::EcdsaV1,
        )
        .unwrap();
        let creating = state(
            CustodyOperation::Generate(spec),
            WorkKind::Insert,
            CustodyPhase::Creating,
        );
        assert_eq!(
            created(creating, reply(Validation::Pending), created_report).next,
            Next::Wait
        );
        assert_eq!(
            created(creating, reply(Validation::Valid), created_report).next,
            Next::Complete(CustodyAnswer::Ready(d()))
        );
        let mut sink_marker = 0;
        let mut sink = FakeSink {
            marker: &mut sink_marker,
            _local: Rc::new(()),
        };
        let load = store.load(&d(), allowance, &mut sink);
        assert_eq!(*sink.marker, 9);
        assert_eq!(
            restored(
                state(
                    CustodyOperation::Restore(d()),
                    WorkKind::Load,
                    CustodyPhase::StoredNotLive
                ),
                reply(Validation::Valid),
                load
            )
            .next,
            Next::Complete(CustodyAnswer::Ready(d()))
        );
        let resolved = store.resolve(&d(), &Selection(7), allowance, &mut sink);
        assert_eq!(*sink.marker, 7);
        assert_eq!(
            creation_resolved(
                state(
                    CustodyOperation::ResolveCreation(d()),
                    WorkKind::ResolveCreation,
                    CustodyPhase::CreationUnknown
                ),
                reply(Validation::Pending),
                resolved
            )
            .next,
            Next::Wait
        );
        let retired_report = store.retire(&d(), &Authorization, allowance);
        assert_eq!(
            retired(
                state(
                    CustodyOperation::Retire(d()),
                    WorkKind::Retire,
                    CustodyPhase::Retiring
                ),
                reply(Validation::Valid),
                retired_report
            )
            .next,
            Next::Complete(CustodyAnswer::RetirementHeld(
                RetirementDisposition::NotSubmitted
            ))
        );
        let resolved_retirement = store.resolve_retirement(&d(), allowance);
        assert_eq!(
            retirement_resolved(
                state(
                    CustodyOperation::ResolveRetirement(d()),
                    WorkKind::ResolveRetirement,
                    CustodyPhase::Retiring
                ),
                reply(Validation::Valid),
                resolved_retirement
            )
            .next,
            Next::Complete(CustodyAnswer::Unresolved(d(), CustodyPhase::Retiring))
        );
    }

    fn xonly_descriptor() -> Descriptor {
        Descriptor::decode(b"single-key/v1", b"secp256k1-xonly/v1", &[1, 2], &[1; 32]).unwrap()
    }

    fn insert_work(descriptor: Descriptor) -> Transition {
        let spec = GenerationSpec::new(
            descriptor.descriptor_type(),
            descriptor.key_type(),
            descriptor.program(),
        )
        .unwrap();
        let started = begin(empty(), CustodyOperation::Generate(spec), admission());
        let result = acquired(
            started,
            Reply {
                reference: reference(),
                subject: descriptor,
                generation_spec: Some(spec),
                ending: Ending::Accounted,
                validation: Validation::Valid,
                destination: false,
            },
            Some(descriptor),
            false,
            true,
        );
        assert_eq!(result.next, Next::Work(WorkKind::Insert));
        result
    }

    fn load_work(descriptor: Descriptor) -> Transition {
        let started = begin(empty(), CustodyOperation::Restore(descriptor), admission());
        let result = restore_prepared(
            started,
            Reply {
                subject: descriptor,
                validation: Validation::Valid,
                destination: true,
                ..reply(Validation::Valid)
            },
        );
        assert_eq!(result.next, Next::Work(WorkKind::Load));
        result
    }

    // The existing reducer supplies both Load associations for construction-only restoration tests (´verif:wdguide:custody-native-restoration´).
    pub(crate) fn restoration_load_associations(
        descriptor: Descriptor,
    ) -> (Transition, RestRef, RestRef) {
        let matching = reference();
        let non_matching = RestRef {
            generation: matching.generation + 1,
            ..matching
        };
        (load_work(descriptor), matching, non_matching)
    }

    fn resolve_work(descriptor: Descriptor) -> Transition {
        let result = begin(
            empty(),
            CustodyOperation::ResolveCreation(descriptor),
            admission(),
        );
        assert_eq!(result.next, Next::Work(WorkKind::ResolveCreation));
        result
    }

    fn transfer_ready(future: impl std::future::Future<Output = TransferReport>) -> TransferReport {
        let mut future = std::pin::pin!(future);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        match future.as_mut().poll(&mut context) {
            std::task::Poll::Ready(report) => report,
            std::task::Poll::Pending => panic!("a std socket transfer must finish in this case"),
        }
    }

    fn confirmed(completion: Completion) {
        assert_eq!(
            completion,
            Completion::Erased {
                unlock: Release::Confirmed,
                unmap: Release::Confirmed,
            }
        );
    }

    fn run_carrier_case(case: &str, budget: usize) {
        let protection = KeyProtection::verify(budget).unwrap();
        let descriptor = if case == "xonly-tcp" {
            xonly_descriptor()
        } else {
            d()
        };
        match case {
            "full-unix" | "xonly-tcp" => {
                let source_state = insert_work(descriptor);
                let destination_state = load_work(descriptor);
                if case == "full-unix" {
                    let mut source = FullScalar::generate(&protection).unwrap_or_else(|failure| {
                        panic!("source acquisition: {:?}", failure.cause())
                    });
                    let mut destination = FullScalar::restoration_destination(&protection)
                        .unwrap_or_else(|failure| {
                            panic!("destination acquisition: {:?}", failure.cause())
                        });
                    let (mut local, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
                    {
                        let mut row = SealedRow::new(
                            &source_state,
                            reference(),
                            descriptor,
                            ScalarOwnerRef::Full(&mut source),
                        )
                        .unwrap();
                        let mut sink = ProtectedSink::new(
                            &destination_state,
                            reference(),
                            descriptor,
                            ScalarOwnerRef::Full(&mut destination),
                        )
                        .unwrap();
                        let out =
                            transfer_ready(row.write_to(&mut StdUnixWriteHalf::new(&mut local)));
                        assert_eq!(out.outcome(), TransferOutcome::Complete);
                        assert_eq!(out.accepted(), 32);
                        let incoming =
                            transfer_ready(sink.read_from(&mut StdUnixReadHalf::new(&mut peer)));
                        assert_eq!(incoming.outcome(), TransferOutcome::Complete);
                        assert_eq!(incoming.accepted(), 32);
                        assert_eq!(
                            transfer_ready(row.write_to(&mut StdUnixWriteHalf::new(&mut local)))
                                .outcome(),
                            TransferOutcome::ProtocolMismatch
                        );
                    }
                    confirmed(source.complete());
                    confirmed(destination.complete());
                } else {
                    let mut source = XOnlyScalar::generate(&protection).unwrap_or_else(|failure| {
                        panic!("source acquisition: {:?}", failure.cause())
                    });
                    let mut destination = XOnlyScalar::restoration_destination(&protection)
                        .unwrap_or_else(|failure| {
                            panic!("destination acquisition: {:?}", failure.cause())
                        });
                    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let mut local =
                        std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                    let (mut peer, _) = listener.accept().unwrap();
                    {
                        let mut row = SealedRow::new(
                            &source_state,
                            reference(),
                            descriptor,
                            ScalarOwnerRef::XOnly(&mut source),
                        )
                        .unwrap();
                        let mut sink = ProtectedSink::new(
                            &destination_state,
                            reference(),
                            descriptor,
                            ScalarOwnerRef::XOnly(&mut destination),
                        )
                        .unwrap();
                        let out =
                            transfer_ready(row.write_to(&mut StdTcpWriteHalf::new(&mut local)));
                        assert_eq!(out.outcome(), TransferOutcome::Complete);
                        assert_eq!(out.accepted(), 32);
                        let incoming =
                            transfer_ready(sink.read_from(&mut StdTcpReadHalf::new(&mut peer)));
                        assert_eq!(incoming.outcome(), TransferOutcome::Complete);
                        assert_eq!(incoming.accepted(), 32);
                    }
                    confirmed(source.complete());
                    confirmed(destination.complete());
                }
            }
            "resolve" => {
                let mut source = FullScalar::generate(&protection)
                    .unwrap_or_else(|failure| panic!("source acquisition: {:?}", failure.cause()));
                let mut destination = FullScalar::restoration_destination(&protection)
                    .unwrap_or_else(|failure| {
                        panic!("destination acquisition: {:?}", failure.cause())
                    });
                let (mut local, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
                {
                    let mut row = SealedRow::new(
                        &insert_work(descriptor),
                        reference(),
                        descriptor,
                        ScalarOwnerRef::Full(&mut source),
                    )
                    .unwrap();
                    let mut sink = ProtectedSink::new(
                        &resolve_work(descriptor),
                        reference(),
                        descriptor,
                        ScalarOwnerRef::Full(&mut destination),
                    )
                    .unwrap();
                    let out = transfer_ready(row.write_to(&mut StdUnixWriteHalf::new(&mut local)));
                    assert_eq!(out.outcome(), TransferOutcome::Complete);
                    let incoming =
                        transfer_ready(sink.read_from(&mut StdUnixReadHalf::new(&mut peer)));
                    assert_eq!(incoming.outcome(), TransferOutcome::Complete);
                    assert_eq!(incoming.accepted(), 32);
                }
                confirmed(source.complete());
                confirmed(destination.complete());
            }
            "partial" => {
                use std::io::Write;
                let mut destination = FullScalar::restoration_destination(&protection)
                    .unwrap_or_else(|failure| {
                        panic!("destination acquisition: {:?}", failure.cause())
                    });
                let (mut local, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
                peer.write_all(&[7; 7]).unwrap();
                peer.shutdown(std::net::Shutdown::Write).unwrap();
                {
                    let mut sink = ProtectedSink::new(
                        &load_work(descriptor),
                        reference(),
                        descriptor,
                        ScalarOwnerRef::Full(&mut destination),
                    )
                    .unwrap();
                    let report =
                        transfer_ready(sink.read_from(&mut StdUnixReadHalf::new(&mut local)));
                    assert_eq!(report.outcome(), TransferOutcome::Incomplete);
                    assert_eq!(report.accepted(), 7);
                    let replay =
                        transfer_ready(sink.read_from(&mut StdUnixReadHalf::new(&mut local)));
                    assert_eq!(replay.outcome(), TransferOutcome::ProtocolMismatch);
                    assert_eq!(replay.accepted(), 7);
                }
                confirmed(destination.complete());
            }
            "unpolled" => {
                let mut source = FullScalar::generate(&protection)
                    .unwrap_or_else(|failure| panic!("source acquisition: {:?}", failure.cause()));
                let (mut local, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
                {
                    let mut row = SealedRow::new(
                        &insert_work(descriptor),
                        reference(),
                        descriptor,
                        ScalarOwnerRef::Full(&mut source),
                    )
                    .unwrap();
                    drop(row.write_to(&mut StdUnixWriteHalf::new(&mut local)));
                    let replay =
                        transfer_ready(row.write_to(&mut StdUnixWriteHalf::new(&mut local)));
                    assert_eq!(replay.outcome(), TransferOutcome::ProtocolMismatch);
                    assert_eq!(replay.accepted(), 0);
                }
                confirmed(source.complete());
            }
            "association" => {
                let insert = insert_work(descriptor);
                let load = load_work(descriptor);
                let mut source = FullScalar::generate(&protection)
                    .unwrap_or_else(|failure| panic!("source acquisition: {:?}", failure.cause()));
                let mut destination = FullScalar::restoration_destination(&protection)
                    .unwrap_or_else(|failure| {
                        panic!("destination acquisition: {:?}", failure.cause())
                    });
                assert!(
                    SealedRow::new(
                        &load,
                        reference(),
                        descriptor,
                        ScalarOwnerRef::Full(&mut source)
                    )
                    .is_none()
                );
                assert!(
                    ProtectedSink::new(
                        &insert,
                        reference(),
                        descriptor,
                        ScalarOwnerRef::Full(&mut destination)
                    )
                    .is_none()
                );
                assert!(
                    SealedRow::new(
                        &insert,
                        reference(),
                        d2(),
                        ScalarOwnerRef::Full(&mut source)
                    )
                    .is_none()
                );
                assert!(
                    ProtectedSink::new(
                        &load,
                        reference(),
                        d2(),
                        ScalarOwnerRef::Full(&mut destination)
                    )
                    .is_none()
                );
                assert!(
                    SealedRow::new(
                        &insert,
                        RestRef {
                            slot: 1,
                            generation: 1
                        },
                        descriptor,
                        ScalarOwnerRef::Full(&mut source)
                    )
                    .is_none()
                );
                assert!(
                    ProtectedSink::new(
                        &load,
                        reference(),
                        descriptor,
                        ScalarOwnerRef::Full(&mut source)
                    )
                    .is_none()
                );
                assert!(
                    SealedRow::new(
                        &insert,
                        reference(),
                        descriptor,
                        ScalarOwnerRef::Full(&mut destination)
                    )
                    .is_none()
                );
                let mut xonly = XOnlyScalar::generate(&protection).err();
                assert!(xonly.is_some());
                let failure = xonly.take().unwrap();
                assert_eq!(failure.cause(), wallet_secret_memory::Error::Budget);
                assert_eq!(failure.complete(), Completion::NoResources);
                confirmed(source.complete());
                confirmed(destination.complete());
                let mut xonly = XOnlyScalar::generate(&protection)
                    .unwrap_or_else(|failure| panic!("x-only acquisition: {:?}", failure.cause()));
                assert!(
                    SealedRow::new(
                        &insert,
                        reference(),
                        descriptor,
                        ScalarOwnerRef::XOnly(&mut xonly)
                    )
                    .is_none()
                );
                confirmed(xonly.complete());
            }
            other => panic!("unknown carrier case: {other}"),
        }
    }

    /// Real protected owners and the existing reducers supply carrier associations.
    /// (´verif:wdguide:custody-carrier-construction´)
    /// ´test:unit:custody-carrier-cases´
    #[test]
    fn custody_carrier_cases() {
        const CASES: &[&str] = &[
            "full-unix",
            "xonly-tcp",
            "resolve",
            "partial",
            "unpolled",
            "association",
        ];
        if let Ok(case) = std::env::var("CUSTODY_CARRIER_CASE") {
            OperationsProtection::for_credential().unwrap();
            let budget: usize = std::env::var("CUSTODY_CARRIER_BUDGET")
                .unwrap()
                .parse()
                .unwrap();
            let marker = format!("custody carrier case finished: {case}");
            std::thread::spawn(move || run_carrier_case(&case, budget))
                .join()
                .unwrap();
            println!("{marker}");
            return;
        }
        let output = std::process::Command::new("python3")
            .args(["-c", "import os; print(os.sysconf('SC_PAGESIZE'))"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let page: usize = String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let budget = page.checked_mul(2).unwrap();
        for case in CASES {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "transitions::tests::custody_carrier_cases",
                    "--nocapture",
                ])
                .env("CUSTODY_CARRIER_CASE", case)
                .env("CUSTODY_CARRIER_BUDGET", budget.to_string())
                .output()
                .unwrap();
            assert!(output.status.success(), "{case}: {output:?}");
            let marker = format!("custody carrier case finished: {case}");
            assert!(
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .any(|line| line == marker),
                "custody carrier case {case} missing marker: {output:?}"
            );
        }
    }
}
