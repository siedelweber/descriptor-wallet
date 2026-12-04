use crate::{IngressRefusal, RetirementControl};
use crate::{coordinator::Accounts, guard::on_wallet_thread, permit::AdmissionRecord};
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

const OPEN: u8 = 0;
const RETIREMENT_REQUESTED: u8 = 1;
const DELIVERING: u8 = 2;
const FINISHED: u8 = 3;

pub struct Rejected<E> {
    reason: IngressRefusal,
    envelope: E,
}

impl<E> Rejected<E> {
    pub(crate) fn new(reason: IngressRefusal, envelope: E) -> Self {
        Self { reason, envelope }
    }
    pub fn reason(&self) -> IngressRefusal {
        self.reason
    }
    pub fn into_parts(self) -> (IngressRefusal, E) {
        (self.reason, self.envelope)
    }
}

pub(crate) struct RequestControl {
    state: AtomicU8,
    record: Arc<AdmissionRecord>,
    accounts: Arc<Accounts>,
    charge: u64,
}

impl RequestControl {
    pub(crate) fn new(record: Arc<AdmissionRecord>, accounts: Arc<Accounts>, charge: u64) -> Self {
        Self {
            state: AtomicU8::new(OPEN),
            record,
            accounts,
            charge,
        }
    }
    pub(crate) fn retirement_requested(&self) -> bool {
        self.state.load(Ordering::Acquire) == RETIREMENT_REQUESTED
    }
    pub(crate) fn select_delivery(&self) -> Option<bool> {
        loop {
            let current = self.state.load(Ordering::Acquire);
            if current == DELIVERING || current == FINISHED {
                return None;
            }
            if self
                .state
                .compare_exchange(current, DELIVERING, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(current == RETIREMENT_REQUESTED);
            }
        }
    }
    pub(crate) fn finish(&self) {
        self.state.store(FINISHED, Ordering::Release);
    }
    pub(crate) fn request_retirement(&self) -> RetirementControl {
        if on_wallet_thread() {
            return RetirementControl::Reentry;
        }
        loop {
            match self.state.load(Ordering::Acquire) {
                FINISHED | DELIVERING => return RetirementControl::TooLateToRequestRetirement,
                RETIREMENT_REQUESTED => return RetirementControl::AlreadyRequested,
                OPEN => {
                    if self
                        .state
                        .compare_exchange(
                            OPEN,
                            RETIREMENT_REQUESTED,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        self.record.close();
                        return RetirementControl::Requested;
                    }
                }
                _ => return RetirementControl::TooLateToRequestRetirement,
            }
        }
    }
    pub(crate) fn fault_retirement(&self) {
        if self
            .state
            .compare_exchange(
                OPEN,
                RETIREMENT_REQUESTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.record.close();
        }
    }
}

impl Drop for RequestControl {
    fn drop(&mut self) {
        Accounts::release_u64(&self.accounts.public_bytes, self.charge);
    }
}

pub struct RetireHandle {
    control: Arc<RequestControl>,
}

impl Clone for RetireHandle {
    fn clone(&self) -> Self {
        Self {
            control: Arc::clone(&self.control),
        }
    }
}

impl RetireHandle {
    pub(crate) fn new(control: Arc<RequestControl>) -> Self {
        Self { control }
    }
    pub fn request_retirement(&self) -> RetirementControl {
        self.control.request_retirement()
    }
}
