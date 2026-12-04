use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use wallet_descriptor_types::Descriptor;

use crate::{AdmissionRefusal, IngressRefusal, coordinator::Accounts};

const CLOSED: u64 = 1;
const OUTSTANDING: u64 = 2;
// The record word's two low bits are flags; the generation has the other 62 (´spec:wdguide:signing-queue´).
pub(crate) const MAX_GENERATION: u64 = u64::MAX >> 2;

pub(crate) struct AdmissionRecord {
    descriptor: Descriptor,
    owner: u64,
    word: AtomicU64,
    accounts: Arc<Accounts>,
    charge: u64,
}

impl AdmissionRecord {
    pub(crate) fn new(
        descriptor: Descriptor,
        owner: u64,
        generation: u64,
        accounts: Arc<Accounts>,
        charge: u64,
    ) -> Self {
        Self {
            descriptor,
            owner,
            word: AtomicU64::new(generation << 2),
            accounts,
            charge,
        }
    }

    pub(crate) fn descriptor(&self) -> Descriptor {
        self.descriptor
    }
    pub(crate) fn generation(&self) -> u64 {
        self.word.load(Ordering::Acquire) >> 2
    }
    pub(crate) fn closed(&self) -> bool {
        self.word.load(Ordering::Acquire) & CLOSED != 0
    }
    pub(crate) fn outstanding(&self) -> bool {
        self.word.load(Ordering::Acquire) & OUTSTANDING != 0
    }

    pub(crate) fn claim(&self, permit: &SigningPermit) -> Result<(), IngressRefusal> {
        let current = self.word.load(Ordering::Acquire);
        if permit.owner != self.owner
            || permit.descriptor != self.descriptor
            || permit.generation != current >> 2
            || current & CLOSED != 0
        {
            return Err(IngressRefusal::InvalidPermit);
        }
        if current & OUTSTANDING != 0 {
            return Err(IngressRefusal::Busy);
        }
        self.word
            .compare_exchange(
                current,
                current | OUTSTANDING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| ())
            .map_err(|actual| {
                if actual & OUTSTANDING != 0 {
                    IngressRefusal::Busy
                } else {
                    IngressRefusal::InvalidPermit
                }
            })
    }

    pub(crate) fn release(&self) {
        let _ = self
            .word
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current & !OUTSTANDING)
            });
    }

    pub(crate) fn close(&self) {
        self.word.fetch_or(CLOSED, Ordering::AcqRel);
    }

    pub(crate) fn close_and_release(&self) {
        let _ = self
            .word
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some((current | CLOSED) & !OUTSTANDING)
            });
    }

    pub(crate) fn reopen(&self) -> Result<u64, AdmissionRefusal> {
        let current = self.word.load(Ordering::Acquire);
        if current & CLOSED == 0 {
            return Ok(current >> 2);
        }
        if current & OUTSTANDING != 0 {
            return Err(AdmissionRefusal::Held);
        }
        let generation = (current >> 2)
            .checked_add(1)
            .filter(|next| *next <= MAX_GENERATION)
            .ok_or(AdmissionRefusal::CounterExhausted)?;
        self.word
            .compare_exchange(
                current,
                generation << 2,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| generation)
            .map_err(|_| AdmissionRefusal::Busy)
    }
}

impl Drop for AdmissionRecord {
    fn drop(&mut self) {
        Accounts::release_u64(&self.accounts.public_bytes, self.charge);
    }
}

pub struct SigningPermit {
    owner: u64,
    descriptor: Descriptor,
    generation: u64,
    record: Arc<AdmissionRecord>,
}

impl Clone for SigningPermit {
    fn clone(&self) -> Self {
        Self {
            owner: self.owner,
            descriptor: self.descriptor,
            generation: self.generation,
            record: Arc::clone(&self.record),
        }
    }
}

impl SigningPermit {
    pub(crate) fn new(record: Arc<AdmissionRecord>) -> Self {
        Self {
            owner: record.owner,
            descriptor: record.descriptor,
            generation: record.generation(),
            record,
        }
    }
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
    pub(crate) fn record(&self) -> &Arc<AdmissionRecord> {
        &self.record
    }
    pub(crate) fn identifies(&self, owner: u64, descriptor: Descriptor) -> bool {
        self.owner == owner
            && self.descriptor == descriptor
            && self.record.owner == owner
            && self.record.descriptor == descriptor
            && self.generation == self.record.generation()
    }
    pub(crate) fn valid(&self, owner: u64, descriptor: Descriptor) -> bool {
        self.identifies(owner, descriptor) && !self.record.closed()
    }
}
