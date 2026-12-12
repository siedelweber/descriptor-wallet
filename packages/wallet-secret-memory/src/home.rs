use rustix::mm::{Advice, MapFlags, ProtFlags};
use rustix::process::{DumpableBehavior, Resource, Rlimit};
use std::ffi::c_void;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use zeroize::Zeroize;

static BUDGET: OnceLock<usize> = OnceLock::new();
static PAGE_SIZE: OnceLock<Result<usize, Error>> = OnceLock::new();
static RESERVED: AtomicUsize = AtomicUsize::new(0);

pub mod credential;
mod delivery;

/// Content-free failure classes; operating-system details never contain a key.
/// (´def:wdguide:memory-owner´)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Platform,
    Protection,
    Budget,
    Mapping,
    Advice,
    Lock,
    Entropy,
    Size,
    Process,
}

// A held namespace descriptor prevents namespace inode reuse while an owner exists.
struct ProcessIdentity {
    pid: u32,
    namespace: Arc<std::fs::File>,
    task: Arc<std::fs::File>,
}

impl ProcessIdentity {
    fn acquire() -> Result<Self, Error> {
        Ok(Self {
            pid: std::process::id(),
            namespace: Arc::new(
                std::fs::File::open("/proc/self/ns/pid").map_err(|_| Error::Process)?,
            ),
            task: Arc::new(std::fs::File::open("/proc/self").map_err(|_| Error::Process)?),
        })
    }

    fn share(&self) -> Self {
        Self {
            pid: self.pid,
            namespace: Arc::clone(&self.namespace),
            task: Arc::clone(&self.task),
        }
    }

    fn is_current(&self) -> bool {
        #[cfg(test)]
        tests::IDENTITY_CHECKS.fetch_add(1, Ordering::SeqCst);
        if self.pid != std::process::id() {
            return false;
        }
        let Ok(held) = self.namespace.metadata() else {
            return false;
        };
        let Ok(current) = std::fs::metadata("/proc/self/ns/pid") else {
            return false;
        };
        if (held.dev(), held.ino()) != (current.dev(), current.ino()) {
            return false;
        }
        // Resolve through the retained proc directory, not a reusable PID path.
        // A fresh lookup cannot reuse a buffered proc read after the task exits.
        std::fs::metadata(format!("/proc/self/fd/{}/stat", self.task.as_raw_fd())).is_ok()
    }
}

/// Process-start protection and the declared total mapping budget.
/// (´def:wdguide:memory-owner´)
pub(crate) struct Protection {
    page: usize,
    budget: usize,
    process: ProcessIdentity,
}

impl std::fmt::Debug for Protection {
    /// Justified: This bootstrap carrier emits only a constant without process or budget details.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Protection")
    }
}

/// The closed operations credential protection surface.
/// (´sig:wdguide:memory-protection´)
pub struct OperationsProtection(Protection);

impl std::fmt::Debug for OperationsProtection {
    /// Justified: The operations carrier reports only its type.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OperationsProtection")
    }
}

impl OperationsProtection {
    /// Establish the credential process's exact two-page budget.
    /// # Errors
    /// Refuses any failed process-protection or budget check.
    #[tracing::instrument(
        name = "spec:wdguide:memory-observation",
        fields(
            execution_owner = "DESCRIPTORWALLET",
            claim_owner = "DESCRIPTORWALLET",
            claim_label = "spec:wdguide:memory-observation",
            source_item = "home::OperationsProtection::for_credential"
        ),
        ret
    )]
    pub fn for_credential() -> Result<Self, Error> {
        Protection::for_credential().map(Self)
    }

    /// Construct the existing independently generated password/verifier pair.
    /// # Errors
    /// Refuses failed acquisition, derivation or pairing.
    #[tracing::instrument(
        name = "spec:wdguide:memory-observation",
        fields(
            execution_owner = "DESCRIPTORWALLET",
            claim_owner = "DESCRIPTORWALLET",
            claim_label = "spec:wdguide:memory-observation",
            source_item = "home::OperationsProtection::credential"
        ),
        ret
    )]
    pub fn credential(&self) -> Result<OperationsCredential, CredentialError> {
        self.0.credential()
    }
}

#[cfg(test)]
/// A borrowed import buffer with constant diagnostics and erasure on drop.
/// The caller's earlier copies remain its responsibility.
/// (´def:wdguide:memory-owner´)
struct Staging<'a>(&'a mut [u8]);

#[cfg(test)]
impl<'a> Staging<'a> {
    /// Justified: Bootstrap borrows caller staging without copying or observing its bytes, before the labelled import operation.
    fn acquire(bytes: &'a mut [u8]) -> Self {
        Self(bytes)
    }
}
#[cfg(test)]
impl std::fmt::Debug for Staging<'_> {
    /// Justified: Import staging diagnostics emit one constant without reading its bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Staging([REDACTED])")
    }
}
#[cfg(test)]
impl Drop for Staging<'_> {
    /// Justified: Borrowed staging destruction erases the caller buffer without observation.
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Protection {
    /// Verify the process-start protection and its already established budget.
    /// (´spec:wdguide:memory-key-protection´)
    pub(crate) fn verify_wallet(budget: usize) -> Result<Self, Error> {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Err(Error::Platform);
        }
        if BUDGET.get().copied() != Some(budget) {
            return Err(Error::Budget);
        }
        verify_process()?;
        let page = (*PAGE_SIZE.get_or_init(page_size))?;
        Ok(Self {
            page,
            budget,
            process: ProcessIdentity::acquire()?,
        })
    }

    /// Retain the mapped home on every refusal after map succeeds.
    /// (´dec:wdguide:memory-key-map-caller-admission´)
    /// (´dec:wdguide:memory-key-advice-caller-admission´)
    /// (´dec:wdguide:memory-key-lock-caller-admission´)
    pub(crate) fn acquire_wallet(&self, role: WalletRole<'_>) -> Result<Home, WalletFailure> {
        if !self.process.is_current() {
            return Err(WalletFailure::new(Error::Process, None));
        }
        verify_process().map_err(|cause| WalletFailure::new(cause, None))?;
        let len = match role {
            WalletRole::Scalar => crate::wallet_key::page_charge(
                crate::wallet_key::agreement_role_extent(),
                self.page,
            ),
            WalletRole::AgreementResult => crate::wallet_key::page_charge(
                crate::wallet_key::agreement_role_extent(),
                self.page,
            ),
            WalletRole::Workspace(layout) => layout.charge(self.page),
        }
        .map_err(|cause| WalletFailure::new(cause, None))?;
        if len > self.budget || len > isize::MAX as usize {
            return Err(WalletFailure::new(Error::Budget, None));
        }
        RESERVED
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                n.checked_add(len).filter(|v| *v <= self.budget)
            })
            .map_err(|_| WalletFailure::new(Error::Budget, None))?;
        let mut home = match Home::map(len, self.process.share()) {
            Ok(home) => home,
            Err(cause) => {
                RESERVED.fetch_sub(len, Ordering::SeqCst);
                return Err(WalletFailure::new(cause, None));
            }
        };
        if home.pointer.is_null() {
            return Err(WalletFailure::new(Error::Mapping, Some(home)));
        }
        if let Err(cause) = home.protect() {
            return Err(WalletFailure::new(cause, Some(home)));
        }
        if let Err(cause) = home.lock() {
            return Err(WalletFailure::new(cause, Some(home)));
        }
        Ok(home)
    }

    /// Establish exactly the two locked pages of the credential process.
    /// (´alg:wdguide:memory-establish´)
    /// # Errors
    /// Refuses an unavailable page size or any process-protection refusal.
    fn for_credential() -> Result<Self, Error> {
        let page = (*PAGE_SIZE.get_or_init(page_size))?;
        Self::establish(page.checked_mul(2).ok_or(Error::Budget)?)
    }

    /// Clear dumpability and the core limit, verify both, then admit one budget.
    /// Call at process start before accepting secret material or spawning workers.
    /// (´def:wdguide:memory-owner´)
    /// # Errors
    /// Refuses unsupported platforms, inaccessible kernel state or a budget
    /// outside the current memlock limit. Process protections are not rolled back.
    #[tracing::instrument(
        name = "spec:wdguide:memory-observation",
        fields(
            execution_owner = "DESCRIPTORWALLET",
            claim_owner = "DESCRIPTORWALLET",
            claim_label = "spec:wdguide:memory-observation",
            source_item = "home::Protection::establish"
        ),
        ret
    )]
    fn establish(budget: usize) -> Result<Self, Error> {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Err(Error::Platform);
        }
        let page = (*PAGE_SIZE.get_or_init(page_size))?;
        if budget == 0 || !budget.is_multiple_of(page) || budget > isize::MAX as usize {
            return Err(Error::Budget);
        }
        let limit = rustix::process::getrlimit(Resource::Memlock);
        if limit
            .current
            .is_some_and(|v| u64::try_from(budget).map_or(true, |b| b > v))
        {
            return Err(Error::Budget);
        }
        rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable)
            .map_err(|_| Error::Protection)?;
        rustix::process::setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )
        .map_err(|_| Error::Protection)?;
        verify_process()?;
        if *BUDGET.get_or_init(|| budget) != budget {
            return Err(Error::Budget);
        }
        Ok(Self {
            page,
            budget,
            process: ProcessIdentity::acquire()?,
        })
    }

    /// Fill the new home directly from the OS; partial entropy failures erase it.
    /// (´def:wdguide:memory-owner´)
    /// # Errors
    /// Refuses failed protection, size, allocation, advice, locking or entropy.
    #[tracing::instrument(
        name = "spec:wdguide:memory-observation",
        fields(
            execution_owner = "DESCRIPTORWALLET",
            claim_owner = "DESCRIPTORWALLET",
            claim_label = "spec:wdguide:memory-observation",
            source_item = "home::Protection::generate"
        ),
        ret
    )]
    #[cfg(test)]
    fn generate(&self, size: usize) -> Result<Home, Error> {
        self.generate_with(size, |bytes| {
            getrandom::fill(bytes).map_err(|_| Error::Entropy)
        })
    }

    /// Copy from caller staging, erasing that staging on success and refusal.
    /// Copies retained by the caller before this borrow are outside this contract.
    /// (´def:wdguide:memory-owner´)
    /// # Errors
    /// Refuses failed protection, size, allocation, advice or locking.
    #[tracing::instrument(
        name = "spec:wdguide:memory-observation",
        fields(
            execution_owner = "DESCRIPTORWALLET",
            claim_owner = "DESCRIPTORWALLET",
            claim_label = "spec:wdguide:memory-observation",
            source_item = "home::Protection::import"
        ),
        ret
    )]
    #[cfg(test)]
    fn import(&self, staging: &mut Staging<'_>) -> Result<Home, Error> {
        let result = self.generate_with(staging.0.len(), |bytes| {
            bytes.copy_from_slice(staging.0);
            Ok(())
        });
        staging.0.zeroize();
        result
    }

    /// Justified: Acquisition inherits the public constructor boundary and never observes raw secret bytes.
    fn generate_with(
        &self,
        size: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Home, Error> {
        if !self.process.is_current() {
            return Err(Error::Process);
        }
        verify_process()?;
        if size == 0 {
            return Err(Error::Size);
        }
        let len = size.checked_add(self.page - 1).ok_or(Error::Size)? / self.page * self.page;
        if len > self.budget || len > isize::MAX as usize {
            return Err(Error::Budget);
        }
        RESERVED
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                n.checked_add(len).filter(|v| *v <= self.budget)
            })
            .map_err(|_| Error::Budget)?;
        let mut home = match Home::map(len, self.process.share()) {
            Ok(home) => home,
            Err(error) => {
                RESERVED.fetch_sub(len, Ordering::SeqCst);
                return Err(error);
            }
        };
        if home.pointer.is_null() {
            return Err(Error::Mapping);
        }
        home.protect()?;
        home.lock()?;
        fill(&mut home.checked_bytes()?[..size])?;
        Ok(home)
    }
}

/// Justified: Bootstrap checks only public kernel protection state and discards operating-system errors.
fn verify_process() -> Result<(), Error> {
    if rustix::process::dumpable_behavior().map_err(|_| Error::Protection)?
        != DumpableBehavior::NotDumpable
        || rustix::process::getrlimit(Resource::Core)
            != (Rlimit {
                current: Some(0),
                maximum: Some(0),
            })
    {
        return Err(Error::Protection);
    }
    Ok(())
}

/// Justified: Bootstrap decodes only the public platform page size and refuses unknown layouts.
fn page_size() -> Result<usize, Error> {
    // Linux x86_64 auxv consists of native-endian pairs of 64-bit words.
    let data = std::fs::read("/proc/self/auxv").map_err(|_| Error::Platform)?;
    for pair in data.as_chunks::<16>().0 {
        let key = u64::from_ne_bytes(pair[..8].try_into().map_err(|_| Error::Platform)?);
        if key == 6 {
            let size = usize::try_from(u64::from_ne_bytes(
                pair[8..].try_into().map_err(|_| Error::Platform)?,
            ))
            .map_err(|_| Error::Platform)?;
            if size.is_power_of_two() && isize::try_from(size).is_ok() {
                return Ok(size);
            }
        }
    }
    Err(Error::Platform)
}

/// A non-copying owner, with no public byte view or implicit cloning/formatting.
/// Only moves of this pointer-bearing handle are allowed; mapping bytes stay put.
/// (´def:wdguide:memory-owner´)
pub(crate) struct Home {
    pointer: *mut c_void,
    len: usize,
    process: ProcessIdentity,
    locked: bool,
    released: bool,
    completion: Option<Result<(), CompletionError>>,
}

impl std::fmt::Debug for Home {
    /// Justified: Secret-home diagnostics are constant regardless of secret contents or allocation address.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Home([REDACTED])")
    }
}

impl Home {
    pub(crate) fn workspace_mut(&mut self) -> Result<&mut [u8], Error> {
        self.checked_bytes()
    }

    pub(crate) fn scalar_mut(&mut self) -> Result<&mut [u8], Error> {
        self.checked_bytes()?.get_mut(..32).ok_or(Error::Size)
    }

    pub(crate) fn agreement_result_mut(&mut self) -> Result<&mut [u8; 32], Error> {
        self.checked_bytes()?
            .get_mut(..32)
            .ok_or(Error::Size)?
            .try_into()
            .map_err(|_| Error::Size)
    }

    pub(crate) fn scalar_region(&self, complete: bool) -> Result<&[u8], Error> {
        if !complete {
            return Err(Error::Size);
        }
        self.checked_readonly()?.get(..32).ok_or(Error::Size)
    }

    #[expect(unsafe_code, reason = "shared owned scalar mapping bytes")]
    fn checked_readonly(&self) -> Result<&[u8], Error> {
        if self.released {
            return Err(Error::Mapping);
        }
        let current = self.process.is_current();
        #[cfg(test)]
        let current = current && !tests::refuse_ownership();
        if !current {
            return Err(Error::Process);
        }
        if self.pointer.is_null() {
            return Err(Error::Mapping);
        }
        // SAFETY: This method checked that the mapping is unreleased, belongs to this process and has a non-null pointer, with no intervening fork or mapping invalidation. The original readable anonymous allocation is initialized, has u8 alignment and a full length within one allocation and isize::MAX. The sole caller home::Home::scalar_region returns only the checked 32-byte scalar subrange and is called only by wallet_key::FullScalar::scalar_in, wallet_key::FullScalar::scalar_equal, wallet_key::XOnlyScalar::scalar_in, wallet_key::XOnlyScalar::scalar_equal and wallet_key::AgreementScalar::scalar_in for complete scalar fields; result, workspace and credential homes are excluded. The shared self borrow bounds the slice lifetime; those callers exclude mutation, native writes and release for that lifetime, while other shared reads may coexist.
        // (´cav:wdguide:memory-site-readonly´)
        let view = unsafe { std::slice::from_raw_parts(self.pointer.cast(), self.len) };
        Ok(view)
    }

    pub(crate) fn wallet_complete(self) -> crate::wallet_key::Completion {
        use crate::wallet_key::{Completion, Release};
        match self.complete() {
            Ok(()) => Completion::Erased {
                unlock: Release::Confirmed,
                unmap: Release::Confirmed,
            },
            Err(CompletionError::OwnershipRefused) => Completion::OwnershipRefused,
            Err(CompletionError::Cleanup {
                unlock_failed,
                unmap_failed,
            }) => Completion::Erased {
                unlock: if unlock_failed {
                    Release::Unconfirmed
                } else {
                    Release::Confirmed
                },
                unmap: if unmap_failed {
                    Release::Unconfirmed
                } else {
                    Release::Confirmed
                },
            },
        }
    }

    // Justified: Only this owner creates anonymous mappings under the inventoried exception.
    #[expect(unsafe_code, reason = "owned anonymous mapping")]
    fn map(len: usize, process: ProcessIdentity) -> Result<Self, Error> {
        // SAFETY: The nonzero bounded length requests a fresh private readable/writable anonymous mapping, with no fixed address or overlapping allocation. This owner alone releases it.
        // (´cav:wdguide:memory-site-map´)
        let pointer = unsafe {
            rustix::mm::mmap_anonymous(
                std::ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
        }
        .map_err(|_| Error::Mapping)?;
        Ok(Self {
            pointer,
            len,
            process,
            locked: false,
            released: false,
            completion: None,
        })
    }

    // Justified: Only the owned complete mapping receives fork and dump exclusion advice.
    #[expect(unsafe_code, reason = "owned mapping advice")]
    fn protect(&mut self) -> Result<(), Error> {
        #[cfg(test)]
        if tests::refuse_advice() {
            return Err(Error::Advice);
        }
        for advice in [Advice::LinuxDontDump, Advice::LinuxDontFork] {
            // SAFETY: This single owner holds the live page-aligned mapping with its original full length; no slice exists and neither advice changes the parent's readable/writable mapping.
            // (´cav:wdguide:memory-site-advice´)
            unsafe { rustix::mm::madvise(self.pointer, self.len, advice) }
                .map_err(|_| Error::Advice)?;
        }
        Ok(())
    }

    // Justified: Lock only this allocation and refuse locking failure before writing secret material.
    #[expect(unsafe_code, reason = "owned mapping lock")]
    fn lock(&mut self) -> Result<(), Error> {
        // SAFETY: This single owner holds the live page-aligned mapping with its original full length; it has not been unmapped and no slice is active.
        // (´cav:wdguide:memory-site-lock´)
        unsafe { rustix::mm::mlock(self.pointer, self.len) }.map_err(|_| Error::Lock)?;
        self.locked = true;
        Ok(())
    }

    // Justified: Operations require a live allocation and establish process identity before borrowing private mapping bytes.
    fn checked_bytes(&mut self) -> Result<&mut [u8], Error> {
        if self.released {
            return Err(Error::Mapping);
        }
        let current = self.process.is_current();
        #[cfg(test)]
        let current = current && !tests::refuse_ownership();
        if !current {
            return Err(Error::Process);
        }
        if self.pointer.is_null() {
            return Err(Error::Mapping);
        }
        Ok(self.bytes())
    }

    // Justified: The sole private byte view lends the owned initialized mapping after the caller's identity check.
    #[expect(unsafe_code, reason = "exclusive owned mapping bytes")]
    fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: checked_bytes or Drop established this process as the owner and checked that the pointer is non-null before this private call, with no intervening fork or mapping invalidation. This owner's non-null live readable/writable anonymous mapping is zero-initialized. Its original length is within one allocation and isize::MAX. The exclusive self borrow bounds the slice lifetime and excludes other accesses; release requires that borrow to end.
        // (´cav:wdguide:memory-site-bytes´)
        unsafe { std::slice::from_raw_parts_mut(self.pointer.cast(), self.len) }
    }

    /// Justified: Destruction erases the whole private mapping without exporting or observing its contents.
    fn erase(&mut self) {
        self.bytes().zeroize();
    }

    // Justified: Unlock follows full-allocation erasure and the end of every byte borrow.
    #[expect(unsafe_code, reason = "owned mapping unlock")]
    fn unlock(&mut self) -> Result<(), rustix::io::Errno> {
        #[cfg(test)]
        if let Some(result) = tests::before_unlock() {
            return result;
        }
        // SAFETY: This single owner still holds the live page-aligned mapping and its original full length; all byte borrows have ended and the mapping has not been released.
        // (´cav:wdguide:memory-site-unlock´)
        unsafe { rustix::mm::munlock(self.pointer, self.len) }
    }

    // Justified: Release only the original owned mapping after erasure, with no surviving byte references.
    #[expect(unsafe_code, reason = "owned mapping release")]
    fn unmap(&mut self) -> Result<(), rustix::io::Errno> {
        #[cfg(test)]
        if let Some(result) = tests::before_unmap() {
            return result;
        }
        // SAFETY: This single owner releases its original page-aligned mapping and full length exactly once; no Rust reference survives and no later operation uses the pointer.
        // (´cav:wdguide:memory-site-unmap´)
        unsafe { rustix::mm::munmap(self.pointer, self.len) }
    }
}

pub(crate) struct WalletFailure {
    pub(crate) cause: Error,
    pub(crate) home: Option<Home>,
}

pub(crate) enum WalletRole<'a> {
    Scalar,
    AgreementResult,
    Workspace(&'a crate::wallet_key::NativeLayout),
}

/// Delegate only the checked construction agreement budget to private establishment.
/// (´dec:wdguide:agreement-construction-protection-admission´)
pub(crate) fn establish_agreement_construction(
    layout: &crate::wallet_key::NativeLayout,
) -> Result<(), Error> {
    let page = (*PAGE_SIZE.get_or_init(page_size))?;
    let budget = crate::wallet_key::agreement_construction_budget(layout, page)?;
    Protection::establish(budget).map(|_| ())
}

impl WalletFailure {
    pub(crate) fn new(cause: Error, home: Option<Home>) -> Self {
        Self { cause, home }
    }
}

#[cfg(test)]
pub(crate) fn establish_wallet_test(budget: usize) -> Result<(), Error> {
    Protection::establish(budget).map(|_| ())
}

#[cfg(test)]
pub(crate) fn wallet_fault_test(case: &str) {
    tests::set_fault(case);
}

#[cfg(test)]
pub(crate) fn wallet_reserved_test() -> usize {
    RESERVED.load(Ordering::SeqCst)
}

#[cfg(test)]
pub(crate) fn wallet_unmap_attempts_test() -> usize {
    tests::wallet_unmap_attempts()
}

impl Drop for Home {
    /// Justified: Destruction erases in place before unlock and release without observing secret data.
    fn drop(&mut self) {
        if self.completion.is_some() {
            #[cfg(test)]
            if !self.released && self.process.is_current() && !self.pointer.is_null() {
                tests::observe_retained(self.bytes());
            }
            return;
        }
        // DONTFORK removes the mapping in a child. An inherited handle must not touch it.
        if self.released || !self.process.is_current() {
            return;
        }
        if !self.pointer.is_null() {
            self.erase();
            #[cfg(test)]
            tests::observe_erased(self.bytes());
        }
        let _ = self.release();
    }
}

#[cfg(test)]
mod tests;

/// Content-free completion failure; both cleanup results remain distinguishable.
/// (´def:wdguide:memory-completion´)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompletionError {
    OwnershipRefused,
    Cleanup {
        unlock_failed: bool,
        unmap_failed: bool,
    },
}

impl std::fmt::Display for CompletionError {
    /// Justified: Completion diagnostics format only a fixed public failure class.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OwnershipRefused => "home ownership unconfirmed",
            Self::Cleanup { .. } => "home cleanup unconfirmed",
        })
    }
}

impl std::error::Error for CompletionError {}

impl Home {
    /// Consume the home and confirm erasure, unlock and release, without exporting bytes.
    /// A refused attempt is not retried by Drop; its unreleased mapping remains reserved.
    /// (´def:wdguide:memory-completion´)
    /// # Errors
    /// Returns ownership refusal before byte access, or both unconfirmed cleanup flags.
    #[tracing::instrument(
        name = "spec:wdguide:memory-observation",
        fields(
            execution_owner = "DESCRIPTORWALLET",
            claim_owner = "DESCRIPTORWALLET",
            claim_label = "spec:wdguide:memory-observation",
            source_item = "home::Home::complete"
        ),
        ret
    )]
    fn complete(mut self) -> Result<(), CompletionError> {
        #[cfg(test)]
        tests::CHECKED_COMPLETIONS.with(|count| count.set(count.get() + 1));
        self.finish()
    }

    // Justified: Cache the content-free result so consuming completion and fallback destruction never repeat an attempt.
    fn finish(&mut self) -> Result<(), CompletionError> {
        if let Some(result) = self.completion {
            return result;
        }
        let result = self.finish_once();
        self.completion = Some(result);
        result
    }

    // Justified: The checked slice establishes ownership once and erases the entire allocation without exporting it.
    fn finish_once(&mut self) -> Result<(), CompletionError> {
        let bytes = self
            .checked_bytes()
            .map_err(|_| CompletionError::OwnershipRefused)?;
        bytes.zeroize();
        #[cfg(test)]
        tests::observe_erased(bytes);
        self.release()
    }

    // Justified: Cleanup follows erasure; only successful unmapping releases the allocation reservation.
    fn release(&mut self) -> Result<(), CompletionError> {
        if self.released {
            return Ok(());
        }
        let unlock = self.locked && self.unlock().is_err();
        if !unlock {
            self.locked = false;
        }
        let unmap = self.unmap().is_err();
        if !unmap {
            self.released = true;
            self.locked = false;
            RESERVED.fetch_sub(self.len, Ordering::SeqCst);
            #[cfg(test)]
            tests::released();
        }
        if unlock || unmap {
            Err(CompletionError::Cleanup {
                unlock_failed: unlock,
                unmap_failed: unmap,
            })
        } else {
            Ok(())
        }
    }
}

const PASSWORD_LENGTH: usize = 64;
const WORKSPACE_LENGTH: usize = 414;

/// Content-free refusal of protected credential construction or completion.
/// (´alg:wdguide:memory-credential-build´)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialError {
    Home(Error),
    Derivation,
    Pairing,
    Completion,
}

impl std::fmt::Display for CredentialError {
    /// Justified: `CredentialError` diagnostics contain only constant failure classes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Home(_) => "credential home refused",
            Self::Derivation => "credential derivation refused",
            Self::Pairing => "credential pairing refused",
            Self::Completion => "credential completion unconfirmed",
        })
    }
}

impl std::error::Error for CredentialError {}

/// One role's password and matching verifier, retained only in two protected homes.
/// No byte accessor, output capability or implicit copy is admitted.
/// (´alg:wdguide:memory-credential-build´)
pub struct OperationsCredential {
    password: Home,
    verifier: Home,
}

impl std::fmt::Debug for OperationsCredential {
    /// Justified: The credential reports its role without reading either mapping.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OperationsCredential([REDACTED])")
    }
}

impl Protection {
    /// Construct one independent role password and its verifier in two locked pages.
    /// The protected consumer remains held for its temporary-inventory review.
    /// (´alg:wdguide:memory-credential-build´)
    /// # Errors
    /// Refuses insufficient budget, protection or entropy failure, derivation or pairing failure.
    fn credential(&self) -> Result<OperationsCredential, CredentialError> {
        self.credential_with(|bytes| getrandom::fill(bytes).map_err(|_| Error::Entropy))
    }

    // Justified: The private entropy seam fills only protected destinations; production selects the OS and tests supply public fixtures.
    fn credential_with(
        &self,
        mut entropy: impl FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Result<OperationsCredential, CredentialError> {
        if WORKSPACE_LENGTH > self.page
            || PASSWORD_LENGTH > self.page
            || self.budget / self.page < 2
        {
            return Err(CredentialError::Home(Error::Budget));
        }
        let password = self
            .generate_with(PASSWORD_LENGTH, |bytes| {
                entropy(&mut bytes[..32])?;
                for i in (0..32).rev() {
                    let mut value = bytes[i];
                    bytes[2 * i] = b"0123456789abcdef"[usize::from(value >> 4)];
                    bytes[2 * i + 1] = b"0123456789abcdef"[usize::from(value & 15)];
                    value.zeroize();
                }
                Ok(())
            })
            .map_err(CredentialError::Home)?;
        let verifier = self
            .generate_with(WORKSPACE_LENGTH, |bytes| entropy(&mut bytes[135..151]))
            .map_err(CredentialError::Home)?;
        let mut credential = OperationsCredential { password, verifier };
        credential.populate()?;
        #[cfg(test)]
        tests::corrupt_credential(&mut credential);
        credential.check_pair()?;
        Ok(credential)
    }
}

impl OperationsCredential {
    /// Erase and complete both homes, attempting both even when one refuses.
    /// (´alg:wdguide:memory-credential-build´)
    /// # Errors
    /// Reports unconfirmed completion if either home's checked completion refuses.
    #[tracing::instrument(
        name = "spec:wdguide:memory-observation",
        fields(
            execution_owner = "DESCRIPTORWALLET",
            claim_owner = "DESCRIPTORWALLET",
            claim_label = "spec:wdguide:memory-observation",
            source_item = "home::OperationsCredential::complete"
        ),
        ret
    )]
    pub fn complete(self) -> Result<(), CredentialError> {
        let password = self.password.complete();
        let verifier = self.verifier.complete();
        if password.is_err() || verifier.is_err() {
            Err(CredentialError::Completion)
        } else {
            Ok(())
        }
    }

    // Justified: Protected derivation copies only between disjoint regions of the owned locked workspace and clears all working regions before returning.
    fn populate(&mut self) -> Result<(), CredentialError> {
        let password = self
            .password
            .checked_bytes()
            .map_err(CredentialError::Home)?;
        let workspace = self
            .verifier
            .checked_bytes()
            .map_err(CredentialError::Home)?;
        let (actual, rest) = workspace[..WORKSPACE_LENGTH].split_at_mut(135);
        let (salt, work) = rest.split_at_mut(16);
        let (keys, expected) = work.split_at_mut(128);
        let result = derive_credential(&password[..PASSWORD_LENGTH], salt, keys, expected);
        if result.is_ok() {
            actual.copy_from_slice(expected);
        }
        work.zeroize();
        result
    }

    // Justified: Pairing returns only a verdict after recomputation inside the same locked workspace; no compared byte leaves either home.
    fn check_pair(&mut self) -> Result<(), CredentialError> {
        let password = self
            .password
            .checked_bytes()
            .map_err(CredentialError::Home)?;
        let workspace = self
            .verifier
            .checked_bytes()
            .map_err(CredentialError::Home)?;
        let (actual, rest) = workspace[..WORKSPACE_LENGTH].split_at_mut(135);
        let (salt, work) = rest.split_at_mut(16);
        let (keys, expected) = work.split_at_mut(128);
        let result = derive_credential(&password[..PASSWORD_LENGTH], salt, keys, expected)
            .and_then(|()| {
                let difference = actual
                    .iter()
                    .zip(expected.iter())
                    .fold(0_u8, |difference, (a, b)| difference | (a ^ b));
                if difference == 0 {
                    Ok(())
                } else {
                    Err(CredentialError::Pairing)
                }
            });
        work.zeroize();
        result
    }
}

// Justified: Each primitive borrow ends with its call and every destination is a disjoint region of the caller's locked workspace.
fn derive_credential(
    password: &[u8],
    salt: &[u8],
    keys: &mut [u8],
    verifier: &mut [u8],
) -> Result<(), CredentialError> {
    use wallet_credential_derivation::{Input, Output};
    let (salted, rest) = keys.split_at_mut(32);
    let (client, rest) = rest.split_at_mut(32);
    let (stored, server) = rest.split_at_mut(32);
    // (´cav:wdguide:memory-primitive-password´)
    wallet_credential_derivation::salted_password(
        Input(password),
        Input(salt),
        wallet_credential_derivation::MAX_ITERATIONS,
        Output(salted),
    )
    .map_err(|_| CredentialError::Derivation)?;
    // (´cav:wdguide:memory-primitive-client´)
    wallet_credential_derivation::mac(Input(salted), Input(b"Client Key"), Output(client))
        .map_err(|_| CredentialError::Derivation)?;
    // (´cav:wdguide:memory-primitive-server´)
    wallet_credential_derivation::mac(Input(salted), Input(b"Server Key"), Output(server))
        .map_err(|_| CredentialError::Derivation)?;
    // (´cav:wdguide:memory-primitive-stored´)
    wallet_credential_derivation::stored_key(Input(client), Output(stored))
        .map_err(|_| CredentialError::Derivation)?;
    // (´cav:wdguide:memory-primitive-verifier´)
    wallet_credential_derivation::verifier(
        Input(salt),
        Input(stored),
        Input(server),
        Output(verifier),
    )
    .map_err(|_| CredentialError::Derivation)
}
