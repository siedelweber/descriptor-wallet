use crate::{OpenStatus, StartupCause, WalletLimits, guard};

pub trait WalletLifecycle: Sized {
    fn opened(self, status: OpenStatus);
}

pub trait InitializationFailure: Sized {
    type Remainder;
    fn close(self) -> ConsumerClose<Self::Remainder>;
}

pub enum ConsumerClose<R> {
    Closed,
    Unconfirmed(R),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum StartupState {
    NotReady,
    Ready,
    Failed,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum StartupStage {
    Seed,
    Configuration,
    Allowance,
    Protection,
    Workspace,
    Integration,
    Cleanup,
    Notification,
    Ready,
    Failed,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum StepResult {
    Complete,
    Pending,
    Refused(StartupCause),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum CleanupResult {
    Accounted,
    OwnershipRefused,
    Unconfirmed,
    Pending,
}

pub(crate) struct StartupControl {
    stage: StartupStage,
    original: Option<StartupCause>,
    cleanup_unconfirmed: bool,
    wallet_pending: u32,
    consumer_pending: bool,
    selected: Option<OpenStatus>,
}

impl StartupControl {
    pub(crate) fn new() -> Self {
        Self {
            stage: StartupStage::Seed,
            original: None,
            cleanup_unconfirmed: false,
            wallet_pending: 0,
            consumer_pending: false,
            selected: None,
        }
    }

    pub(crate) fn stage(&self) -> StartupStage {
        self.stage
    }

    // Supplied stage results select control flow; no protection or workspace work happens here (´alg:wdguide:signing-startup-stages´).
    pub(crate) fn step(&mut self, result: StepResult) -> StartupStage {
        match result {
            StepResult::Complete => {
                self.stage = match self.stage {
                    StartupStage::Seed => StartupStage::Configuration,
                    StartupStage::Configuration => StartupStage::Allowance,
                    StartupStage::Allowance => StartupStage::Protection,
                    StartupStage::Protection => StartupStage::Workspace,
                    StartupStage::Workspace => StartupStage::Integration,
                    StartupStage::Integration => {
                        self.selected = Some(OpenStatus::Ready);
                        StartupStage::Notification
                    }
                    _ => std::process::abort(),
                };
            }
            StepResult::Refused(cause) => {
                let expected = matches!(
                    (self.stage, cause),
                    (StartupStage::Configuration, StartupCause::Configuration)
                        | (StartupStage::Allowance, StartupCause::Allowance)
                        | (StartupStage::Protection, StartupCause::Protection)
                        | (
                            StartupStage::Workspace,
                            StartupCause::Allowance | StartupCause::Protection
                        )
                        | (StartupStage::Integration, StartupCause::Integration)
                );
                if !expected {
                    std::process::abort();
                }
                self.original = Some(cause);
                self.stage = StartupStage::Cleanup;
            }
            StepResult::Pending => return self.stage,
        }
        self.stage
    }

    pub(crate) fn begin_cleanup(&mut self, acquired_wallet_owners: u32, consumer_failure: bool) {
        if self.stage != StartupStage::Cleanup {
            std::process::abort();
        }
        self.wallet_pending = acquired_wallet_owners;
        self.consumer_pending = consumer_failure;
    }

    pub(crate) fn wallet_cleanup(&mut self, result: CleanupResult) -> bool {
        if self.stage != StartupStage::Cleanup || self.wallet_pending == 0 {
            std::process::abort();
        }
        if result == CleanupResult::Pending {
            return false;
        }
        self.wallet_pending = self
            .wallet_pending
            .checked_sub(1)
            .unwrap_or_else(|| std::process::abort());
        if matches!(
            result,
            CleanupResult::OwnershipRefused | CleanupResult::Unconfirmed
        ) {
            self.cleanup_unconfirmed = true;
        }
        true
    }

    pub(crate) fn consumer_cleanup<F: InitializationFailure>(
        &mut self,
        failure: F,
    ) -> Option<F::Remainder> {
        if self.stage != StartupStage::Cleanup || !self.consumer_pending {
            std::process::abort();
        }
        self.consumer_pending = false;
        match guard::invoke(|| failure.close()) {
            ConsumerClose::Closed => None,
            ConsumerClose::Unconfirmed(remainder) => {
                self.cleanup_unconfirmed = true;
                Some(remainder)
            }
        }
    }

    pub(crate) fn finish_cleanup(&mut self) -> Option<OpenStatus> {
        if self.stage != StartupStage::Cleanup {
            std::process::abort();
        }
        if self.wallet_pending != 0 || self.consumer_pending {
            return None;
        }
        let Some(cause) = self.original else {
            std::process::abort();
        };
        let status = if self.cleanup_unconfirmed {
            OpenStatus::CleanupUnconfirmed { cause }
        } else {
            match cause {
                StartupCause::Configuration => OpenStatus::Configuration,
                StartupCause::Allowance => OpenStatus::Allowance,
                StartupCause::Protection => OpenStatus::Protection,
                StartupCause::Integration => OpenStatus::Integration,
            }
        };
        self.selected = Some(status);
        self.stage = StartupStage::Notification;
        Some(status)
    }

    // Ready becomes visible before its one lifecycle callback; processing waits for normal return (´alg:wdguide:signing-readiness´).
    pub(crate) fn notify<L: WalletLifecycle>(
        &mut self,
        lifecycle: L,
        publish_ready: impl FnOnce(),
    ) -> StartupState {
        if self.stage != StartupStage::Notification {
            std::process::abort();
        }
        let Some(status) = self.selected else {
            std::process::abort();
        };
        let ready = status == OpenStatus::Ready;
        if ready {
            publish_ready();
        }
        guard::invoke(|| lifecycle.opened(status));
        self.stage = if ready {
            StartupStage::Ready
        } else {
            StartupStage::Failed
        };
        if ready {
            StartupState::Ready
        } else {
            StartupState::Failed
        }
    }

    pub(crate) fn retain_failed_owner(&self) -> bool {
        matches!(self.selected, Some(OpenStatus::CleanupUnconfirmed { .. }))
    }
}

pub(crate) fn workspace_count(limits: WalletLimits) -> Result<u32, StartupCause> {
    if limits.durable_operation_slots == 0 {
        return Err(StartupCause::Configuration);
    }
    limits
        .signing_request_slots
        .checked_add(1)
        .ok_or(StartupCause::Configuration)
}

// L1 constructs thread-local values once, then guards destruction if initialization never runs (´cond:wdguide:signing-seed-premise´).
pub(crate) fn start_seed<B, L, I>(bootstrap: B, start: fn(B) -> (L, I)) -> (L, I) {
    guard::invoke(|| start(bootstrap))
}

pub(crate) fn destroy_uninvoked<I>(initializer: I) {
    guard::destroy(initializer);
}
