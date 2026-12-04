use crate::OpenStatus;

pub trait WalletLifecycle: Sized {
    fn opened(self, status: OpenStatus);
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum StartupState {
    NotReady,
    Ready,
    Failed,
}

pub(crate) fn reduce_startup(
    configuration: bool,
    allowance: bool,
    protection: bool,
) -> (StartupState, OpenStatus) {
    let status = if !configuration {
        OpenStatus::Configuration
    } else if !allowance {
        OpenStatus::Allowance
    } else if !protection {
        OpenStatus::Protection
    } else {
        OpenStatus::Ready
    };
    let state = if status == OpenStatus::Ready {
        StartupState::Ready
    } else {
        StartupState::Failed
    };
    (state, status)
}
