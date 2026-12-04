use std::rc::Rc;
use wallet_descriptor_types::Descriptor;
use wallet_signing::{
    Admission, AdmissionCompletion, AdmissionRefusal, AdmissionRequest, AdmissionSource,
    ConsumerClose, IngressRefusal, InitializationFailure, OpenStatus, Operand, Rejected,
    RetireHandle, Retirement, RetirementControl, RetirementReport, Signature, SigningCause,
    SigningCompletion, SigningPermit, SigningRefusal, SigningRequest, StartupCause,
    WalletLifecycle, WalletLimits,
};

struct ExternalRequest {
    descriptor: Descriptor,
    permit: SigningPermit,
}
impl SigningRequest for ExternalRequest {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }
    fn permit(&self) -> &SigningPermit {
        &self.permit
    }
    fn write_operand(&self, out: &mut Operand) {
        out.write(&[0x31; 32]);
    }
}
struct ExternalCompletion;
impl SigningCompletion for ExternalCompletion {
    fn signed(self, _: Signature) {}
    fn refused(self, _: SigningRefusal) {}
    fn unavailable(self) {}
    fn retired(self, _: RetirementReport) {}
}
struct ExternalSource;
impl AdmissionSource for ExternalSource {
    fn query(&mut self, _: &Descriptor) -> Admission {
        Admission::Held
    }
}
struct ExternalAdmission;
impl AdmissionCompletion for ExternalAdmission {
    fn admitted(self, _: SigningPermit) {}
    fn refused(self, _: AdmissionRefusal) {}
}
struct ExternalLifecycle;
impl WalletLifecycle for ExternalLifecycle {
    fn opened(self, _: OpenStatus) {}
}
struct ExternalFailure(bool);
impl InitializationFailure for ExternalFailure {
    type Remainder = Rc<()>;
    fn close(self) -> ConsumerClose<Self::Remainder> {
        if self.0 {
            ConsumerClose::Unconfirmed(Rc::new(()))
        } else {
            ConsumerClose::Closed
        }
    }
}

fn typecheck<
    R: SigningRequest,
    C: SigningCompletion,
    S: AdmissionSource,
    A: AdmissionCompletion,
    L: WalletLifecycle,
>() {
}

fn typecheck_controls(
    permit: &SigningPermit,
    handle: &RetireHandle,
    rejected: Rejected<ExternalCompletion>,
) {
    let _: SigningPermit = permit.clone();
    let _: RetireHandle = handle.clone();
    let _: &Descriptor = permit.descriptor();
    let _: RetirementControl = handle.request_retirement();
    let _: IngressRefusal = rejected.reason();
    let _: (IngressRefusal, ExternalCompletion) = rejected.into_parts();
}

/// ´test:integration:signing-public-contract´
#[test]
fn signing_public_contract() {
    typecheck::<
        ExternalRequest,
        ExternalCompletion,
        ExternalSource,
        ExternalAdmission,
        ExternalLifecycle,
    >();
    let _ = typecheck_controls as fn(&SigningPermit, &RetireHandle, Rejected<ExternalCompletion>);
    let d =
        Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &[0x02; 33]).unwrap();
    let request = AdmissionRequest::new(d);
    assert_eq!(request.descriptor(), &d);
    let limits = WalletLimits {
        live_key_slots: 1,
        candidate_slots: 1,
        signing_request_slots: 1,
        durable_operation_slots: 1,
        queued_envelopes: 1,
        enumeration_rows: 1,
        retained_public_bytes: 4096,
        protected_mapping_bytes: 4096,
        selection_bytes: 32,
    };
    assert_eq!(limits.selection_bytes, 32);
    let report = RetirementReport::new(
        Retirement::Settled(Signature::Ecdsa([0x42; 64])),
        Some(SigningCause::Primitive),
    );
    assert_eq!(
        report.retirement(),
        Retirement::Settled(Signature::Ecdsa([0x42; 64]))
    );
    assert_eq!(report.cause(), Some(SigningCause::Primitive));

    for value in [Signature::Ecdsa([0; 64]), Signature::Bip340([0; 64])] {
        match value {
            Signature::Ecdsa(_) => (),
            Signature::Bip340(_) => (),
        }
    }
    for value in [
        SigningRefusal::UnknownDescriptor,
        SigningRefusal::RetiredDescriptor,
        SigningRefusal::ProgramNotAdmitted,
        SigningRefusal::MessageShapeMismatch,
        SigningRefusal::SigningHeld,
    ] {
        match value {
            SigningRefusal::UnknownDescriptor => (),
            SigningRefusal::RetiredDescriptor => (),
            SigningRefusal::ProgramNotAdmitted => (),
            SigningRefusal::MessageShapeMismatch => (),
            SigningRefusal::SigningHeld => (),
        }
    }
    for value in [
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
        match value {
            SigningCause::InvalidPermit => (),
            SigningCause::StaleReference => (),
            SigningCause::CounterExhausted => (),
            SigningCause::CustodyStateUnknown => (),
            SigningCause::Protection => (),
            SigningCause::Entropy => (),
            SigningCause::Primitive => (),
            SigningCause::ObservationBoundary => (),
            SigningCause::CompletionUnconfirmed => (),
        }
    }
    for value in [
        Retirement::Settled(Signature::Bip340([0; 64])),
        Retirement::RefusedWithoutSignature,
        Retirement::QuiescentOutcomeUnknown,
    ] {
        match value {
            Retirement::Settled(_) => (),
            Retirement::RefusedWithoutSignature => (),
            Retirement::QuiescentOutcomeUnknown => (),
        }
    }
    for value in [Admission::Admitted, Admission::Held] {
        match value {
            Admission::Admitted => (),
            Admission::Held => (),
        }
    }
    for value in [
        AdmissionRefusal::InvalidDescriptor,
        AdmissionRefusal::Held,
        AdmissionRefusal::Busy,
        AdmissionRefusal::Allowance,
        AdmissionRefusal::CounterExhausted,
    ] {
        match value {
            AdmissionRefusal::InvalidDescriptor => (),
            AdmissionRefusal::Held => (),
            AdmissionRefusal::Busy => (),
            AdmissionRefusal::Allowance => (),
            AdmissionRefusal::CounterExhausted => (),
        }
    }
    for value in [
        RetirementControl::Requested,
        RetirementControl::AlreadyRequested,
        RetirementControl::TooLateToRequestRetirement,
        RetirementControl::Reentry,
    ] {
        match value {
            RetirementControl::Requested => (),
            RetirementControl::AlreadyRequested => (),
            RetirementControl::TooLateToRequestRetirement => (),
            RetirementControl::Reentry => (),
        }
    }
    for value in [
        IngressRefusal::InvalidPermit,
        IngressRefusal::Busy,
        IngressRefusal::Allowance,
        IngressRefusal::OwnerStopped,
        IngressRefusal::Reentry,
    ] {
        match value {
            IngressRefusal::InvalidPermit => (),
            IngressRefusal::Busy => (),
            IngressRefusal::Allowance => (),
            IngressRefusal::OwnerStopped => (),
            IngressRefusal::Reentry => (),
        }
    }
    for value in [
        OpenStatus::Ready,
        OpenStatus::Configuration,
        OpenStatus::Allowance,
        OpenStatus::Protection,
        OpenStatus::Integration,
        OpenStatus::CleanupUnconfirmed {
            cause: StartupCause::Integration,
        },
    ] {
        match value {
            OpenStatus::Ready => (),
            OpenStatus::Configuration => (),
            OpenStatus::Allowance => (),
            OpenStatus::Protection => (),
            OpenStatus::Integration => (),
            OpenStatus::CleanupUnconfirmed { cause } => {
                assert_eq!(cause, StartupCause::Integration);
            }
        }
    }
    for cause in [
        StartupCause::Configuration,
        StartupCause::Allowance,
        StartupCause::Protection,
        StartupCause::Integration,
    ] {
        match cause {
            StartupCause::Configuration => (),
            StartupCause::Allowance => (),
            StartupCause::Protection => (),
            StartupCause::Integration => (),
        }
    }
    match ExternalFailure(false).close() {
        ConsumerClose::Closed => (),
        ConsumerClose::Unconfirmed(_) => panic!("expected confirmed close"),
    }
    match ExternalFailure(true).close() {
        ConsumerClose::Unconfirmed(remainder) => assert_eq!(Rc::strong_count(&remainder), 1),
        ConsumerClose::Closed => panic!("expected retained remainder"),
    }
}
