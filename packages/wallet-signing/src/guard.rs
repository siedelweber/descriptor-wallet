use std::{
    cell::Cell,
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    process,
    sync::mpsc,
    thread::{self, JoinHandle},
};

thread_local! { static WALLET_THREAD: Cell<bool> = const { Cell::new(false) }; }

pub(crate) fn on_wallet_thread() -> bool {
    WALLET_THREAD.with(Cell::get)
}

pub(crate) const fn may_continue(escaped_unwind: bool) -> bool {
    !escaped_unwind
}

pub(crate) fn normal_return<T>(value: T, escaped_unwind: bool) -> T {
    // A consumer unwind cannot authorize a continuation (´inv:wdesign:callback-panic-fatal´).
    debug_assert!(may_continue(escaped_unwind));
    value
}

pub(crate) fn invoke<F, T>(f: F) -> T
where
    F: FnOnce() -> T,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => normal_return(value, false),
        Err(_) => process::abort(),
    }
}

pub(crate) fn destroy<T>(value: T) {
    invoke(|| drop(value));
}

// An owner of retained work aborts when an unwind reaches it, before any field drops (´spec:wdguide:signing-thread-exit´).
pub(crate) struct AbortOnUnwind;
impl Drop for AbortOnUnwind {
    fn drop(&mut self) {
        if std::thread::panicking() {
            process::abort();
        }
    }
}

pub(crate) fn wallet_thread<F, T>(body: F) -> T
where
    F: FnOnce() -> T,
{
    match catch_unwind(AssertUnwindSafe(|| {
        WALLET_THREAD.with(|flag| {
            struct Clear<'a>(&'a Cell<bool>);
            impl Drop for Clear<'_> {
                fn drop(&mut self) {
                    self.0.set(false);
                }
            }
            flag.set(true);
            let _clear = Clear(flag);
            body()
        })
    })) {
        Ok(value) => value,
        Err(_) => process::abort(),
    }
}

type SpawnOperation = fn(Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>>;

fn builder_spawn(job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().spawn(job)
}

// The attempted spawn owns no bootstrap; both failed launch branches abort while the submitting frame retains it (´alg:wdguide:signing-launch´).
fn launch_core<B>(bootstrap: B, run: fn(B), spawn: SpawnOperation) -> JoinHandle<()>
where
    B: Send + 'static,
{
    let (sender, receiver) = mpsc::sync_channel::<B>(1);
    let job = Box::new(move || {
        wallet_thread(|| {
            let _unwind = AbortOnUnwind;
            let packet = match receiver.recv() {
                Ok(packet) => packet,
                Err(_) => process::abort(),
            };
            run(packet);
        });
    });
    let started = match spawn(job) {
        Ok(started) => started,
        Err(_) => process::abort(),
    };
    if let Err(_unsent) = sender.send(bootstrap) {
        process::abort();
    }
    started
}

pub(crate) fn spawn_wallet_thread<B>(bootstrap: B, run: fn(B)) -> JoinHandle<()>
where
    B: Send + 'static,
{
    launch_core(bootstrap, run, builder_spawn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Admission, AdmissionCompletion, AdmissionRefusal, AdmissionSource, OpenStatus, Operand,
        RetirementReport, Signature, SigningCompletion, SigningPermit, SigningRefusal,
        SigningRequest, WalletLifecycle, WalletLimits, coordinator::Accounts,
        permit::AdmissionRecord,
    };
    use std::{
        io::{self, Write},
        panic::panic_any,
        process::Command,
        rc::Rc,
        sync::{Arc, mpsc},
    };
    use wallet_descriptor_types::{
        Descriptor, DescriptorType, DescriptorVisitor, EnumerationResult,
    };
    use wallet_rest_types::{
        CollectionLimits, CreateAnswer, DescriptorCollector, DescriptorRows, EnumerationAnswer,
        KeyStore, ResolveCreationAnswer, ResolveRetirementAnswer, RestAllowance, RestReport,
        RestoreAnswer, RetireAnswer,
    };

    #[derive(Debug)]
    struct Payload;
    impl Drop for Payload {
        fn drop(&mut self) {
            println!("PAYLOAD_DROPPED");
            let _ = io::stdout().flush();
        }
    }
    fn fail() -> ! {
        panic_any(Payload)
    }
    fn mark(label: &str) {
        println!("{label}");
        io::stdout().flush().unwrap();
    }
    fn d() -> Descriptor {
        Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &[0x02; 33]).unwrap()
    }
    fn permit() -> SigningPermit {
        let limits = WalletLimits {
            live_key_slots: 1,
            candidate_slots: 1,
            signing_request_slots: 1,
            durable_operation_slots: 1,
            queued_envelopes: 1,
            enumeration_rows: 1,
            retained_public_bytes: 4096,
            protected_mapping_bytes: 0,
            selection_bytes: 0,
        };
        let accounts = Arc::new(Accounts::new(limits).unwrap());
        let charge = u64::try_from(std::mem::size_of::<AdmissionRecord>()).unwrap();
        Accounts::reserve_u64(&accounts.public_bytes, charge, limits.retained_public_bytes)
            .unwrap();
        SigningPermit::new(Arc::new(AdmissionRecord::new(d(), 17, 1, accounts, charge)))
    }

    struct PanicRequest {
        permit: SigningPermit,
    }
    impl SigningRequest for PanicRequest {
        fn descriptor(&self) -> &Descriptor {
            fail()
        }
        fn permit(&self) -> &SigningPermit {
            &self.permit
        }
        fn write_operand(&self, _: &mut Operand) {
            fail()
        }
    }
    struct PanicSource;
    impl AdmissionSource for PanicSource {
        fn query(&mut self, _: &Descriptor) -> Admission {
            fail()
        }
    }
    struct PanicAdmission;
    impl AdmissionCompletion for PanicAdmission {
        fn admitted(self, _: SigningPermit) {
            fail()
        }
        fn refused(self, _: AdmissionRefusal) {
            fail()
        }
    }
    struct PanicLifecycle;
    impl WalletLifecycle for PanicLifecycle {
        fn opened(self, _: OpenStatus) {
            fail()
        }
    }
    struct PanicVisitor;
    impl DescriptorVisitor for PanicVisitor {
        fn visit(&mut self, _: &Descriptor) {
            fail()
        }
        fn finished(self, _: EnumerationResult) {
            fail()
        }
    }
    struct PanicCompletion;
    impl SigningCompletion for PanicCompletion {
        fn signed(self, _: Signature) {
            fail()
        }
        fn refused(self, _: SigningRefusal) {
            fail()
        }
        fn unavailable(self) {
            fail()
        }
        fn retired(self, _: RetirementReport) {
            fail()
        }
    }
    struct PanicStore;
    impl KeyStore<(), (), u8> for PanicStore {
        type RetirementAuthorization = ();
        fn insert(
            &mut self,
            _: &Descriptor,
            _: &u8,
            _: RestAllowance,
            _: &mut (),
        ) -> RestReport<CreateAnswer> {
            fail()
        }
        fn for_each(
            &mut self,
            _: DescriptorType,
            _: RestAllowance,
            _: DescriptorRows<'_, '_>,
        ) -> EnumerationAnswer {
            fail()
        }
        fn load(
            &mut self,
            _: &Descriptor,
            _: RestAllowance,
            _: &mut (),
        ) -> RestReport<RestoreAnswer> {
            fail()
        }
        fn resolve(
            &mut self,
            _: &Descriptor,
            _: &u8,
            _: RestAllowance,
            _: &mut (),
        ) -> RestReport<ResolveCreationAnswer> {
            fail()
        }
        fn retire(&mut self, _: &Descriptor, _: &(), _: RestAllowance) -> RestReport<RetireAnswer> {
            fail()
        }
        fn resolve_retirement(
            &mut self,
            _: &Descriptor,
            _: RestAllowance,
        ) -> RestReport<ResolveRetirementAnswer> {
            fail()
        }
    }
    struct PanicDrop {
        descriptor: Descriptor,
        permit: SigningPermit,
    }
    impl SigningRequest for PanicDrop {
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
    impl Drop for PanicDrop {
        fn drop(&mut self) {
            fail()
        }
    }

    struct LaunchBootstrap;
    impl Drop for LaunchBootstrap {
        fn drop(&mut self) {
            mark("BOOTSTRAP_DROPPED");
        }
    }
    struct CallerFrame;
    impl Drop for CallerFrame {
        fn drop(&mut self) {
            mark("CALLER_UNWOUND");
        }
    }
    fn run_launch(_: LaunchBootstrap) {
        mark("CONSUMER_METHOD");
    }
    fn refused_spawn(job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
        drop(job);
        Err(io::Error::other("fixed launch refusal"))
    }
    fn lost_handoff_spawn(job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
        // Receiver loss precedes the send without a scheduling race (´verif:wdguide:signing-launch-fatal´).
        drop(job);
        thread::Builder::new().spawn(|| {})
    }

    /// ´test:unit:signing-launch-cases´
    #[test]
    fn signing_launch_cases() {
        struct Packet(mpsc::Sender<(bool, u32)>);
        fn run(packet: Packet) {
            let local = Rc::new(7u32);
            packet.0.send((on_wallet_thread(), *local)).unwrap();
        }
        let (tx, rx) = mpsc::channel();
        let worker = spawn_wallet_thread(Packet(tx), run);
        worker.join().unwrap();
        assert_eq!(rx.recv().unwrap(), (true, 7));
    }

    /// ´test:unit:signing-guard-cases´
    #[test]
    fn signing_guard_cases() {
        assert!(may_continue(false));
        assert!(!may_continue(true));
        let fixtures = [
            "getter",
            "writer",
            "admission-query",
            "admission-completion",
            "lifecycle",
            "visitor",
            "store",
            "signing-completion",
            "destructor",
            "wallet-internal",
            "wallet-thread",
            "spawn-refused",
            "handoff-lost",
        ];
        for fixture in fixtures
            .into_iter()
            .chain(cfg!(debug_assertions).then_some("assertion"))
        {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "guard::tests::signing_fatal_child",
                    "--nocapture",
                ])
                .env("SIGNING_FATAL_FIXTURE", fixture)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(stdout.contains("ENTERED"), "{fixture}: {stdout}");
            for forbidden in [
                "CONTINUED",
                "OTHER_COMPLETION",
                "LOAN_ENDED",
                "PAYLOAD_DROPPED",
                "BOOTSTRAP_DROPPED",
                "CONSUMER_METHOD",
                "CALLER_UNWOUND",
            ] {
                assert!(
                    !stdout.contains(forbidden),
                    "{fixture}: {forbidden}: {stdout}"
                );
            }
            // Each target requires its abort evidence, alongside every absence marker (´verif:wdguide:signing-fatal´).
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                assert_eq!(
                    output.status.signal(),
                    Some(6),
                    "{fixture}: {:?}",
                    output.status
                );
            }
            #[cfg(windows)]
            assert_eq!(
                output.status.code(),
                Some(0xC000_0409_u32.cast_signed()),
                "{fixture}"
            );
            #[cfg(not(any(unix, windows)))]
            panic!("no abort evidence is defined for this target");
        }
    }

    /// ´test:unit:signing-fatal-child´
    #[test]
    fn signing_fatal_child() {
        struct Retained;
        impl Drop for Retained {
            fn drop(&mut self) {
                mark("OTHER_COMPLETION");
            }
        }
        let Ok(fixture) = std::env::var("SIGNING_FATAL_FIXTURE") else {
            return;
        };
        mark("ENTERED");
        match fixture.as_str() {
            "getter" => {
                let request = PanicRequest { permit: permit() };
                invoke(|| request.descriptor());
            }
            "writer" => {
                let request = PanicRequest { permit: permit() };
                let mut operand = Operand::new();
                invoke(|| request.write_operand(&mut operand));
            }
            "admission-query" => {
                let mut source = PanicSource;
                invoke(|| source.query(&d()));
            }
            "admission-completion" => invoke(|| PanicAdmission.refused(AdmissionRefusal::Held)),
            "lifecycle" => invoke(|| PanicLifecycle.opened(OpenStatus::Ready)),
            "visitor" => {
                let mut visitor = PanicVisitor;
                invoke(|| visitor.visit(&d()));
            }
            "store" => {
                let mut store = PanicStore;
                let mut storage = [None];
                let mut collector = DescriptorCollector::new(
                    DescriptorType::SingleKeyV1,
                    CollectionLimits::new(1, 65),
                    &mut storage,
                )
                .unwrap();
                invoke(|| {
                    store.for_each(
                        DescriptorType::SingleKeyV1,
                        RestAllowance::new(1, 65),
                        collector.rows(),
                    )
                });
            }
            "signing-completion" => invoke(|| PanicCompletion.unavailable()),
            "destructor" => destroy(PanicDrop {
                descriptor: d(),
                permit: permit(),
            }),
            "wallet-internal" => wallet_thread(|| {
                let _retained = (AbortOnUnwind, Retained);
                fail()
            }),
            "wallet-thread" => wallet_thread(fail),
            "spawn-refused" => {
                let _caller = CallerFrame;
                let _ = launch_core(LaunchBootstrap, run_launch, refused_spawn);
            }
            "handoff-lost" => {
                let _caller = CallerFrame;
                let _ = launch_core(LaunchBootstrap, run_launch, lost_handoff_spawn);
            }
            // A false continuation premise must fail the assertion (´inv:wdesign:callback-panic-fatal´).
            #[cfg(debug_assertions)]
            "assertion" => invoke(|| normal_return((), true)),
            _ => return,
        }
        mark("CONTINUED");
        mark("OTHER_COMPLETION");
        mark("LOAN_ENDED");
    }
}
