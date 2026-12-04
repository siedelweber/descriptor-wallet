use std::cell::Cell;
use std::rc::Rc;
use wallet_descriptor_types::{Descriptor, DescriptorType, EnumerationFailure};
use wallet_rest_types::{
    CollectionLimits, CreateAnswer, DescriptorCollector, DescriptorRows, EnumerationAnswer,
    KeyStore, ResolveCreationAnswer, ResolveRetirementAnswer, RestAllowance, RestReport,
    RestoreAnswer, RetireAnswer,
};

const F: [u8; 33] = [
    0x02, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
    0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
    0x1f,
];
const X: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Selection(u8);

struct Authorization(u8);

struct FakeRow<'loan> {
    marker: &'loan Cell<u32>,
    _local: Rc<()>,
}

struct FakeSink<'loan> {
    marker: &'loan Cell<u32>,
    _local: Rc<()>,
}

struct FakeStore<'a> {
    expected: Descriptor,
    selection: Selection,
    authorization: u8,
    marker: &'a Cell<u32>,
    _local: Rc<()>,
    ignore_push_failure: bool,
}

impl<'store, 'loan> KeyStore<FakeRow<'loan>, FakeSink<'loan>, Selection> for FakeStore<'store> {
    type RetirementAuthorization = Authorization;

    fn insert(
        &mut self,
        descriptor: &Descriptor,
        selection: &Selection,
        allowance: RestAllowance,
        row: &mut FakeRow<'loan>,
    ) -> RestReport<CreateAnswer> {
        assert_eq!(descriptor, &self.expected);
        assert_eq!(selection, &self.selection);
        assert_eq!(allowance, RestAllowance::new(2, 130));
        row.marker.set(row.marker.get() + 1);
        self.marker.set(self.marker.get() + 1);
        RestReport::new(CreateAnswer::Committed, None)
    }

    fn for_each(
        &mut self,
        ty: DescriptorType,
        allowance: RestAllowance,
        mut rows: DescriptorRows<'_, '_>,
    ) -> EnumerationAnswer {
        assert_eq!(ty, rows.query());
        assert_eq!(
            rows.limits(),
            CollectionLimits::new(if self.ignore_push_failure { 1 } else { 2 }, 130)
        );
        assert_eq!(allowance, RestAllowance::new(2, 130));
        for (key, program, public) in [
            (&b"secp256k1-full/v1"[..], &[1, 1][..], &F[..]),
            (&b"secp256k1-xonly/v1"[..], &[1, 2][..], &X[..]),
        ] {
            if rows.push(b"single-key/v1", key, program, public).is_err()
                && !self.ignore_push_failure
            {
                break;
            }
        }
        EnumerationAnswer::Complete
    }

    fn load(
        &mut self,
        descriptor: &Descriptor,
        allowance: RestAllowance,
        sink: &mut FakeSink<'loan>,
    ) -> RestReport<RestoreAnswer> {
        assert_eq!(descriptor, &self.expected);
        assert_eq!(allowance, RestAllowance::new(2, 130));
        sink.marker.set(sink.marker.get() + 1);
        RestReport::new(RestoreAnswer::SelectedPair, None)
    }

    fn resolve(
        &mut self,
        descriptor: &Descriptor,
        selection: &Selection,
        allowance: RestAllowance,
        sink: &mut FakeSink<'loan>,
    ) -> RestReport<ResolveCreationAnswer> {
        assert_eq!(descriptor, &self.expected);
        assert_eq!(selection, &self.selection);
        assert_eq!(allowance, RestAllowance::new(2, 130));
        sink.marker.set(sink.marker.get() + 1);
        RestReport::new(ResolveCreationAnswer::SelectedPair, None)
    }

    fn retire(
        &mut self,
        descriptor: &Descriptor,
        authorization: &Authorization,
        allowance: RestAllowance,
    ) -> RestReport<RetireAnswer> {
        assert_eq!(descriptor, &self.expected);
        assert_eq!(authorization.0, self.authorization);
        assert_eq!(allowance, RestAllowance::new(2, 130));
        RestReport::new(RetireAnswer::EstablishedRetired, None)
    }

    fn resolve_retirement(
        &mut self,
        descriptor: &Descriptor,
        allowance: RestAllowance,
    ) -> RestReport<ResolveRetirementAnswer> {
        assert_eq!(descriptor, &self.expected);
        assert_eq!(allowance, RestAllowance::new(2, 130));
        RestReport::new(ResolveRetirementAnswer::EstablishedRetired, None)
    }
}

fn exercise<K>(
    store: &mut K,
    descriptor: &Descriptor,
    selection: &Selection,
    authorization: &Authorization,
) where
    for<'loan> K: KeyStore<
            FakeRow<'loan>,
            FakeSink<'loan>,
            Selection,
            RetirementAuthorization = Authorization,
        >,
{
    let local = Rc::new(());
    let row_marker = Cell::new(0);
    let sink_marker = Cell::new(0);
    let mut row = FakeRow {
        marker: &row_marker,
        _local: Rc::clone(&local),
    };
    let mut sink = FakeSink {
        marker: &sink_marker,
        _local: Rc::clone(&local),
    };
    let allowance = RestAllowance::new(2, 130);
    let created = <K as KeyStore<FakeRow<'_>, FakeSink<'_>, Selection>>::insert(
        store, descriptor, selection, allowance, &mut row,
    );
    assert_eq!(created.into_parts(), (CreateAnswer::Committed, None));
    let loaded = <K as KeyStore<FakeRow<'_>, FakeSink<'_>, Selection>>::load(
        store, descriptor, allowance, &mut sink,
    );
    assert_eq!(loaded.into_parts(), (RestoreAnswer::SelectedPair, None));
    let resolved = <K as KeyStore<FakeRow<'_>, FakeSink<'_>, Selection>>::resolve(
        store, descriptor, selection, allowance, &mut sink,
    );
    assert_eq!(
        resolved.into_parts(),
        (ResolveCreationAnswer::SelectedPair, None)
    );
    let retired = <K as KeyStore<FakeRow<'_>, FakeSink<'_>, Selection>>::retire(
        store,
        descriptor,
        authorization,
        allowance,
    );
    assert_eq!(
        retired.into_parts(),
        (RetireAnswer::EstablishedRetired, None)
    );
    let retirement = <K as KeyStore<FakeRow<'_>, FakeSink<'_>, Selection>>::resolve_retirement(
        store, descriptor, allowance,
    );
    assert_eq!(
        retirement.into_parts(),
        (ResolveRetirementAnswer::EstablishedRetired, None)
    );
    let mut slots = [None; 2];
    let mut collector = DescriptorCollector::new(
        DescriptorType::SingleKeyV1,
        CollectionLimits::new(2, 130),
        &mut slots,
    )
    .unwrap();
    let answer = <K as KeyStore<FakeRow<'_>, FakeSink<'_>, Selection>>::for_each(
        store,
        collector.query(),
        allowance,
        collector.rows(),
    );
    let completed = collector.finish(answer).unwrap();
    assert_eq!(completed.len(), 2);
    assert!(completed.iter().any(|entry| entry == descriptor));
    assert_eq!((row_marker.get(), sink_marker.get()), (1, 2));
}

/// ´test:integration:rest-public-contract´
#[test]
fn rest_public_contract() {
    let descriptor =
        Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &F).unwrap();
    let selection = Selection(7);
    let authorization = Authorization(9);
    let marker = Cell::new(0);
    let local = Rc::new(());
    let mut store = FakeStore {
        expected: descriptor,
        selection,
        authorization: authorization.0,
        marker: &marker,
        _local: Rc::clone(&local),
        ignore_push_failure: false,
    };
    exercise(&mut store, &descriptor, &selection, &authorization);
    assert_eq!(marker.get(), 1);

    store.ignore_push_failure = true;
    let mut slots = [None];
    let mut collector = DescriptorCollector::new(
        DescriptorType::SingleKeyV1,
        CollectionLimits::new(1, 130),
        &mut slots,
    )
    .unwrap();
    let answer = <FakeStore<'_> as KeyStore<FakeRow<'_>, FakeSink<'_>, Selection>>::for_each(
        &mut store,
        collector.query(),
        RestAllowance::new(2, 130),
        collector.rows(),
    );
    assert_eq!(answer, EnumerationAnswer::Complete);
    assert!(matches!(
        collector.finish(answer),
        Err(EnumerationFailure::LimitExceeded)
    ));
    assert_eq!(slots, [None]);

    fn create(answer: CreateAnswer) {
        match answer {
            CreateAnswer::NotSubmitted => {}
            CreateAnswer::Committed => {}
            CreateAnswer::ConfirmedFailure => {}
            CreateAnswer::Unknown => {}
        }
    }
    fn resolve(answer: ResolveCreationAnswer) {
        match answer {
            ResolveCreationAnswer::SelectedPair => {}
            ResolveCreationAnswer::AbortedOrAbsent => {}
            ResolveCreationAnswer::StrayRow => {}
            ResolveCreationAnswer::Contradictory => {}
            ResolveCreationAnswer::Unresolved => {}
        }
    }
    fn restore(answer: RestoreAnswer) {
        match answer {
            RestoreAnswer::SelectedPair => {}
            RestoreAnswer::Missing => {}
            RestoreAnswer::Retired => {}
            RestoreAnswer::InvalidStoredState => {}
            RestoreAnswer::Unresolved => {}
        }
    }
    fn retire(answer: RetireAnswer) {
        match answer {
            RetireAnswer::NotSubmitted => {}
            RetireAnswer::ConfirmedFailure => {}
            RetireAnswer::EstablishedRetired => {}
            RetireAnswer::EstablishedNotRetired => {}
            RetireAnswer::Unresolved => {}
        }
    }
    fn retirement(answer: ResolveRetirementAnswer) {
        match answer {
            ResolveRetirementAnswer::EstablishedRetired => {}
            ResolveRetirementAnswer::EstablishedNotRetired => {}
            ResolveRetirementAnswer::Unresolved => {}
        }
    }
    fn enumeration(answer: EnumerationAnswer) {
        match answer {
            EnumerationAnswer::Complete => {}
            EnumerationAnswer::Failed(_) => {}
        }
    }
    create(CreateAnswer::Unknown);
    resolve(ResolveCreationAnswer::Unresolved);
    restore(RestoreAnswer::Unresolved);
    retire(RetireAnswer::NotSubmitted);
    retirement(ResolveRetirementAnswer::Unresolved);
    enumeration(EnumerationAnswer::Complete);
}
