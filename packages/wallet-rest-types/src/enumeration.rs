use crate::{CollectionLimits, EnumerationAnswer};
use wallet_descriptor_types::{Descriptor, DescriptorType, EnumerationFailure};

pub struct DescriptorCollector<'a> {
    query: DescriptorType,
    limits: CollectionLimits,
    storage: &'a mut [Option<Descriptor>],
    accepted: usize,
    used_public_field_bytes: u64,
    failure: Option<EnumerationFailure>,
}

impl<'a> DescriptorCollector<'a> {
    pub fn new(
        query: DescriptorType,
        limits: CollectionLimits,
        storage: &'a mut [Option<Descriptor>],
    ) -> Result<Self, EnumerationFailure> {
        let rows =
            usize::try_from(limits.max_rows()).map_err(|_| EnumerationFailure::LimitExceeded)?;
        if storage.len() < rows {
            return Err(EnumerationFailure::LimitExceeded);
        }
        let (prefix, _) = storage.split_at_mut(rows);
        for slot in prefix.iter_mut() {
            *slot = None;
        }
        Ok(Self {
            query,
            limits,
            storage: prefix,
            accepted: 0,
            used_public_field_bytes: 0,
            failure: None,
        })
    }

    pub fn query(&self) -> DescriptorType {
        self.query
    }

    pub fn limits(&self) -> CollectionLimits {
        self.limits
    }

    // The store receives only the push port, while the coordinator retains this collector (´sig:wdguide:rest-collector´).
    pub fn rows(&mut self) -> DescriptorRows<'_, 'a> {
        DescriptorRows { collector: self }
    }

    // Capacity, decoding, type, identity and byte checks retain the first refusal (´alg:wdguide:rest-collect´).
    pub fn push(
        &mut self,
        descriptor_type: &[u8],
        key_type: &[u8],
        signing_program: &[u8],
        public_data: &[u8],
    ) -> Result<(), EnumerationFailure> {
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        // The retained prefix has exactly max_rows slots (´sig:wdguide:rest-collector´).
        if self.accepted >= self.storage.len() {
            return self.refuse(EnumerationFailure::LimitExceeded);
        }
        let descriptor =
            match Descriptor::decode(descriptor_type, key_type, signing_program, public_data) {
                Ok(descriptor) => descriptor,
                Err(_) => return self.refuse(EnumerationFailure::InvalidStoredDescriptor),
            };
        if !descriptor.matches_type(self.query) {
            return self.refuse(EnumerationFailure::WrongType);
        }
        if self.storage[..self.accepted]
            .iter()
            .flatten()
            .any(|existing| existing == &descriptor)
        {
            return self.refuse(EnumerationFailure::DuplicateIdentity);
        }
        let width = match canonical_width(&descriptor) {
            Ok(width) => width,
            Err(failure) => return self.refuse(failure),
        };
        let used = match checked_public_bytes(
            self.used_public_field_bytes,
            width,
            self.limits.max_public_field_bytes(),
        ) {
            Ok(used) => used,
            Err(failure) => return self.refuse(failure),
        };
        self.storage[self.accepted] = Some(descriptor);
        self.accepted += 1;
        self.used_public_field_bytes = used;
        Ok(())
    }

    // Neither a store Complete nor a different store failure clears a collector refusal (´alg:wdguide:rest-finalize´).
    pub fn finish(
        self,
        answer: EnumerationAnswer,
    ) -> Result<CollectedDescriptors<'a>, EnumerationFailure> {
        let Self {
            storage,
            accepted,
            failure,
            ..
        } = self;
        let rejection = failure.or(match answer {
            EnumerationAnswer::Complete => None,
            EnumerationAnswer::Failed(cause) => Some(cause),
        });
        if let Some(cause) = rejection {
            for slot in storage[..accepted].iter_mut() {
                *slot = None;
            }
            return Err(cause);
        }
        let prefix: &'a [Option<Descriptor>] = &storage[..accepted];
        Ok(CollectedDescriptors { storage: prefix })
    }

    fn refuse(&mut self, failure: EnumerationFailure) -> Result<(), EnumerationFailure> {
        self.failure = Some(failure);
        Err(failure)
    }
}

pub struct DescriptorRows<'c, 'a> {
    collector: &'c mut DescriptorCollector<'a>,
}

impl DescriptorRows<'_, '_> {
    // These are the port's only operations (´sig:wdguide:rest-collector´).
    pub fn query(&self) -> DescriptorType {
        self.collector.query()
    }

    pub fn limits(&self) -> CollectionLimits {
        self.collector.limits()
    }

    pub fn push(
        &mut self,
        descriptor_type: &[u8],
        key_type: &[u8],
        signing_program: &[u8],
        public_data: &[u8],
    ) -> Result<(), EnumerationFailure> {
        self.collector
            .push(descriptor_type, key_type, signing_program, public_data)
    }
}

pub struct CollectedDescriptors<'a> {
    storage: &'a [Option<Descriptor>],
}

impl CollectedDescriptors<'_> {
    pub fn len(&self) -> usize {
        self.storage.len()
    }

    pub fn is_empty(&self) -> bool {
        self.storage.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Descriptor> {
        self.storage.iter().filter_map(Option::as_ref)
    }
}

fn canonical_width(descriptor: &Descriptor) -> Result<u64, EnumerationFailure> {
    let fields = descriptor.fields();
    [
        fields.descriptor_type(),
        fields.key_type(),
        fields.signing_program(),
        fields.public_data(),
    ]
    .into_iter()
    .try_fold(0u64, |sum, field| {
        let width = u64::try_from(field.len()).map_err(|_| EnumerationFailure::LimitExceeded)?;
        sum.checked_add(width)
            .ok_or(EnumerationFailure::LimitExceeded)
    })
}

// Current field caps cannot reach overflow, but this is the production addition (´verif:wdguide:rest-bytes´).
fn checked_public_bytes(used: u64, width: u64, limit: u64) -> Result<u64, EnumerationFailure> {
    let total = used
        .checked_add(width)
        .ok_or(EnumerationFailure::LimitExceeded)?;
    if total > limit {
        Err(EnumerationFailure::LimitExceeded)
    } else {
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: [u8; 33] = [
        0x02, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
        0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
        0x1d, 0x1e, 0x1f,
    ];
    const X: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];

    fn full() -> Descriptor {
        Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &F).unwrap()
    }

    fn invalid_public() -> [u8; 33] {
        let mut public = F;
        public[0] = 0x04;
        public
    }

    fn push_full(collector: &mut DescriptorCollector<'_>) -> Result<(), EnumerationFailure> {
        collector.push(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &F)
    }

    fn push_xonly(collector: &mut DescriptorCollector<'_>) -> Result<(), EnumerationFailure> {
        collector.push(b"single-key/v1", b"secp256k1-xonly/v1", &[1, 2], &X)
    }

    /// ´test:unit:rest-first-refusal-sticks´
    #[test]
    fn rest_first_refusal_sticks() {
        use EnumerationFailure::{
            DuplicateIdentity, InvalidStoredDescriptor, LimitExceeded, StorageUnavailable,
        };
        let mut one = [Some(full())];
        assert!(matches!(
            DescriptorCollector::new(
                DescriptorType::SingleKeyV1,
                CollectionLimits::new(2, 130),
                &mut one
            ),
            Err(LimitExceeded)
        ));
        assert_eq!(one, [Some(full())]);

        let mut empty = [];
        let mut collector = DescriptorCollector::new(
            DescriptorType::SingleKeyV1,
            CollectionLimits::new(0, 0),
            &mut empty,
        )
        .unwrap();
        assert_eq!(
            collector.push(
                b"single-key/v1",
                b"secp256k1-full/v1",
                &[1, 1],
                &invalid_public()
            ),
            Err(LimitExceeded)
        );

        let mut slots = [None; 2];
        let mut collector = DescriptorCollector::new(
            DescriptorType::SingleKeyV1,
            CollectionLimits::new(1, 130),
            &mut slots,
        )
        .unwrap();
        assert_eq!(push_full(&mut collector), Ok(()));
        assert_eq!(
            collector.push(
                b"single-key/v1",
                b"secp256k1-full/v1",
                &[1, 1],
                &invalid_public()
            ),
            Err(LimitExceeded)
        );

        let invalid = invalid_public();
        for (program, public) in [(&[1, 3][..], &F[..]), (&[1, 1][..], &invalid[..])] {
            let mut slots = [None; 2];
            let mut collector = DescriptorCollector::new(
                DescriptorType::SingleKeyV1,
                CollectionLimits::new(2, 130),
                &mut slots,
            )
            .unwrap();
            assert_eq!(
                collector.push(b"single-key/v1", b"secp256k1-full/v1", program, public),
                Err(InvalidStoredDescriptor)
            );
        }

        for bytes in [130, 65] {
            let mut slots = [None; 2];
            let mut collector = DescriptorCollector::new(
                DescriptorType::SingleKeyV1,
                CollectionLimits::new(2, bytes),
                &mut slots,
            )
            .unwrap();
            assert_eq!(push_full(&mut collector), Ok(()));
            assert_eq!(push_full(&mut collector), Err(DuplicateIdentity));
        }

        let mut f2 = F;
        f2[32] ^= 1;
        let mut slots = [None; 2];
        let mut collector = DescriptorCollector::new(
            DescriptorType::SingleKeyV1,
            CollectionLimits::new(2, 65),
            &mut slots,
        )
        .unwrap();
        assert_eq!(push_full(&mut collector), Ok(()));
        assert_eq!(
            collector.push(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &f2),
            Err(LimitExceeded)
        );

        let mut slots = [None; 2];
        let mut collector = DescriptorCollector::new(
            DescriptorType::SingleKeyV1,
            CollectionLimits::new(2, 64),
            &mut slots,
        )
        .unwrap();
        assert_eq!(push_full(&mut collector), Err(LimitExceeded));
        assert!(matches!(
            collector.finish(EnumerationAnswer::Complete),
            Err(LimitExceeded)
        ));
        assert_eq!(slots, [None; 2]);

        let mut slots = [None; 2];
        let mut collector = DescriptorCollector::new(
            DescriptorType::SingleKeyV1,
            CollectionLimits::new(2, 130),
            &mut slots,
        )
        .unwrap();
        assert_eq!(
            collector.push(b"single-key/v1", b"secp256k1-full/v1", &[1, 3], &F),
            Err(InvalidStoredDescriptor)
        );
        assert_eq!(push_xonly(&mut collector), Err(InvalidStoredDescriptor));
        assert!(matches!(
            collector.finish(EnumerationAnswer::Complete),
            Err(InvalidStoredDescriptor)
        ));
        assert_eq!(slots, [None; 2]);

        let mut slots = [None; 2];
        let mut collector = DescriptorCollector::new(
            DescriptorType::SingleKeyV1,
            CollectionLimits::new(2, 130),
            &mut slots,
        )
        .unwrap();
        assert_eq!(push_full(&mut collector), Ok(()));
        assert_eq!(push_full(&mut collector), Err(DuplicateIdentity));
        assert!(matches!(
            collector.finish(EnumerationAnswer::Failed(StorageUnavailable)),
            Err(DuplicateIdentity)
        ));
        assert_eq!(slots, [None; 2]);
    }

    /// ´test:unit:rest-finish-needs-both-successes´
    #[test]
    fn rest_finish_needs_both_successes() {
        let mut slots = [None; 2];
        let mut collector = DescriptorCollector::new(
            DescriptorType::SingleKeyV1,
            CollectionLimits::new(2, 130),
            &mut slots,
        )
        .unwrap();
        assert_eq!(collector.query(), DescriptorType::SingleKeyV1);
        assert_eq!(collector.limits(), CollectionLimits::new(2, 130));
        assert_eq!(push_full(&mut collector), Ok(()));
        assert_eq!(push_xonly(&mut collector), Ok(()));
        let completed = collector.finish(EnumerationAnswer::Complete).unwrap();
        assert_eq!(completed.len(), 2);
        assert!(!completed.is_empty());
        let expected_x =
            Descriptor::decode(b"single-key/v1", b"secp256k1-xonly/v1", &[1, 2], &X).unwrap();
        assert!(completed.iter().any(|entry| *entry == full()));
        assert!(completed.iter().any(|entry| *entry == expected_x));

        let mut empty = [];
        let collector = DescriptorCollector::new(
            DescriptorType::SingleKeyV1,
            CollectionLimits::new(0, 0),
            &mut empty,
        )
        .unwrap();
        let completed = collector.finish(EnumerationAnswer::Complete).unwrap();
        assert!(completed.is_empty());
        assert_eq!(completed.len(), 0);

        let mut slots = [None; 2];
        let mut collector = DescriptorCollector::new(
            DescriptorType::SingleKeyV1,
            CollectionLimits::new(2, 130),
            &mut slots,
        )
        .unwrap();
        assert_eq!(push_full(&mut collector), Ok(()));
        assert!(matches!(
            collector.finish(EnumerationAnswer::Failed(
                EnumerationFailure::StorageUnavailable
            )),
            Err(EnumerationFailure::StorageUnavailable)
        ));
        assert_eq!(slots, [None; 2]);
    }

    /// ´test:unit:rest-public-byte-bounds´
    #[test]
    fn rest_public_byte_bounds() {
        use EnumerationFailure::LimitExceeded;
        assert_eq!(checked_public_bytes(0, 65, 65), Ok(65));
        assert_eq!(checked_public_bytes(65, 65, 130), Ok(130));
        assert_eq!(checked_public_bytes(65, 65, 129), Err(LimitExceeded));
        assert_eq!(
            checked_public_bytes(u64::MAX, 1, u64::MAX),
            Err(LimitExceeded)
        );

        let mut slots = [None, None, Some(full())];
        let mut collector = DescriptorCollector::new(
            DescriptorType::SingleKeyV1,
            CollectionLimits::new(2, 130),
            &mut slots,
        )
        .unwrap();
        assert_eq!(push_full(&mut collector), Ok(()));
        assert_eq!(push_xonly(&mut collector), Ok(()));
        assert_eq!(
            collector.finish(EnumerationAnswer::Complete).unwrap().len(),
            2
        );
        assert_eq!(slots[2], Some(full()));

        let mut slots = [None; 2];
        let mut collector = DescriptorCollector::new(
            DescriptorType::SingleKeyV1,
            CollectionLimits::new(2, 129),
            &mut slots,
        )
        .unwrap();
        assert_eq!(push_full(&mut collector), Ok(()));
        assert_eq!(push_xonly(&mut collector), Err(LimitExceeded));
        assert!(matches!(
            collector.finish(EnumerationAnswer::Complete),
            Err(LimitExceeded)
        ));
        assert_eq!(slots, [None; 2]);
    }
}
