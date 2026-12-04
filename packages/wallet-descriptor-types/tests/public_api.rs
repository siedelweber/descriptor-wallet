use std::cell::RefCell;
use std::rc::Rc;
use wallet_descriptor_types::{Descriptor, DescriptorType, DescriptorVisitor, EnumerationResult};

struct Recorder {
    result: Rc<RefCell<Option<EnumerationResult>>>,
}

impl DescriptorVisitor for Recorder {
    fn visit(&mut self, _descriptor: &Descriptor) {}

    fn finished(self, result: EnumerationResult) {
        *self.result.borrow_mut() = Some(result);
    }
}

/// ´test:integration:public-visitor´
#[test]
fn public_visitor() {
    let full = [
        0x02, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
        0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
        0x1d, 0x1e, 0x1f,
    ];
    let xonly = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    let f = Descriptor::decode(b"single-key/v1", b"secp256k1-full/v1", &[1, 1], &full).unwrap();
    let x = Descriptor::decode(b"single-key/v1", b"secp256k1-xonly/v1", &[1, 2], &xonly).unwrap();
    assert!(f.matches_type(DescriptorType::SingleKeyV1));
    assert!(x.matches_type(DescriptorType::SingleKeyV1));
    let result = Rc::new(RefCell::new(None));
    let mut visitor = Recorder {
        result: Rc::clone(&result),
    };
    visitor.visit(&f);
    visitor.visit(&x);
    visitor.finished(EnumerationResult::Complete);
    assert_eq!(*result.borrow(), Some(EnumerationResult::Complete));
}
