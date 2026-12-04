use crate::{Admission, AdmissionRefusal, SigningPermit};
use wallet_descriptor_types::Descriptor;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct AdmissionRequest {
    descriptor: Descriptor,
}

impl AdmissionRequest {
    pub fn new(descriptor: Descriptor) -> Self {
        Self { descriptor }
    }
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }
}

pub trait AdmissionSource {
    fn query(&mut self, descriptor: &Descriptor) -> Admission;
}

pub trait AdmissionCompletion: Sized {
    fn admitted(self, permit: SigningPermit);
    fn refused(self, why: AdmissionRefusal);
}
