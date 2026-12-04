//! Structural descriptor values and discovery vocabulary (´guide:wdguide:descriptor´).

mod discovery;
mod values;

pub use discovery::{DescriptorVisitor, EnumerationFailure, EnumerationResult};
pub use values::{
    DecodeError, Descriptor, DescriptorFields, DescriptorType, KeyType, Program, PublicData,
};
