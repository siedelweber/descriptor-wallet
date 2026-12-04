use crate::{
    CreateAnswer, DescriptorRows, EnumerationAnswer, ResolveCreationAnswer,
    ResolveRetirementAnswer, RestAllowance, RestReport, RestoreAnswer, RetireAnswer,
};
use wallet_descriptor_types::{Descriptor, DescriptorType};

// Carrier construction and transaction evidence stay with their owners (´cond:wdguide:rest-carriers´).
pub trait KeyStore<Row, Sink, Selection: Copy + Send + 'static> {
    type RetirementAuthorization;

    fn insert(
        &mut self,
        descriptor: &Descriptor,
        selection: &Selection,
        allowance: RestAllowance,
        row: &mut Row,
    ) -> RestReport<CreateAnswer>;

    fn for_each(
        &mut self,
        ty: DescriptorType,
        allowance: RestAllowance,
        rows: DescriptorRows<'_, '_>,
    ) -> EnumerationAnswer;

    fn load(
        &mut self,
        descriptor: &Descriptor,
        allowance: RestAllowance,
        sink: &mut Sink,
    ) -> RestReport<RestoreAnswer>;

    fn resolve(
        &mut self,
        descriptor: &Descriptor,
        selection: &Selection,
        allowance: RestAllowance,
        sink: &mut Sink,
    ) -> RestReport<ResolveCreationAnswer>;

    fn retire(
        &mut self,
        descriptor: &Descriptor,
        authorization: &Self::RetirementAuthorization,
        allowance: RestAllowance,
    ) -> RestReport<RetireAnswer>;

    fn resolve_retirement(
        &mut self,
        descriptor: &Descriptor,
        allowance: RestAllowance,
    ) -> RestReport<ResolveRetirementAnswer>;
}
