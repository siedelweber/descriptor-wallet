# Public contracts without a runnable wallet · `guide:wdguide:signing-values`

**Signature (Complete public export set)** · `sig:wdguide:signing-exports` Export Signature, SigningRefusal, SigningCause, Retirement, RetirementReport, Operand, SigningRequest, SigningCompletion, Admission, AdmissionRequest, AdmissionSource, AdmissionCompletion, AdmissionRefusal, SigningPermit, RetireHandle, RetirementControl, IngressRefusal, Rejected, WalletLimits, WalletLifecycle and OpenStatus. Descriptor and the other dependency types retain their owning crates' names and are not re-exported. WalletBootstrap's production declaration remains deferred under (`open:wdguide:signing-bootstrap`); no Wallet, public ingress or coordinator type is exported. These names represent (`tab:wdesign:signing`) and the distinct faults of (`def:wdesign:signing-faults`), not an available execution service.

**Definition (Signature and ordinary refusal)** · `def:wdguide:signing-results` Signature is the closed enum Ecdsa([u8; 64]) or Bip340([u8; 64]). SigningRefusal is the closed enum UnknownDescriptor, RetiredDescriptor, ProgramNotAdmitted, MessageShapeMismatch or SigningHeld. An enum constructor represents public bytes or a classification; it does not certify that a signature was produced or verified. Unavailability remains the separate completion method unavailable(), not another SigningRefusal case (`judg:wwallet:ordinary-outcomes`), (`tab:wdesign:signing`).

**Definition (Retirement and its diagnostic)** · `def:wdguide:signing-retirement` Retirement is Settled(Signature), RefusedWithoutSignature or QuiescentOutcomeUnknown. RetirementReport has private retirement: Retirement and cause: Option<SigningCause> fields, new(retirement: Retirement, cause: Option<SigningCause>) -> Self, retirement(&self) -> Retirement and cause(&self) -> Option<SigningCause>. SigningCause has exactly InvalidPermit, StaleReference, CounterExhausted, CustodyStateUnknown, Protection, Entropy, Primitive, ObservationBoundary and CompletionUnconfirmed. A cause never overrides the retirement classification; the public constructor cannot establish ending or non-escape (`judg:wdesign:retirement`), (`judg:wwallet:retirement-outcomes`), (`def:wdesign:observation-boundary`).

**Definition (Admission values)** · `def:wdguide:signing-admission-values` Admission is Admitted or Held. AdmissionRefusal is InvalidDescriptor, Held, Busy, Allowance or CounterExhausted. AdmissionRequest has one private descriptor: Descriptor field, new(descriptor: Descriptor) -> Self and descriptor(&self) -> &Descriptor. Its structural value supplies no mathematical or consumer admission; invalid public-point knowledge must come from the held owner. These choices turn the exact-descriptor request in (`constr:wdesign:permit`) into a value without inventing authorization from its constructor.

**Definition (Control is not completion)** · `def:wdguide:signing-control-values` IngressRefusal is InvalidPermit, Busy, Allowance, OwnerStopped or Reentry. Rejected<E> has private reason: IngressRefusal and envelope: E fields, reason(&self) -> IngressRefusal and into_parts(self) -> (IngressRefusal, E), with no public constructor. RetirementControl is Requested, AlreadyRequested, TooLateToRequestRetirement or Reentry. RetireHandle::request_retirement(&self) -> RetirementControl reports only whether the live arbitration accepted the request; Requested and AlreadyRequested acknowledge no loan ending, and TooLateToRequestRetirement reconstructs no answer. A handle stays bound to its original control allocation after slot release, so a stale handle is TooLateToRequestRetirement and cannot touch reused work (`alg:wdesign:request-retire`), (`def:wdesign:correlation`).

**Signature (Consumer traits)** · `sig:wdguide:signing-traits` Implement precisely the required methods of (`listing:wdguide:signing-traits`), without defaults. SigningRequest exposes a borrowed association through permit(), compared to the separately supplied envelope permit; this avoids invoking consumer code at ingress while preserving the association required by (`schema:wdesign:signing`). Consuming traits are Sized; their implementers need Send + 'static only at an ingress that moves them onto the wallet thread. AdmissionSource and WalletLifecycle constructed on that thread gain no blanket Send bound (`cav:wdesign:scheduling`).

**Listing (Request and completion contracts)** · `listing:wdguide:signing-traits`

```rust
pub trait SigningRequest {
    fn descriptor(&self) -> &Descriptor;
    fn permit(&self) -> &SigningPermit;
    fn write_operand(&self, out: &mut Operand);
}
pub trait SigningCompletion: Sized {
    fn signed(self, signature: Signature);
    fn refused(self, why: SigningRefusal);
    fn unavailable(self);
    fn retired(self, report: RetirementReport);
}
pub trait AdmissionSource {
    fn query(&mut self, descriptor: &Descriptor) -> Admission;
}
pub trait AdmissionCompletion: Sized {
    fn admitted(self, permit: SigningPermit);
    fn refused(self, why: AdmissionRefusal);
}
pub trait WalletLifecycle: Sized {
    fn opened(self, status: OpenStatus);
}
```

**Construction (The operand has an input, not a view)** · `constr:wdguide:signing-operand` Operand has private [u8; 32] storage and private Empty, Written or Rejected state, no public constructor and no Clone, Copy, Debug, Deref, AsRef or byte getter. Its only public operation is write(&mut self, bytes: &[u8]) -> (), supplying the complete prepared public sequence. Empty plus exactly 32 bytes copies unchanged and becomes Written; Empty plus any other length becomes Rejected without copying; every subsequent write becomes or remains Rejected. Freezing consumes it privately and returns the fixed bytes only for Written; Empty or Rejected yields MessageShapeMismatch. The wallet never truncates, pads, hashes or re-encodes input (`schema:wdesign:signing`), (`rule:wwallet:prepared-operand`).

**Construction (Permit aliases preserve one record)** · `constr:wdguide:signing-permit` SigningPermit contains an opaque shared owner identity, exact Descriptor, private admission generation and a shared reference to the descriptor's admission record. Implement Clone for aliases of the same record and descriptor(&self) -> &Descriptor; cloning grants no new outstanding position or generation. It is Send, supplies no public constructor, and has no Eq, Hash, Debug, serialization or conversion from public evidence. RetireHandle likewise has private construction and Clone aliases of the same request control, with no result getter. Safe shared ownership avoids unsafe Send/Sync declarations; aliases retain only bounded control allocations, never a request operand or result (`constr:wdesign:permit`), (`def:wdesign:correlation`).

**Schema (Limits are explicit inputs)** · `schema:wdguide:signing-limits` WalletLimits is a public-field record with live_key_slots, candidate_slots, signing_request_slots, durable_operation_slots, queued_envelopes and enumeration_rows as u32, retained_public_bytes and protected_mapping_bytes as u64, and selection_bytes as u32. It has no Default. Construction records limits, not reservations or a protection certificate; the private initializer checks conversions and layout arithmetic before allocating. Zero is a permitted explicit capacity and refuses work requiring a nonzero reservation. Keep protected and selection limits even though this portion acquires neither, so the complete limit vocabulary remains that of (`def:wdesign:limits`); canonical descriptor bytes never stand in for allocated layout bytes (`alg:wdesign:reserve`).

**Definition (Startup result vocabulary)** · `def:wdguide:signing-open-status` OpenStatus is Ready, Configuration, Allowance or Protection. Configuration covers a configuration that cannot be represented by checked platform layouts; Allowance covers capacity or allocation refusal; Protection records the eventual startup verification's failure. Ready is only a public value here: no production initializer can emit it from a fake protection fact. WalletLifecycle's consuming opened method represents (`schema:wdesign:startup`), and ordinary stop has no second lifecycle callback (`alg:wdesign:stop`).

**Convention (Value traits and capability limits)** · `conv:wdguide:signing-value-traits` The complete derives on Signature, SigningRefusal, SigningCause, Retirement, RetirementReport, Admission, AdmissionRequest, AdmissionRefusal, RetirementControl, IngressRefusal, WalletLimits and OpenStatus are Copy, Clone, Debug, PartialEq, Eq and Hash. Provide no Default, ordering, non_exhaustive attribute, Display, Error or serialization. Rejected<E> has no derives; Operand, SigningPermit and RetireHandle have only the explicitly named methods and capability traits above. Closed enums make exhaustive matches deliberate when vocabulary changes; Hash is ordinary value comparison support, not persisted identity or authority (`conv:wdesign:identity`), (`def:wdesign:signing-faults`).

**Open Question (Production startup declaration)** · `open:wdguide:signing-bootstrap` The signing and custody design authors must specify the concrete production WalletBootstrap associated types, consuming start result and initialization-failure ownership path, with the repository owner admitting any change to the designed boundary. The declaration must construct thread-local KeyStore, admission provider and WalletLifecycle on the wallet thread without a public arbitrary carrier or backend parameter. This holds the production bootstrap declaration and public opening path, not WalletLifecycle or the private startup reducer; it remains within the integration held by (`open:wwallet:custody-design`) and the real access held by (`open:wdesign:primitive-access`). A placeholder public signature would fix an unbuilt custody connection by accident (`schema:wdesign:startup`), (`dec:wdesign:crate-direction`).
