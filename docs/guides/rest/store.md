# Declare the consumer's closed storage calls · `guide:wdguide:rest-store`

**Signature (Six synchronous methods)** · `sig:wdguide:rest-methods` Export the trait in (`listing:wdguide:rest-methods`) with exactly those required methods and no default implementations. Descriptor, DescriptorType and EnumerationFailure come from wallet-descriptor-types; the other public names are declared by this guide. All methods borrow the adapter mutably and return synchronously. for_each supplies the collector's limits through rows.limits() as well as the distinct adapter allowance; the coordinator passes collector.query() as ty and collector.rows() by value as rows, and the adapter uses ty for its snapshot query. The coordinator retains its own collector for finalization (`sig:wdguide:rest-collector`). These signatures make (`tab:wdesign:rest-commands`) concrete without an async trait, connection object, SQL string, cancellation method or callback dispatcher here.

**Listing (KeyStore declaration)** · `listing:wdguide:rest-methods`

```rust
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
```

**Condition (Production carrier family)** · `cond:wdguide:rest-carriers` The production adapter implements KeyStore for every loan lifetime with Row = wallet-custody's SealedRow<'loan> and Sink = its ProtectedSink<'loan>, with the integration's fixed Selection and RetirementAuthorization types across those implementations. Row and Sink receive no byte-access, construction, Clone, Send, Sync or 'static bound here, and KeyStore itself receives no Send or Sync bound. wallet-custody declares and privately constructs the actual non-Send, non-Sync carriers; the adapter borrows them only for the synchronous call. The higher-ranked production requirement belongs at custody's invocation boundary, not a dependency back from this crate (`schema:wdesign:carrier-construction`), (`schema:wdesign:rest-reference`).

**Definition (Selection passes without interpretation)** · `def:wdguide:rest-selection` Selection is the same concrete public type as the integration's CustodyRequest operand. insert and resolve borrow it unchanged; this crate neither copies it because Copy is available nor serializes, indexes, persists or inspects it. The owning envelope and its selection-byte charge remain the coordinator's under (`schema:wdesign:selection`). Copy + Send + 'static excludes an owned destructor-bearing value but does not prove that the contents are nonsecret or that consumer admission exists; borrowed static data and consumer-owned reachable context retain their consumer obligations. No selection constructor or consumer-specific field is supplied here.

**Definition (Authorization is consumer-defined evidence)** · `def:wdguide:rest-authorization` RetirementAuthorization is an associated type defined by the consumer's KeyStore implementation, borrowed only by retire. wallet-rest-types provides no constructor, boolean substitute or method certifying it. Custody and composition must arrange the same authorization type and bind it to the exact descriptor and accounted deployment-wide holders under (`schema:wdesign:custody`) and (`cav:wdesign:retirement-evidence`). No blanket Copy, Clone, Send or 'static bound is imposed here; any request envelope that transports an owned authorization must meet the coordinator's scheduling and accounting requirements at that boundary. EstablishedNotRetired, NotSubmitted and ConfirmedFailure do not themselves authorize renewed use (`proto:wdesign:permanent-retire`).

**Protocol (A return classifies accounted work)** · `proto:wdguide:rest-return` The insert, load and resolve call borrows at most one sealed carrier through the awaited explicit transaction end, or session retirement with awaited local quiescence. Unknown is an awaited ending without an established transaction outcome; insert's NotSubmitted requires that no creation or private transfer work began, retire's NotSubmitted that no retirement work began, and ConfirmedFailure on either requires established failure and transaction termination. A lexical method return alone proves none of these statements. SelectedPair on load requires successful snapshot end and accounted inbound transfer; on resolve its required fill depends on the custody owner's retained candidate and resolution path, not a policy invented here. Retirement answers classify only their exact call subject. These obligations remain (`expl:wdesign:rest-commands`), (`proto:wdesign:rest-lifetime`), (`alg:wdesign:creation-resolve`) and (`schema:wdesign:rest-answers`).

**Caveat (Generic usability is not production authority)** · `cav:wdguide:rest-generics` Safe Rust permits a test adapter to implement this trait for harmless fake Row and Sink types, return Committed without a database and use a dummy authorization. None is a substitute production carrier, transaction witness or authority. The generic declarations neither establish a key loan nor enforce that the adapter's classifications are truthful. Actual wiring must select the custody-owned carrier family and admitted consumer storage owner; the separate resolve and resolve_retirement operations still need consumer admission (`cav:wdesign:rest-trust`), (`expl:wdesign:rest-commands`), (`open:wwallet:custody-design`). The tests in (`verif:wdguide:rest-contract`) establish type usability and local public behavior only, not protected transfer, transaction ending, snapshot consistency, quiescence or secret-free diagnostics.

**Recall (Execution and panic stay with their owners)** · `recall:wdguide:rest-call-owner` wallet-signing constructs thread-local integration state through WalletBootstrap, reserves work and invokes consumer code under the fatal-unwind guard; wallet-custody owns operation references, correspondence and loan accounting. The store implements transactions and classified endings. This crate declares KeyStore and its collector but invokes no consumer implementation, visitor, completion or destructor on an execution path of its own. It therefore supplies no guard, debug assertion or should-fail panic case for (`inv:wdesign:callback-panic-fatal`); those remain owed by (`verif:wdesign:callback-panic`). A stalled call still stalls the wallet, and no allowance here supplies a deadline (`cav:wdesign:callback-latency`), (`dec:wdesign:storage-stall`).

**Verification (An external adapter can implement the contract)** · `verif:wdguide:rest-contract` The public-API test implements all six methods on a test-local adapter for lifetime-bearing FakeRow<'loan> and FakeSink<'loan>, with a fixed Copy selection fixture and a distinct associated authorization fixture. Use borrowed public counters or markers, with Rc or another harmless thread-local field, to demonstrate that neither adapter nor fake carriers require Send or 'static. A generic test helper quantifies over the loan lifetime and fixes the associated authorization type, then calls the real trait methods with short-lived fakes. Check the descriptor and selection association observed by insert and resolve, the borrowed authorization seen by retire, and the returned public classifications. Cover NotSubmitted and ConfirmedFailure in the exhaustive outcome match required by (`verif:wdguide:rest-values`); resolve_retirement returns neither. Its for_each implementation receives DescriptorRows by value, checks query() and limits(), feeds explicit public fields through push and stops on its first refusal. The calling fixture passes collector.rows() and then finishes that same collector. Also exercise an adapter that ignores a push refusal and returns Complete: finalization of the coordinator's collector must retain the refusal. Examine the port's private field and its three-method public surface for the absence of a collector accessor, replacement or finish operation; redirecting pushes through a port over an adapter-owned collector cannot change the coordinator's collector (`alg:wdguide:rest-finalize`). No fixture contains a private scalar or simulates a socket, store transaction, custody phase or callback guard (`cond:wdguide:rest-carriers`), (`cav:wdguide:rest-generics`).
