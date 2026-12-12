# Re-home identity without rewriting arithmetic · `guide:wdguide:derivation-rehome`

**Convention (One destination for each statement)** · `conv:wdguide:derivation-labels` The wdguide area with derivation-prefixed names identifies this guide's move contract under (`dec:wpractice:guide-homes`). The tables below display old spellings without minting consumer labels; their local documentary destinations are minted once in this guide unless explicitly identified as destination package-README labels. Source comments and the destination README cite those statements rather than minting them again. Reserved test:unit labels keep their function-derived names under the destination root owner DESCRIPTORWALLET; that is no import of the consumer's derivation or crypto areas (`ntn:wpractice:label-forms`), (`conv:wpractice:areas`).

**Table (Documentation, source citations and test claims)** · `tab:wdguide:derivation-label-map`

|Consumer spelling and occurrences|Local destination and treatment|
|---------------------------------|-------------------------------|
|``rec:derivation:scope``; source README heading|``guide:wdguide:derivation-crate``; mint only in the destination package README, not in this guide|
|``def:derivation:scope``; README definition and lib.rs module/Error citations|(`def:wdguide:derivation-scope`); source and package README cite this guide's definition|
|``def:derivation:borrows``; README definition and Input/Output citations|(`def:wdguide:derivation-borrows`); source and package README cite this guide's definition|
|``def:derivation:primitives``; README definition, four bound constants and three primitive citations|(`def:wdguide:derivation-primitives`); source and package README cite this guide's definition|
|``def:derivation:verifier``; README definition, salt/verifier length constants and verifier citation|(`def:wdguide:derivation-verifier`); source and package README cite this guide's definition|
|``sec:derivation:crypto``; README claim-area paragraph|(`cav:wdguide:derivation-evidence`); the local package README cites this limit rather than introducing a consumer crypto area|
|``verif:derivation:shared``; README evidence paragraph and citation|(`verif:wdguide:derivation-shared`); local evidence account in this guide|
|``claim:crypto:derivation-matches-independent-vectors``; README citations and test documentation|(`claim:wdguide:derivation-vectors`); replace the test's bare claim mark with a source citation to this guide's mint|
|``claim:crypto:derivation-refuses-without-output-or-private-diagnostics``; README citations and test documentation|(`claim:wdguide:derivation-bounds`); replace the test's bare claim mark with a source citation to this guide's mint|
|``test:unit:independent-vectors``; independent_vectors documentation|Keep the exact reserved test label and function name; ownership follows the destination package|
|``test:unit:bounds-and-representations``; bounds_and_representations documentation|Keep the exact reserved test label and function name; ownership follows the destination package|

**Notation (Source marks keep their checked form)** · `ntn:wdguide:derivation-source-marks` Replace each source citation using acute accents and parentheses, for example ``(´def:wdguide:derivation-borrows´)`` and ``(´claim:wdguide:derivation-vectors´)``. Keep the two inventory marks as ``/// ´test:unit:independent-vectors´`` and ``/// ´test:unit:bounds-and-representations´`` immediately within the corresponding test documentation before #[test]. Do not rename test functions to manufacture a local area, use backticks in their source marks or leave a bare consumer claim mint. Only documentation and label identity change; assertions and test execution remain unchanged (`ntn:wpractice:label-forms`), (`tab:wdguide:derivation-label-map`).

**Table (Consumer citations retained as surrounding authority)** · `tab:wdguide:derivation-citation-map`

|Source README citation|Local treatment|
|----------------------|---------------|
|``[PEERNETWORK-dec:observe:credential-packages]``|Retain owner-qualified consumer authority through (`cav:wdguide:derivation-consumer-admission`); local placement is (`dec:wdesign:credential-boundary`)|
|``[PEERNETWORK-amend:storage:transport-dependencies]``|Retain as consumer-only admission; local dependencies remain conditional under (`cond:wdguide:derivation-dependencies`)|
|``[PEERNETWORK-amend:storage:measured-scram-ceiling]``|Retain as the host's measured ceiling, not a local library performance claim, under (`cav:wdguide:derivation-consumer-admission`)|
|``[PEERNETWORK-rule:observe:credential-store-contract]``|Retain as the consumer credential contract; local formatting is (`def:wdguide:derivation-verifier`)|
|``[PEERNETWORK-amend:storage:scram-residue]``|Retain as the host's temporary-state disposition only, under (`cav:wdguide:derivation-consumer-admission`)|

**Specification (Re-home operation observation)** · `spec:wdguide:derivation-observation` Keep tracing::instrument on salted_password, mac, stored_key and verifier, recording the same arguments through their existing Debug representations and the content-free return through ret. Change only the identity strings specified in (`tab:wdguide:derivation-observation-map`). Public iterations remain visible; Input and Output remain role-only redacted values, not skipped parameters or formatted bytes. Keep source_item and all four operation boundaries. This local statement owns the observation claim, replacing the consumer's package-decision identity without inheriting its admission. No subscriber, exporter, global hook, callback guard or runtime observation policy is added (`def:wdguide:derivation-borrows`), (`dec:wdesign:credential-boundary`).

**Table (Observation identities at all four operations)** · `tab:wdguide:derivation-observation-map`

|Attribute or field|Consumer value|Destination value|
|------------------|--------------|-----------------|
|instrument name|``dec:observe:credential-packages``|``spec:wdguide:derivation-observation``|
|claim_label|``dec:observe:credential-packages``|``spec:wdguide:derivation-observation``|
|claim_owner|PEERNETWORK|DESCRIPTORWALLET|
|execution_owner|DERIVATION|DESCRIPTORWALLET|
|source_item for salted_password|salted_password|Unchanged|
|source_item for mac|mac|Unchanged|
|source_item for stored_key|stored_key|Unchanged|
|source_item for verifier|verifier|Unchanged|

**Specification (A local package README)** · `spec:wdguide:derivation-readme` Write packages/wallet-credential-derivation/README.md in the local one-line labelled-paragraph form, using the handover package README as source material only; the earlier template is historical, not a current identical copy. Its heading mints ``guide:wdguide:derivation-crate``; four prose paragraphs mint ``recall:wdguide:derivation-crate-scope``, ``recall:wdguide:derivation-crate-contract``, ``cav:wdguide:derivation-crate-limits`` and ``recall:wdguide:derivation-crate-evidence``. They cite respectively the scope and move gate, the borrowed operations and fixed format, the consumer-admission and dependency limits, and the two claims with their provenance. Do not copy the template generator or promise local README regeneration. This avoids duplicate mints and false claims about local consumer tools while retaining the source's substantive boundaries (`tab:wdguide:derivation-label-map`), (`tab:wdguide:derivation-citation-map`).

**Convention (Package and caller names)** · `conv:wdguide:derivation-names` The package changes from pn-credential-derivation to wallet-credential-derivation, and Rust callers use wallet_credential_derivation instead of pn_credential_derivation. Internal module and function names stay unchanged. The move's consumer-side dependency, caller census, registration reconciliation and source retirement remain that repository's work under the joint landing, not edits authorized by this guide alone. That reconciliation covers every consumer record, observation claim, claim inventory and harness registration naming an identity in (`tab:wdguide:derivation-label-map`), (`tab:wdguide:derivation-observation-map`) or (`tab:wdguide:derivation-harness-map`), so that at the landing each cites its local replacement or is retired explicitly and none silently loses its subject. The host keeps its direct arithmetic dependency without a mapping dependency, and wallet-secret-memory's credential module keeps its separate protected ownership (`dec:wframe:joint-moves`), (`open:wdesign:shared-boundary`), (`dec:wdesign:credential-boundary`).

**Specification (Use the existing local test harness)** · `spec:wdguide:derivation-harness` Move the two unit tests into the same cfg(test) module structure and run them through the repository's built-in Rust harness and inherited label gate. The historical baseline implementation and suite registrations describe pure evidence, unit level, fast tier and a pure-suite budget with nextest; those are consumer harness metadata, not local authorities or a runner requirement. Record the mapping in (`tab:wdguide:derivation-harness-map`), but copy no harness registry, add no runner and invent no local pure-suite budget. Retaining the tests and their checked source marks preserves the evidence without introducing a second harness owner (`def:wpractice:testing-harness`), (`gate:wpractice:label-check`). No current harness registration was supplied; the consumer reconciles it with these unchanged two source functions at the landing, as recorded in (`tab:wdguide:memory-handover-differences`).

**Table (Implementation, suite and case mapping)** · `tab:wdguide:derivation-harness-map`

|Consumer registration|Local placement|
|---------------------|---------------|
|pn-credential-derivation-rust; implementation edition credential-derivation-1|The moved wallet-credential-derivation package at the preserved source revision; no local registry row or replacement edition claim|
|pn-credential-derivation::unit; nextest, pure, fast, pure-suite|wallet-credential-derivation library unit tests in the existing Rust harness; no imported runner, tier or budget registration|
|pn-credential-derivation::tests::independent_vectors|wallet-credential-derivation package, tests::independent_vectors; ``test:unit:independent-vectors``|
|pn-credential-derivation::tests::bounds_and_representations|wallet-credential-derivation package, tests::bounds_and_representations; ``test:unit:bounds-and-representations``|

**Caveat (Re-homing is a closed difference set)** · `cav:wdguide:derivation-differences` The admitted differences are package/manifest placement, the exact label and observation mappings, the formatter layout decided by (`alg:wdguide:derivation-compare`), the local README form and harness placement. Preserve executable arithmetic, constants, bounds, error conversions, all test assertions, test names and every fixture byte. Do not add a protected constructor, change a primitive dependency through a convenient upgrade, remove tracing, widen a limit, change a verifier or regenerate expected values to make a changed implementation pass. A difference outside this set is reported for its own decision rather than hidden in the move comparison (`alg:wdguide:derivation-compare`), (`dec:wdesign:credential-boundary`).
