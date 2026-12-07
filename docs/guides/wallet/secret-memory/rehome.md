# Re-home identity and enumerate the split · `guide:wdguide:memory-rehome`

**Convention (One destination for each identity)** · `conv:wdguide:memory-labels` The wdguide area with memory-prefixed names identifies this guide's subject. Old labels below are literal spellings, not local mints. Source and package prose cite the local statements; test inventory labels remain function-derived under DESCRIPTORWALLET, never a copied consumer owner. Unsafe Caveats are reserved spellings minted only with individual admission Decisions, not permissions created here (`conv:wpractice:areas`), (`ntn:wpractice:label-forms`), (`rule:wpractice:unsafe-admission`).

**Table (Pinned input SHA-256 digests)** · `tab:wdguide:memory-provenance`

|Input relative to consumer-secret-home|SHA-256|
|--------------------------------------|-------|
|HEAD.txt|d4f2284d81833390dde6b7022a882eed20230785309cf7aebdf2cc91481c7cec|
|harness/pn-secret-home-rust.toml|39bfc69ac8e8dde69be72a505adb38654573e2581a4f0693ac52d2df4a0b350b|
|harness/suites/pn-secret-home::integration.toml|9d0fa0c42c91753993f97581e8bc3a3fa27b4dd9428be98c1d5977459f2a3945|
|harness/suites/pn-secret-home::public.toml|c503f7d945ff91a665fa0457a1895063156f51dfd33278f38c07c95c93c50702|
|harness/suites/pn-secret-home::unit.toml|6fb55c4e602d37a800e792d8e22a1ac26826a7320c2da3046c613165797e8648|
|package/Cargo.toml|2a6f164e555afb5cdeef4400858baf75e58826f807779562d68c42a1a4508e61|
|package/README.md|287c074f597097dc25b0fd9eb379047bce09e327f15fbb866dbba7fa63fd1ed1|
|package/src/delivery/tests.rs|d6843eef29cbe1a2ee158a2fca49a3e6314fc4a99e13bd1fc13be8e05af5cc84|
|package/src/delivery.rs|dd41471348c96a9c108849211c21c7f248ca3d77b6e3913ce178db49a070c755|
|package/src/lib.rs|4d41c7ad3c121186abe69681d11c9eaf7f2772da89d578917f98a909f902c205|
|package/src/tests/vectors.rs|53dcc111fc998244c4bc8804d4e9a97ad319222807af3cc9a073e8959dd9501f|
|package/src/tests.rs|abf8e60c9bb0aa45735be8ec8400f90895775cfc83f134854fb9cfa40d66ce09|
|package/tests/integration.rs|d72a2a68b02e0b8e8d7ebd7ab6e7058f5e3280db57f1810ac2c6365771656584|
|package/tests/public.rs|053014f3cf9ebaacefc4dfb3a46ddc2197ab18ca740268e6feba5bf5e0f547cb|
|root-Cargo.lock|85e965ebdbb6cd88b7e3f4f4baee421ac3e189fdf4cf30cfa0571ef3e7fb9a3e|
|root-Cargo.toml|1ced5dbff49aeb25f594cd96b8887b30f10ce7ca1d115372210aeeda70633e3b|
|template/README.md.j2|287c074f597097dc25b0fd9eb379047bce09e327f15fbb866dbba7fa63fd1ed1|

**Table (Local documentary identities)** · `tab:wdguide:memory-label-map`

|Consumer spelling|Destination and treatment|
|-----------------|-------------------------|
|``rec:home:scope``|Future package heading ``guide:wdguide:memory-crate``, minted only there|
|``sec:home:crypto``|(`cav:wdguide:memory-evidence`); no consumer crypto area minted|
|``rec:home:evidence``|(`verif:wdguide:memory-existing`)|
|``def:home:protected-verifier``|(`alg:wdguide:memory-credential-build`)|
|``def:home:named-delivery``|(`alg:wdguide:memory-receivers`) at the delivery module, AcquisitionError, both receivers and acquire_receivers; (`spec:wdguide:memory-delivery`) at DeliveryError, DeliveryFailure and both deliveries; (`alg:wdguide:memory-establish`) at Protection::for_credential|
|``def:home:checked-completion``|(`def:wdguide:memory-completion`), (`alg:wdguide:memory-complete`)|
|``cav:home:primitive-password``|(`cav:wdguide:memory-primitive-password`)|
|``cav:home:primitive-client``|(`cav:wdguide:memory-primitive-client`)|
|``cav:home:primitive-server``|(`cav:wdguide:memory-primitive-server`)|
|``cav:home:primitive-stored``|(`cav:wdguide:memory-primitive-stored`)|
|``cav:home:primitive-verifier``|(`cav:wdguide:memory-primitive-verifier`)|
|``claim:crypto:home-protections-and-erasure-are-observed``|(`claim:wdguide:memory-kernel-home`); bare source claim becomes a citation|
|``claim:crypto:home-acquisition-failures-erase-and-refuse``|(`claim:wdguide:memory-acquisition`); bare source claim becomes a citation|
|``claim:crypto:home-has-no-implicit-secret-observation``|(`claim:wdguide:memory-ownership`); bare source claim becomes a citation|
|``claim:crypto:home-public-boundary-requires-declared-budget``|(`claim:wdguide:memory-declared-budget`); bare source claim becomes a citation|
|``claim:crypto:home-lock-failure-never-degrades``|(`claim:wdguide:memory-kernel-limits`); bare source claim becomes a citation|
|``claim:crypto:home-identity-includes-the-held-namespace``|(`claim:wdguide:memory-namespace-identity`); bare source claim becomes a citation|
|``claim:crypto:home-has-no-deref-surface``|(`claim:wdguide:memory-no-deref`); bare source claim becomes a citation|
|``claim:crypto:home-drop-survives-descriptor-exhaustion``|(`claim:wdguide:memory-descriptor-exhaustion`); bare source claim becomes a citation|
|``claim:crypto:home-foreign-pid-never-touches-mapping``|(`claim:wdguide:memory-foreign-pid`); bare source claim becomes a citation|
|``claim:crypto:home-completion-orders-erasure-and-confirms-release``|(`claim:wdguide:memory-completion-controls`); bare source claim becomes a citation|
|``claim:crypto:home-completion-never-releases-twice``|(`claim:wdguide:memory-completion-repeat`); bare source claim becomes a citation|
|``claim:crypto:home-completion-errors-contain-no-private-bytes``|(`claim:wdguide:memory-completion-diagnostics`); bare source claim becomes a citation|
|``claim:crypto:protected-credentials-match-independent-vectors``|(`claim:wdguide:memory-credential-vectors`); bare source claim becomes a citation|
|``claim:crypto:protected-credentials-refuse-pairing-entropy-and-budget``|(`claim:wdguide:memory-credential-refusals`); bare source claim becomes a citation|
|``claim:crypto:protected-credential-errors-and-traces-contain-no-private-bytes``|(`claim:wdguide:memory-credential-diagnostics`); bare source claim becomes a citation|
|``claim:crypto:protected-delivery-accounts-every-write-outcome``|(`claim:wdguide:memory-write-outcomes`); bare source claim becomes a citation|
|``claim:crypto:delivery-errors-and-traces-contain-no-private-bytes``|(`claim:wdguide:memory-delivery-diagnostics`); bare source claim becomes a citation|
|``claim:crypto:receiver-acquisition-refuses-before-protection``|(`claim:wdguide:memory-receiver-protocol`); bare source claim becomes a citation|
|``claim:crypto:closed-standard-streams-are-restored-before-acquisition``|(`claim:wdguide:memory-closed-standard-streams`); bare source claim becomes a citation|
|``claim:crypto:named-receiver-validation-is-closed``|(`claim:wdguide:memory-receiver-validation`); bare source claim becomes a citation|
|``claim:crypto:typed-deliveries-preserve-the-two-protected-frames``|(`claim:wdguide:memory-protected-delivery`); bare source claim becomes a citation|
|``claim:crypto:delivery-refusal-retains-independent-completion``|(`claim:wdguide:memory-closed-reader`); bare source claim becomes a citation|

**Table (Imported citations and their local use)** · `tab:wdguide:memory-citations`

|Consumer-qualified spelling|Destination use|
|---------------------------|---------------|
|``[PEERNETWORK-amend:crypto:secret-home]``|Retain as consumer premise in prose; in moved source the CompletionError and Home::complete comments cite (`def:wdguide:memory-completion`) and the other eight comment citations cite (`def:wdguide:memory-owner`)|
|``[PEERNETWORK-amend:crypto:secret-home-dependencies]``|Retain consumer-only authority through (`cond:wdguide:memory-dependencies`)|
|``[PEERNETWORK-amend:lint:secret-home-unsafe]``|Retain consumer history/premises; local permission comes only from (`cond:wdguide:memory-site-admission`)|
|``[PEERNETWORK-amend:crypto:protected-verifier-residue]``|Retain conditional consumer evidence through (`cond:wdguide:memory-credential-evidence`)|
|``[PEERNETWORK-dec:observe:credential-packages]``|Retain consumer placement authority; local assignment is (`dec:wdesign:credential-boundary`)|
|``[PEERNETWORK-preview:design:credential-cuts]``|Retain consumer terminal-lifecycle context through (`cond:wdguide:memory-credential-evidence`)|
|``[PEERNETWORK-open:crypto:dependency-admission]``|Retain as a consumer hold, never discharged by local tests; local holds are (`gate:wdguide:memory-move`)|
|``[PEERNETWORK-verif:crypto:secret-home]``|Retain consumer obligation context; local finite controls are (`verif:wdguide:memory-existing`)|
|``[PEERNETWORK-cav:observe:secret-home-password-pipe]``|Moved source exit citation becomes (`cav:wdguide:memory-password-pipe`)|
|``[PEERNETWORK-cav:observe:secret-home-verifier-pipe]``|Moved source exit citation becomes (`cav:wdguide:memory-verifier-pipe`)|
|``[PEERNETWORK-cav:crypto:home-map]``|Reserve ``cav:wdguide:memory-site-map`` for its individual admission; source SAFETY citation changes only after that mint exists|
|``[PEERNETWORK-cav:crypto:home-advice]``|Reserve ``cav:wdguide:memory-site-advice`` for its individual admission; source SAFETY citation changes only after that mint exists|
|``[PEERNETWORK-cav:crypto:home-lock]``|Reserve ``cav:wdguide:memory-site-lock`` for its individual admission; source SAFETY citation changes only after that mint exists|
|``[PEERNETWORK-cav:crypto:home-bytes]``|Reserve ``cav:wdguide:memory-site-bytes`` for its individual admission; source SAFETY citation changes only after that mint exists|
|``[PEERNETWORK-cav:crypto:home-unlock]``|Reserve ``cav:wdguide:memory-site-unlock`` for its individual admission; source SAFETY citation changes only after that mint exists|
|``[PEERNETWORK-cav:crypto:home-unmap]``|Reserve ``cav:wdguide:memory-site-unmap`` for its individual admission; source SAFETY citation changes only after that mint exists|

**Specification (Observation without borrowed ownership claims)** · `spec:wdguide:memory-observation` Keep the existing instrumented boundaries, arguments and ret observations through constant/redacted representations and public sizes, budgets and outcomes. Replace instrument name and claim_label amend:crypto:secret-home with spec:wdguide:memory-observation, claim_owner PEERNETWORK with DESCRIPTORWALLET and execution_owner SECRETHOME with DESCRIPTORWALLET. These are local observation claims, not inherited consumer permissions. No subscriber, exporter, panic hook or byte formatting is added; acquisition still precedes descriptor-opening observation facilities as the consumer's first-act premise requires (`spec:wdesign:credential-delivery`), (`cav:wdguide:memory-evidence`).

**Table (All instrumented operations)** · `tab:wdguide:memory-observation`

|Source source_item|Destination source_item; all use the identity substitutions above|
|------------------|-----------------------------------------------------------------|
|Protection::for_credential|home::Protection::for_credential|
|Protection::establish|home::Protection::establish|
|Protection::generate|home::Protection::generate|
|Protection::import|home::Protection::import|
|Home::complete|home::Home::complete|
|Protection::credential|home::Protection::credential|
|Credential::complete|home::Credential::complete|
|delivery::Credential::deliver_password|home::delivery::Credential::deliver_password|
|delivery::Credential::deliver_verifier|home::delivery::Credential::deliver_verifier|

**Notation (Source marks and test identity)** · `ntn:wdguide:memory-marks` Use acute-accent source citations, for example ``(´def:wdguide:memory-owner´)``, and bare inventory documentation marks such as ``/// ´test:unit:kernel-home´`` immediately with the corresponding test documentation. Replace consumer claim mints with citations to the mapped local claims; never mint a guide label again in source. Every occurrence in source, tests and README is accounted for by these tables, with no ownerless consumer spelling left as a local claim (`ntn:wpractice:label-forms`), (`tab:wdguide:memory-label-map`).

**Table (All test identities and placements)** · `tab:wdguide:memory-tests`

|Consumer function and inventory label|Destination function and inventory label|
|-------------------------------------|----------------------------------------|
|tests::credential_vectors; ``test:unit:credential-vectors``|home::tests::credential_vectors; ``test:unit:credential-vectors``|
|tests::credential_refusals; ``test:unit:credential-refusals``|home::tests::credential_refusals; ``test:unit:credential-refusals``|
|tests::credential_diagnostics; ``test:unit:credential-diagnostics``|home::tests::credential_diagnostics; ``test:unit:credential-diagnostics``|
|tests::completion_controls; ``test:unit:completion-controls``|home::tests::completion_controls; ``test:unit:completion-controls``|
|tests::completion_repeat; ``test:unit:completion-repeat``|home::tests::completion_repeat; ``test:unit:completion-repeat``|
|tests::null_mapping_refuses_bytes; ``test:unit:null-mapping-refuses-bytes``|home::tests::null_mapping_refuses_bytes; ``test:unit:null-mapping-refuses-bytes``|
|tests::completion_diagnostics; ``test:unit:completion-diagnostics``|home::tests::completion_diagnostics; ``test:unit:completion-diagnostics``|
|tests::kernel_home; ``test:unit:kernel-home``|home::tests::kernel_home; ``test:unit:kernel-home``|
|tests::acquisition; ``test:unit:acquisition``|home::tests::acquisition; ``test:unit:acquisition``|
|tests::ownership; ``test:unit:ownership``|home::tests::ownership; ``test:unit:ownership``|
|tests::namespace_identity; ``test:unit:namespace-identity``|home::tests::namespace_identity; ``test:unit:namespace-identity``|
|tests::no_deref; ``test:unit:no-deref``|home::tests::no_deref; ``test:unit:no-deref``|
|tests::descriptor_exhaustion; ``test:unit:descriptor-exhaustion``|home::tests::descriptor_exhaustion; ``test:unit:descriptor-exhaustion``|
|tests::foreign_pid; ``test:unit:foreign-pid``|home::tests::foreign_pid; ``test:unit:foreign-pid``|
|delivery::tests::write_outcomes; ``test:unit:write-outcomes``|home::delivery::tests::write_outcomes; ``test:unit:write-outcomes``|
|delivery::tests::diagnostics; ``test:unit:diagnostics``|home::delivery::tests::diagnostics; ``test:unit:diagnostics``|
|delivery::tests::protocol; ``test:unit:protocol``|home::delivery::tests::protocol; ``test:unit:protocol``|
|delivery::tests::closed_standard_streams; ``test:unit:closed-standard-streams``|home::delivery::tests::closed_standard_streams; ``test:unit:closed-standard-streams``|
|delivery::tests::validation; ``test:unit:validation``|home::delivery::tests::validation; ``test:unit:validation``|
|delivery::tests::protected_delivery; ``test:unit:protected-delivery``|home::delivery::tests::protected_delivery; ``test:unit:protected-delivery``|
|delivery::tests::closed_reader; ``test:unit:closed-reader``|home::delivery::tests::closed_reader; ``test:unit:closed-reader``|
|declared_budget; ``test:integration:declared-budget``|home::tests::declared_budget; ``test:unit:declared-budget``|
|kernel_limits; ``test:integration:kernel-limits``|home::tests::kernel_limits; ``test:unit:kernel-limits``|

**Table (Harness registration reconciliation)** · `tab:wdguide:memory-harness`

|Consumer registration|Local destination|
|---------------------|-----------------|
|pn-secret-home-rust; secret-home-1|wallet-secret-memory built-in Rust harness; no imported implementation registry|
|pn-secret-home::unit|The 21 source unit tests at their mapped home paths, including null_mapping_refuses_bytes omitted by the old roster|
|pn-secret-home::public|declared_budget relocated to home::tests; public-surface controls additionally follow (`verif:wdguide:memory-surface`)|
|pn-secret-home::integration|kernel_limits relocated to home::tests with its isolated child control retained|

**Convention (Consumer reconciliation is part of landing)** · `conv:wdguide:memory-names` Rename the package and Rust crate to wallet-secret-memory and wallet_secret_memory, and its arithmetic dependency to wallet-credential-derivation and wallet_credential_derivation. The consumer reconciles every record, observation claim, claim inventory entry and harness registration naming a moved identity with its replacement or explicit retirement, including the tables here, its caller census, unsafe inventory and pin admission. No local guide edit performs that consumer work or authorizes an old owner claim to survive the move. Preserve test environment-variable strings as private fixture protocol, not execution-owner claims (`conv:wdguide:derivation-names`), (`dec:wframe:joint-moves`), (`open:wdesign:shared-boundary`).

**Table (Closed difference set and owed evidence)** · `tab:wdguide:memory-differences`

|Difference|Permitted substitution or new text|Evidence owed|
|----------|----------------------------------|-------------|
|Package and manifest|Destination package, explicit version/inheritance/lints; exact local dependency declarations|Manifest, closure and provenance audit|
|Lint posture|The consumer's workspace lint table and its clippy disallowed-methods configuration do not move; this workspace's lints apply, and the two allow(clippy::disallowed_methods) attributes on the deliveries become inert|Review that only the two deliveries write protected bytes under (`spec:wdguide:memory-delivery`); any local method restriction is a separate practice decision|
|Source placement|lib.rs implementation becomes home.rs; delivery and tests nest under home; crate:: private references become crate::home:: references|Forward item comparison and module compilation|
|Role facade|New credential facade and root re-exports; Home/Staging/generate/import/complete visibility narrowed as tabled; item-local test-only dead-code expectations on generate, import and Staging|External surface controls; no byte accessor; each expectation fails when a non-test caller appears|
|Arithmetic path|pn_credential_derivation becomes wallet_credential_derivation|Forward comparison and shared arithmetic evidence|
|Private completion|Ownership becomes OwnershipRefused; unlock/unmap fields become unlock_failed/unmap_failed; matching patterns and exact Debug expectations follow, not boolean values|Full completion cases and representation comparison|
|Identity|All mapped documentation, test claim, span and owner substitutions|Label gate and complete mapping comparison|
|Test placement|External imports become private-module imports; child --exact filters gain home:: or home::delivery::, and kernel_limits becomes home::tests::kernel_limits; declared_budget gains a child_case wrapper; two integration inventory marks become unit|All 23 tests discovered and executed; assertions preserved; declared_budget declares its budget first in a fresh process|
|README and harness|Local labelled README, no template generator or registry|Paragraph/label examination and case reconciliation|
|Socket bridge|New sealed module and feature, only to the designed extent|Lower callable contract adopted in (`dec:wdesign:primitive-access-admission`); conditional signatures in (`sig:wdguide:memory-key-transfer`); implementation authorized only within the joint landing under (`gate:wdguide:memory-key-implementation`); real transfer evidence held|
|Wallet-key access|New implementation within the joint landing only|Contract adopted in (`dec:wdesign:primitive-access-admission`); conditional wallet_key signatures and custody use in (`guide:wdguide:memory-wallet-key`) and (`guide:wdguide:custody-execution`); construction authorized within the joint landing, with representation and production-use conditions retained under (`gate:wdguide:memory-key-implementation`)|

**Specification (Destination README)** · `spec:wdguide:memory-readme` The future package README mints only guide:wdguide:memory-crate as its heading and distinct memory-crate-prefixed prose labels for scope, protected roles, public surface, holds and evidence, each citing this guide rather than copying consumer mints. Its source material is the supplied README/template; do not copy template generation or claim local regeneration. It distinguishes moved evidence from new bridge work and names no implemented production wallet executor until the held connection exists (`def:wdguide:memory-scope`), (`gate:wdguide:memory-move`).
