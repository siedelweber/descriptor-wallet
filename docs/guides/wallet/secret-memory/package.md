# Fix the package and closed surface · `guide:wdguide:memory-package`

**Specification (Destination manifest)** · `spec:wdguide:memory-manifest` At the authorized move use packages/wallet-secret-memory/, package name wallet-secret-memory, explicit version 0.1.0 and description "Owned locked Linux mappings for secret material". Inherit edition, license and publish from the workspace, declare [lints] workspace = true, and omit authors in favor of repository commit provenance. Add only the workspace member; dependencies belong in this package's manifest. The source root selects edition 2024 and AGPL-3.0-only; a mismatch at re-pin is governed by (`cond:wdguide:memory-repin`). The rolling nightly with rustfmt and clippy remains unchanged (`dec:wpractice:code-home`).

**Convention (Private parent, closed public roles)** · `conv:wdguide:memory-modules` Use private src/home.rs for the mapping implementation, with private delivery at src/home/delivery.rs and a public credential facade at src/home/credential.rs. The facade re-exports only OperationsProtection, OperationsCredential, CredentialError and the named acquisition/delivery types and function from its private parent and delivery sibling; credential implementations remain colocated with the private mapping operations, without publishing a byte accessor. lib.rs re-exports home::Error and the public credential module; no generic Protection, Home, Staging or completion-error re-export is restored. Keep tests with the private owning modules, including vectors, and keep the external operations kernel-limit test external. Reserve the public socket module for the designed sealed bridge (`cond:wdguide:memory-transfer-access`). This refinement preserves the one mapping owner and closed role operations of (`dec:wdesign:memory-placement`), (`dec:wdesign:credential-boundary`). The separate wallet_key declarations in (`conv:wdguide:memory-key-types`) retain their adopted contract and artifact conditions; they reach the private Protection only through the crate-only path and KeyProtection handle of (`spec:wdguide:memory-key-protection`) when constructed within (`gate:wdguide:memory-key-implementation`). It grants no wallet-key access to the credential facade.

**Signature (Protection entry points)** · `sig:wdguide:memory-protection` Keep credential::OperationsProtection::for_credential() -> Result<Self, Error>, with private fields and constant Debug text OperationsProtection. It delegates to private Protection::for_credential and establish; neither generic establishment nor a generic Protection handle is exported through the moved credential facade. Error retains Debug, Clone, Copy, PartialEq and Eq and the variants Platform, Protection, Budget, Mapping, Advice, Lock, Entropy, Size and Process, with no dependency diagnostic or Display implementation. Wallet-key acquisition takes its own KeyProtection under (`spec:wdguide:memory-key-protection`), not this operations-only type. Wallet-thread verification remains under (`open:wdguide:signing-bootstrap`), following (`alg:wdesign:memory-budget`).

**Signature (Credential entry points)** · `sig:wdguide:memory-credential` Expose credential::OperationsCredential, CredentialError, AcquisitionError, DeliveryError, DeliveryFailure, PasswordReceiver, VerifierReceiver and acquire_receivers beside OperationsProtection. Retain OperationsProtection::credential(&self) -> Result<credential::OperationsCredential, credential::CredentialError>, acquire_receivers() -> Result<(PasswordReceiver, VerifierReceiver), AcquisitionError>, OperationsCredential::deliver_password(&mut self, receiver: PasswordReceiver) -> Result<usize, DeliveryError>, OperationsCredential::deliver_verifier(&mut self, receiver: VerifierReceiver) -> Result<usize, DeliveryError> and OperationsCredential::complete(self) -> Result<(), CredentialError>. The receiver arguments are owned, not borrowed or replaceable by File, and no public constructor exposes them. OperationsCredential retains the constant Debug text OperationsCredential([REDACTED]); receiver Debug remains constant. No Clone, Copy, Display, Deref, conversion or byte-view implementation is added to those opaque handles (`spec:wdesign:credential-delivery`).

**Definition (Credential failure vocabulary)** · `def:wdguide:memory-errors` CredentialError keeps Home(Error), Derivation, Pairing and Completion; AcquisitionError keeps Missing, Additional, NameMismatch, InvalidConvention, Unavailable and ReceiverInvalid; DeliveryFailure keeps Home, ZeroProgress, ClosedReader and Write. DeliveryError keeps public accepted: usize and kind: DeliveryFailure. These four error types retain Clone, Copy, Debug, Eq and PartialEq, and their existing Display and std::error::Error implementations where present: CredentialError, AcquisitionError and DeliveryError have fixed Display and no nested source; DeliveryFailure has neither added implementation. Preserve the source's exact strings and conversions, except the separately enumerated private completion rename in (`def:wdguide:memory-completion`). Accepted progress is not proof of receiver completion or durable custody (`spec:wdesign:credential-delivery`).

**Table (Every existing public item)** · `tab:wdguide:memory-public-differences`

|Consumer handover item|Treatment|Destination and reason|
|----------------------|---------|----------------------|
|Error and all nine variants|kept|Root Error; unchanged closed mapping causes|
|OperationsProtection|kept|credential::OperationsProtection; opaque two-page credential establishment|
|OperationsProtection::for_credential|kept|Same signature and behavior; no arbitrary budget argument|
|OperationsProtection::credential|kept|Same operation; return credential::OperationsCredential|
|Protection and establish/for_credential/credential|kept private|Private home implementation; former generic public surface is not restored; wallet_key's crate-only access follows (`spec:wdguide:memory-key-protection`)|
|Staging, acquire, Debug and Drop|kept private and test-only|Preserve exact cfg(test); no production ordinary-buffer staging|
|Protection::generate and import|kept private and test-only|Preserve exact cfg(test); no public acquisition or import|
|Home and Home::complete|kept private|One private mapping owner and checked completion|
|CompletionError and variants|kept private|Ownership becomes OwnershipRefused; fields become unlock_failed and unmap_failed|
|OperationsCredential|kept|credential::OperationsCredential; opaque two-home handle|
|CredentialError and variants|kept|credential::CredentialError|
|PasswordReceiver|kept|credential::PasswordReceiver; private constructor|
|VerifierReceiver|kept|credential::VerifierReceiver; private constructor|
|AcquisitionError and variants|kept|credential::AcquisitionError|
|acquire_receivers|kept|credential::acquire_receivers|
|DeliveryError and public fields|kept|credential::DeliveryError|
|DeliveryFailure and variants|kept|credential::DeliveryFailure|
|OperationsCredential::deliver_password|kept|Same closed owned-receiver method|
|OperationsCredential::deliver_verifier|kept|Same closed owned-receiver method|
|OperationsCredential::complete|kept|Same both-home checked completion|
|Former Credential name|not moved|The handover uses OperationsCredential, including its constant Debug text; no compatibility alias|

**Argument (Retain private controls without admitting staging)** · `arg:wdguide:memory-private-support` The handover already makes generate, import and Staging private and exact-test-only; preserve those cfg(test) boundaries, not the former guide's proposed dead-code expectations or production staging. declared_budget already resides in src/tests.rs and uses child_case so its declaration comes first in a fresh process; keep its assertions, child isolation and fixture bytes while changing the filter to home::tests::declared_budget. tests/public.rs has been removed without losing that control. kernel_limits now tests OperationsProtection and OperationsCredential through the public facade, so keep it in tests/integration.rs, retain its child filter and test:integration label, and change only the crate/module import path. Its Lock refusal is wrapped in CredentialError::Home, and its repeat for_credential checks Budget after the lowered limit. These preservation paths require (`verif:wdguide:memory-surface`); no production caller may infer protected backing from test-only Staging (`fact:wdesign:private-access`).

**Table (Direct dependency roots)** · `tab:wdguide:memory-dependencies`

|Root|Destination selection before local admission|
|----|--------------------------------------------|
|rustix|=1.1.6; default features enabled; mm and process|
|zeroize|=1.9.1; default-features = false|
|getrandom|=0.4.3; default-features = false|
|tracing|=0.1.44; existing defaults retained, std and attributes explicit|
|wallet-credential-derivation|Path ../wallet-credential-derivation; authorized joint arithmetic move|
|tokio|Optional, default-disabled tokio-transfer feature; exact version and required features still held|

**Condition (Local dependency admission)** · `cond:wdguide:memory-dependencies` The first four roots reproduce the source manifest and lock selection and the consumer's scoped admission (`[PEERNETWORK-amend:crypto:secret-home-dependencies]`); the arithmetic edge replaces pn-credential-derivation under (`dec:wdesign:credential-boundary`). No dependency source has been audited for this move. The work that first uses them must audit and admit its package-scoped versions, features, archives and checksums, used interfaces, transitives, build scripts and procedural-macro expansion, including tracing, under (`dec:wpractice:code-home`) and (`cav:wpractice:dependency-unsafe`). Compare against the source package closure, not the workspace feature union, and select the source lockfile's version for every package of that closure; any version that cannot match returns to both owners under (`cond:wdguide:memory-repin`). The guide admits no dependency unsafe by listing a root. The handover comparison in (`fact:wdguide:memory-dependency-comparison`) and (`tab:wdguide:memory-locked-closure`) records unchanged locked versions, sources, checksums and edges for both moved packages; this is not a feature-resolved build or audit.

**Condition (Tokio is additional evidence)** · `cond:wdguide:memory-tokio` The default-disabled tokio-transfer feature enables the optional Tokio dependency and only its concrete socket-half implementations. Exact version, features, archive and used-interface evidence remain for the integrating work to admit locally and on the consumer side under (`open:wwallet:custody-design`). The operations-credential side does not enable that feature; a combined feature union does not admit Tokio use by it. No consumer support crate or socket enum is introduced, and no native binding is a dependency of this guide's moved mapping or credential portion (`schema:wdesign:socket-halves`), (`open:wdesign:native-artifact`).

**Fact (Handover dependency comparison)** · `fact:wdguide:memory-dependency-comparison` Parsing both root lockfiles and following dependency edges from pn-secret-home and pn-credential-derivation finds respectively 37 and 27 reachable package records, including the roots and the local arithmetic edge. All records compare equal, including versions, sources, checksums and dependency lists; neither closure adds, removes or upgrades a package. The package manifests and inherited rustix, zeroize, getrandom, tracing and sha2 declarations also compare equal. The root files changed for other workspace users, including the crypto and pn-common cuts; neither moved package reaches a pn-common support crate or a native curve crate. The table records the 35 external records reachable from secret-home, of which 26 are also reachable from derivation. A lockfile graph includes optional and target-specific edges and does not establish the package-scoped active feature set; the move still supplies that audit under (`cond:wdguide:memory-dependencies`), (`req:wdguide:derivation-dependency-audit`).

**Table (Unchanged handover locked closure)** · `tab:wdguide:memory-locked-closure`

|Package|Version at both pins|Also in derivation closure|
|-------|--------------------|--------------------------|
|base64|0.23.1|Yes|
|bitflags|2.13.2|No|
|block-buffer|0.12.1|Yes|
|cfg-if|1.0.5|Yes|
|cmov|0.5.4|Yes|
|const-oid|0.10.2|Yes|
|cpufeatures|0.3.1|Yes|
|crypto-common|0.2.2|Yes|
|ctutils|0.4.5|Yes|
|digest|0.11.3|Yes|
|errno|0.3.14|No|
|getrandom|0.4.3|No|
|hmac|0.13.0|Yes|
|hybrid-array|0.4.15|Yes|
|libc|0.2.191|Yes|
|linux-raw-sys|0.12.1|No|
|once_cell|1.21.4|Yes|
|pbkdf2|0.13.0|Yes|
|pin-project-lite|0.2.17|Yes|
|proc-macro2|1.0.107|Yes|
|quote|1.0.47|Yes|
|r-efi|6.0.0|No|
|rand_core|0.10.1|No|
|rustix|1.1.6|No|
|sha2|0.11.1|Yes|
|syn|2.0.119|Yes|
|tracing|0.1.44|Yes|
|tracing-attributes|0.1.31|Yes|
|tracing-core|0.1.36|Yes|
|typenum|1.20.1|Yes|
|unicode-ident|1.0.27|Yes|
|valuable|0.1.1|Yes|
|windows-link|0.2.1|No|
|windows-sys|0.61.2|No|
|zeroize|1.9.1|Yes|
