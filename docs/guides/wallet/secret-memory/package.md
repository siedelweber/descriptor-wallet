# Fix the package and closed surface · `guide:wdguide:memory-package`

**Specification (Destination manifest)** · `spec:wdguide:memory-manifest` At the authorized move use packages/wallet-secret-memory/, package name wallet-secret-memory, explicit version 0.1.0 and description "Owned locked Linux mappings for secret material". Inherit edition, license and publish from the workspace, declare [lints] workspace = true, and omit authors in favor of repository commit provenance. Add only the workspace member; dependencies belong in this package's manifest. The source root selects edition 2024 and AGPL-3.0-only; a mismatch at re-pin is governed by (`cond:wdguide:memory-repin`). The rolling nightly with rustfmt and clippy remains unchanged (`dec:wpractice:code-home`).

**Convention (Private parent, closed public roles)** · `conv:wdguide:memory-modules` Use private src/home.rs for the mapping implementation, with private delivery at src/home/delivery.rs and a public credential facade at src/home/credential.rs. The facade re-exports only Credential, CredentialError and the named acquisition/delivery types and function from its private parent and delivery sibling; credential implementations remain colocated with the private mapping operations, preserving the existing private access without publishing a byte accessor. lib.rs re-exports only home::Protection and home::Error, and the public credential module; no Home, Staging or completion-error re-export remains. Reserve the public socket module for the designed sealed bridge, whose incomplete production connection stays held by (`cond:wdguide:memory-transfer-access`). Keep tests with the private owning modules, including the vector module. This module refinement preserves the one mapping owner and closed role operations of (`dec:wdesign:memory-placement`), (`dec:wdesign:credential-boundary`). That roster fixes the moved credential portion; the conditional wallet_key module in (`conv:wdguide:memory-key-types`) is a separate extension. The wallet_key boundary, opaque roles and completion meaning are adopted in (`dec:wdesign:primitive-access-admission`); conditional Rust signatures and custody use are specified in (`guide:wdguide:memory-wallet-key`) and (`guide:wdguide:custody-execution`), with the artifact-dependent representation still held by (`open:wdesign:primitive-access`). The separate wallet_key extension is authorized for construction within the joint landing under (`gate:wdguide:memory-key-implementation`); this does not add wallet-key access to the credential facade.

**Signature (Protection entry points)** · `sig:wdguide:memory-protection` Keep Protection::establish(budget: usize) -> Result<Self, Error> and Protection::for_credential() -> Result<Self, Error>, with constant Debug and no public fields. Error retains Debug, Clone, Copy, PartialEq and Eq and the variants Platform, Protection, Budget, Mapping, Advice, Lock, Entropy, Size and Process; it gains no dependency diagnostic or Display implementation. These are the existing process-establishment operations, not a new WalletBootstrap constructor or a protection certificate for production assembly. Verification on the wallet thread remains the held bootstrap connection of (`open:wdguide:signing-bootstrap`), following (`alg:wdesign:memory-budget`).

**Signature (Credential entry points)** · `sig:wdguide:memory-credential` Expose credential::Credential, CredentialError, AcquisitionError, DeliveryError, DeliveryFailure, PasswordReceiver, VerifierReceiver and acquire_receivers. Retain Protection::credential(&self) -> Result<credential::Credential, credential::CredentialError>, acquire_receivers() -> Result<(PasswordReceiver, VerifierReceiver), AcquisitionError>, Credential::deliver_password(&mut self, receiver: PasswordReceiver) -> Result<usize, DeliveryError>, Credential::deliver_verifier(&mut self, receiver: VerifierReceiver) -> Result<usize, DeliveryError> and Credential::complete(self) -> Result<(), CredentialError>. The receiver arguments are owned, not borrowed or replaceable by File, and no public constructor exposes them. Credential and receiver Debug remain constant; no Clone, Copy, Display, Deref, conversion or byte-view implementation is added to those opaque handles (`spec:wdesign:credential-delivery`).

**Definition (Credential failure vocabulary)** · `def:wdguide:memory-errors` CredentialError keeps Home(Error), Derivation, Pairing and Completion; AcquisitionError keeps Missing, Additional, NameMismatch, InvalidConvention, Unavailable and ReceiverInvalid; DeliveryFailure keeps Home, ZeroProgress, ClosedReader and Write. DeliveryError keeps public accepted: usize and kind: DeliveryFailure. These four error types retain Clone, Copy, Debug, Eq and PartialEq, and their existing Display and std::error::Error implementations where present: CredentialError, AcquisitionError and DeliveryError have fixed Display and no nested source; DeliveryFailure has neither added implementation. Preserve the source's exact strings and conversions, except the separately enumerated private completion rename in (`def:wdguide:memory-completion`). Accepted progress is not proof of receiver completion or durable custody (`spec:wdesign:credential-delivery`).

**Table (Every existing public item)** · `tab:wdguide:memory-public-differences`

|Consumer public item|Treatment|Destination and reason|
|--------------------|---------|----------------------|
|Error and all nine variants|kept|Root Error; unchanged closed mapping causes|
|Protection|kept|Root Protection; opaque establishment handle|
|Protection::establish|kept|Same signature and behavior|
|Protection::for_credential|kept|Same two-page establishment operation|
|Protection::credential|kept|Same operation; return type lives in credential|
|Staging|made private|Private home test/import support only; never protected backing evidence|
|Staging::acquire|made private|Private ordinary-buffer helper; no production wallet restoration route|
|Protection::generate|made private|Private mechanism operation; no arbitrary public acquisition|
|Protection::import|made private|Private support, not a public storage or key import|
|Home|made private|One private mapping owner|
|Home::complete|made private|Same checked completion with explicit failure polarity|
|CompletionError and variants|made private|Ownership becomes OwnershipRefused; cleanup fields become unlock_failed and unmap_failed|
|Credential|kept|credential::Credential, opaque two-home handle|
|CredentialError and variants|kept|credential::CredentialError|
|PasswordReceiver|kept|credential::PasswordReceiver, private constructor|
|VerifierReceiver|kept|credential::VerifierReceiver, private constructor|
|AcquisitionError and variants|kept|credential::AcquisitionError|
|acquire_receivers|kept|credential::acquire_receivers|
|DeliveryError and both public fields|kept|credential::DeliveryError|
|DeliveryFailure and variants|kept|credential::DeliveryFailure|
|Credential::deliver_password|kept|Same closed owned-receiver method|
|Credential::deliver_verifier|kept|Same closed owned-receiver method|
|Credential::complete|kept|Same both-home checked completion|

**Argument (Retain private controls without admitting staging)** · `arg:wdguide:memory-private-support` Making generate, import and Staging private retains their existing finite acquisition and erasure controls without admitting their ordinary-buffer interface to a consumer. The external declared_budget test must move inside the private home test module because it exercises import; its assertions and fixture bytes remain. Its separate test binary gave it a fresh process in which its own declaration came first, so the relocated test runs as a child-process case through the module's existing child_case helper rather than beside the serialized unit tests that establish and fill the same 65,536-byte budget. kernel_limits likewise becomes an internal child-process control of the private generator, with child filter home::tests::kernel_limits. Because generate, import and Staging then have no caller outside tests, each carries an item-local cfg_attr(not(test), expect(dead_code, reason = ...)) that fails once a held wallet-key operation uses it. Those test relocations require the changed-surface evidence of (`verif:wdguide:memory-surface`); no production caller may infer protected backing from Staging (`fact:wdesign:private-access`).

**Table (Direct dependency roots)** · `tab:wdguide:memory-dependencies`

|Root|Destination selection before local admission|
|----|--------------------------------------------|
|rustix|=1.1.6; default features enabled; mm and process|
|zeroize|=1.9.1; default-features = false|
|getrandom|=0.4.3; default-features = false|
|tracing|=0.1.44; existing defaults retained, std and attributes explicit|
|wallet-credential-derivation|Path ../wallet-credential-derivation; authorized joint arithmetic move|
|tokio|Optional, default-disabled tokio-transfer feature; exact version and required features still held|

**Condition (Local dependency admission)** · `cond:wdguide:memory-dependencies` The first four roots reproduce the source manifest and lock selection and the consumer's scoped admission (`[PEERNETWORK-amend:crypto:secret-home-dependencies]`); the arithmetic edge replaces pn-credential-derivation under (`dec:wdesign:credential-boundary`). No dependency source has been audited for this move. The work that first uses them must audit and admit its package-scoped versions, features, archives and checksums, used interfaces, transitives, build scripts and procedural-macro expansion, including tracing, under (`dec:wpractice:code-home`) and (`cav:wpractice:dependency-unsafe`). Compare against the source package closure, not the workspace feature union, and select the source lockfile's version for every package of that closure; any version that cannot match returns to both owners under (`cond:wdguide:memory-repin`). The guide admits no dependency unsafe by listing a root.

**Condition (Tokio is additional evidence)** · `cond:wdguide:memory-tokio` The default-disabled tokio-transfer feature enables the optional Tokio dependency and only its concrete socket-half implementations. Exact version, features, archive and used-interface evidence remain for the integrating work to admit locally and on the consumer side under (`open:wwallet:custody-design`). The operations-credential side does not enable that feature; a combined feature union does not admit Tokio use by it. No consumer support crate or socket enum is introduced, and no native binding is a dependency of this guide's moved mapping or credential portion (`schema:wdesign:socket-halves`), (`open:wdesign:native-artifact`).
