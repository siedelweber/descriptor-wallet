# Fix the package and closed surface · `guide:wdguide:memory-package`

**Specification (Destination manifest)** · `spec:wdguide:memory-manifest` At the authorized move use packages/wallet-secret-memory/, package name wallet-secret-memory, explicit version 0.1.0 and description "Owned locked Linux mappings for secret material". Inherit edition, license and publish from the workspace, declare [lints] workspace = true, and omit authors in favor of repository commit provenance. Add only the workspace member; dependencies belong in this package's manifest. The source root selects edition 2024 and AGPL-3.0-only; a mismatch at re-pin is governed by (`cond:wdguide:memory-repin`). The rolling nightly with rustfmt and clippy remains unchanged (`dec:wpractice:code-home`).

**Convention (Private parent, closed public roles)** · `conv:wdguide:memory-modules` Use private src/home.rs for the mapping implementation, with private delivery at src/home/delivery.rs and a public credential facade at src/home/credential.rs. The facade re-exports only OperationsProtection, OperationsCredential, CredentialError and the named acquisition/delivery types and function from its private parent and delivery sibling; credential implementations remain colocated with the private mapping operations, without publishing a byte accessor. lib.rs re-exports home::Error and the public credential module; no generic Protection, Home, Staging or completion-error re-export is restored. Keep tests with the private owning modules, including vectors, and keep the external operations kernel-limit test external. Reserve the public socket module for the designed sealed bridge (`cond:wdguide:memory-transfer-access`). This refinement preserves the one mapping owner and closed role operations of (`dec:wdesign:memory-placement`), (`dec:wdesign:credential-boundary`). The separate wallet_key declarations in (`conv:wdguide:memory-key-types`) retain their adopted contract and artifact conditions; they reach the private Protection only through the crate-only path and KeyProtection handle of (`spec:wdguide:memory-key-protection`) when constructed within (`gate:wdguide:memory-key-implementation`). It grants no wallet-key access to the credential facade.

**Signature (Protection entry points)** · `sig:wdguide:memory-protection` Keep credential::OperationsProtection::for_credential() -> Result<Self, Error>, with private fields and constant Debug text OperationsProtection. It delegates to private Protection::for_credential and establish; neither generic establishment nor a generic Protection handle is exported through the moved credential facade. Error retains Debug, Clone, Copy, PartialEq and Eq and the variants Platform, Protection, Budget, Mapping, Advice, Lock, Entropy, Size and Process, with no dependency diagnostic or Display implementation. Wallet-key acquisition takes its own KeyProtection under (`spec:wdguide:memory-key-protection`), not this operations-only type. Wallet-thread verification remains under (`open:wdguide:signing-bootstrap`), following (`alg:wdesign:memory-budget`). The separately admitted construction-only entry is wallet_key::establish_agreement_construction(layout: &NativeLayout) -> Result<(), Error>, bounded by (`dec:wdguide:agreement-construction-protection-admission`); it establishes only the privately computed workspace-plus-scalar-plus-result sum, with each charge required to equal one runtime page, and returns no handle. It accepts no budget selector and exports no accounting; OperationsProtection, for_credential, the operations facade and production bootstrap remain unchanged.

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

**Condition (Local dependency admission)** · `cond:wdguide:memory-dependencies` The first four roots reproduce the source manifest and lock selection and the consumer's scoped admission (`[PEERNETWORK-amend:crypto:secret-home-dependencies]`); the arithmetic edge replaces pn-credential-derivation under (`dec:wdesign:credential-boundary`). The package-scoped source audit now stands in (`fact:wdguide:memory-dependency-audit`); the work that first uses these dependencies must examine it and admit the selected versions, features, archives and checksums, used interfaces, transitives, build scripts and procedural-macro expansion, including tracing, under (`dec:wpractice:code-home`) and (`cav:wpractice:dependency-unsafe`). Compare against the source package closure, not the workspace feature union, and select the source lockfile's version for every package of that closure; any version that cannot match returns to joint admission under (`cond:wdguide:memory-repin`). The guide admits no dependency unsafe by listing a root. The handover comparison in (`fact:wdguide:memory-dependency-comparison`) and (`tab:wdguide:memory-locked-closure`) records unchanged locked versions, sources, checksums and edges for both moved packages; this is not a feature-resolved build or audit.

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

**Fact (Handover secret-home dependency source audit)** · `fact:wdguide:memory-dependency-audit` From the SHA-256-verified handover archive `8fb7574542bfaa0c266ee3c7a2b6c5ec8215f0c20efacf68c8c23d9e554e5faa`, `cargo tree -p pn-secret-home -e normal,build --locked --target x86_64-unknown-linux-gnu` with features displayed and `cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu` resolve the 30 active records below: two local path packages and 28 crates.io packages. Every active version and source matches the handover lockfile, and SHA-256 of every active registry archive equals its locked checksum; there is no version mismatch. Compared with (`tab:wdguide:memory-locked-closure`), const-oid (digest optional OID), errno (rustix's unused alternate backend), r-efi (UEFI), rand_core (getrandom's optional interface), valuable (tracing's unstable optional feature), windows-link and windows-sys (Windows targets) are locked but inactive; optional Tokio is outside this default-feature closure and remains held by (`cond:wdguide:memory-tokio`). Active build scripts are getrandom's sanitizer cfg check, libc's target/compiler cfg selection, proc-macro2's compiler capability probes, quote's compiler-version cfg, and rustix's backend and compiler probes. libc, proc-macro2, quote and rustix run the configured Rust compiler to read its version or to compile probe snippets under OUT_DIR, libc, proc-macro2 and rustix through RUSTC_WRAPPER when it is set; none compiles C, uses the network or reads outside its package, OUT_DIR and its environment. The active procedural macro is tracing-attributes::instrument, built through syn, quote and proc-macro2. Expansion of production `#[instrument]` methods passes `&self` and receiver references to `tracing::field::debug`, plus fixed owner fields and content-free return classes; the relevant Debug implementations are constant and expansion formats no protected bytes; a subscriber receives these fields only through Debug visitation, so it can observe those strings but not protected bytes. The event and return recording code uses tracing and tracing-core; tracing-core's callsite/dispatcher unsafe relies on static metadata lifetime and synchronized registration, while syn's build-time cursor pointer operations rely on its retained token buffer and proc-macro2's fallback pointer read relies on single ownership of its token value. The package calls rustix `mm::{mmap_anonymous,madvise,mlock,munlock,munmap}` and `process::{getpid,pidfd_open,pidfd_getfd,getrlimit,setrlimit,dumpable_behavior,set_dumpable_behavior}`: rustix's `src/mm` and `src/process` wrappers reach `src/backend/linux_raw/{mm,process}/syscalls.rs`, whose unsafe syscall assembly, returned pointers and descriptor ownership require the caller's live mapping pointer and full length, valid process handles, kernel ABI and result conversion; `getrlimit` and `setrlimit` pass a local `rlimit64` to `prlimit64`, and `getrlimit` reads it as initialized after the call. The two dumpable calls instead go through `src/process/prctl.rs` to the unsafe `prctl` of `src/backend/linux_raw/prctl/syscalls.rs`, passing only the integer `PR_GET_DUMPABLE` or `PR_SET_DUMPABLE` option and value, whose premise is that neither option dereferences an argument. `getrandom::fill` reaches `src/backends/linux_android_with_fallback.rs`, using unsafe `dlsym`, function-pointer conversion and libc getrandom, or its `/dev/urandom` fallback; the premise is a valid writable destination, a libc `getrandom` symbol with the declared C signature and the selected kernel interface. The `/dev/urandom` fallback runs only when that symbol is absent or reports ENOSYS; it caches its descriptor in a process-wide static that no other code may close. `zeroize::Zeroize` reaches volatile writes in `zeroize/src/lib.rs`, requiring live exclusive storage; it does not erase prior copies or registers. Protected credential arithmetic reaches the separately recorded (`fact:wdguide:derivation-dependency-audit`). This is source and expansion evidence, not proof of dependency soundness, kernel behavior, physical erasure, subscriber behavior or production custody. Dependency unsafe belongs to dependency admission, not the first-party site inventory (`cav:wpractice:dependency-unsafe`), (`cav:wpractice:unsafe-check-limit`); admission remains with the code that first uses these dependencies (`dec:wpractice:code-home`).

**Table (Active secret-home package closure)** · `tab:wdguide:memory-active-dependencies`

|Package|Version|Source / lock checksum|Active features|
|-------|-------|----------------------|---------------|
|base64|0.23.1|crates.io `ac07cdecf99051d9a5238b80f35af32cdeba5b336e55d957b318b50137e18da5`|none|
|bitflags|2.13.2|crates.io `3ded4057c258ba199e2d26386d3af3780957ecaee6c4ef4041c6b4b8b97c0b06`|std|
|block-buffer|0.12.1|crates.io `d2f6c7dbe95a6ed67ad9f18e57daf93a2f034c524b99fd2b76d18fdfeb6660aa`|zeroize|
|cfg-if|1.0.5|crates.io `4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600`|none|
|cmov|0.5.4|crates.io `0c9ea0ac24bc397ab3c98583a3c9ba74fa56b09a4449bbe172b9b1ddb016027a`|none|
|cpufeatures|0.3.1|crates.io `5ca28b0ae3115b884660db4118d803791fd6756b6e88f39c0f3f7859060d7566`|none|
|crypto-common|0.2.2|crates.io `ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453`|none|
|ctutils|0.4.5|crates.io `38d28fb6aa7dd680b3ffd1a3e64e115c177bdba63c0ae7f9cd48129ff05c4fa0`|none|
|digest|0.11.3|crates.io `f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2`|block-api,default,mac,zeroize|
|getrandom|0.4.3|crates.io `300e883d756b2e4ec94e02791f39b04b522276138852cfc41d9fb7e904106099`|none|
|hmac|0.13.0|crates.io `6303bc9732ae41b04cb554b844a762b4115a61bfaa81e3e83050991eeb56863f`|zeroize|
|hybrid-array|0.4.15|crates.io `27f864f10dfb56725ce5ce5472bc52252c8f93a4ab86327122cebf62c5f59a17`|none|
|libc|0.2.191|crates.io `65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a`|none|
|linux-raw-sys|0.12.1|crates.io `32a66949e030da00e8c7d4434b251670a91556f4144941d37452769c25d58a53`|auxvec,elf,errno,general,ioctl,no_std,prctl|
|once_cell|1.21.4|crates.io `9f7c3e4beb33f85d45ae3e3a1792185706c8e16d043238c593331cc7cd313b50`|alloc,default,race,std|
|pbkdf2|0.13.0|crates.io `112d82ceb8c5bf524d9af484d4e4970c9fd5a0cc15ba14ad93dccd28873b0629`|hmac|
|pin-project-lite|0.2.17|crates.io `a89322df9ebe1c1578d689c92318e070967d1042b512afbe49518723f4e6d5cd`|none|
|pn-credential-derivation|0.1.0|local path; no archive|none|
|pn-secret-home|0.1.0|local path; no archive|none|
|proc-macro2|1.0.107|crates.io `985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9`|default,proc-macro|
|quote|1.0.47|crates.io `1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001`|default,proc-macro|
|rustix|1.1.6|crates.io `e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa`|alloc,default,mm,process,std|
|sha2|0.11.1|crates.io `47d7069beb7d6ac7b9acd1039986e73443f24234f41074da099d6f994ac9ad19`|zeroize|
|syn|2.0.119|crates.io `872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297`|clone-impls,extra-traits,full,parsing,printing,proc-macro,visit-mut|
|tracing|0.1.44|crates.io `63e71662fa4b2a2c3a26f570f037eb95bb1f85397f3cd8076caed2f026a6d100`|attributes,default,std,tracing-attributes|
|tracing-attributes|0.1.31|crates.io `7490cfa5ec963746568740651ac6781f701c9c5ea257c58e057f3ba8cf69e8da`|none|
|tracing-core|0.1.36|crates.io `db97caf9d906fbde555dd62fa95ddba9eecfd14cb388e4f491a66d74cd5fb79a`|once_cell,std|
|typenum|1.20.1|crates.io `b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20`|const-generics|
|unicode-ident|1.0.27|crates.io `a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563`|none|
|zeroize|1.9.1|crates.io `e13084392c5e4bc371903e2935a5eaeed24905a7511356b883835e18a78f6879`|none|

**Decision (Admit the memory dependency closure for local use)** · `dec:wdguide:memory-dependency-admission` As the work that first uses these sources under (`dec:wpractice:code-home`), the memory move admits for wallet-secret-memory alone the handover's x86_64 Linux package-scoped closure in (`tab:wdguide:memory-active-dependencies`), at exactly each listed version, active feature set and locked checksum, with the five non-Tokio roots in (`tab:wdguide:memory-dependencies`). The source archive and each active registry archive were SHA-256 checked, the selected versions match the handover lockfile, and the used interfaces, transitives, build scripts, tracing expansion and dependency unsafe were examined in (`fact:wdguide:memory-dependency-audit`) under (`cond:wdguide:memory-dependencies`) and (`cav:wpractice:dependency-unsafe`). This decision accepts those bounded dependency implementations for this package's moved mapping and credential use. It excludes optional Tokio and inactive const-oid, errno, r-efi, rand_core, valuable, windows-link and windows-sys records; it admits no dependency for another package, new target or feature selection, first-party unsafe site, physical erasure, wallet-key access, native execution or consumer uptake (`cond:wdguide:memory-tokio`), (`gate:wdguide:memory-move`), (`open:wdesign:shared-boundary`).
