# Preserve the package and borrowed interface · `guide:wdguide:derivation-package`

**Specification (Destination package)** · `spec:wdguide:derivation-manifest` At the authorized move create packages/wallet-credential-derivation/ and add only that member to the workspace manifest; place its five dependency declarations in its own Cargo.toml. Use (`listing:wdguide:derivation-manifest`), retaining the source description, explicit version 0.1.0, inherited edition, licence, publish setting and workspace lints. Omit authors, following this repository's existing packages and commit provenance rather than copying unsupported workspace inheritance. Record the source edition and licence from the consumer's root manifest; a source edition other than 2024 or a source licence other than AGPL-3.0-only is a difference outside (`cav:wdguide:derivation-differences`) for both owners to decide, not a change absorbed by inheritance. The existing rolling nightly with rustfmt and clippy remains unchanged; no new workspace dependency table, feature, build dependency, development dependency or build script is introduced (`dec:wpractice:code-home`).

**Listing (Manifest at the authorized move)** · `listing:wdguide:derivation-manifest`

```toml
[package]
name = "wallet-credential-derivation"
description = "Borrowed salted-challenge derivation into caller-owned output"
version = "0.1.0"
edition.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
hmac = { version = "=0.13.0", default-features = false, features = ["zeroize"] }
pbkdf2 = { version = "=0.13.0", default-features = false, features = ["hmac"] }
sha2 = { version = "=0.11.1", default-features = false, features = ["zeroize"] }
base64 = { version = "=0.23.1", default-features = false }
tracing = { version = "=0.1.44", features = ["std", "attributes"] }

[lints]
workspace = true
```

**Condition (Exact roots await local admission)** · `cond:wdguide:derivation-dependencies` The four default-disabled arithmetic roots and tracing in the manifest are exactly those prescribed by (`cond:wdesign:derivation-dependencies`). The source crate declares hmac, pbkdf2 and base64 directly and inherits sha2 and tracing; its pinned workspace selects sha2 0.11.1 with zeroize and defaults disabled, and tracing's existing std and attributes defaults, locked at 0.1.44. The local declaration retains tracing defaults and names std and attributes explicitly. Local source pins, archives, the package-scoped resolved closure and dependency-unsafe admission belong to the move under (`dec:wpractice:code-home`) and (`cav:wpractice:dependency-unsafe`); these exact root declarations do not by themselves admit their implementation or their transitives. The handover retains these roots and all reachable locked records, as recorded with their versions in (`fact:wdguide:memory-dependency-comparison`) and (`tab:wdguide:memory-locked-closure`); no dependency upgrade is absorbed by the re-pin.

**Requirement (Audit the selected dependency code)** · `req:wdguide:derivation-dependency-audit` No dependency source has been audited for this move yet. Before using these roots locally, the move examines the actual package-scoped versions, enabled features, registry archives and checksums, used interfaces, transitive implementations, build scripts and procedural-macro expansion, including tracing's instrument expansion. Compare the selected closure with the source resolution; a workspace-wide lockfile or feature union is not a package-scoped build selection. Select the source lockfile's version for every package of the closure; any version that cannot match is a difference outside (`cav:wdguide:derivation-differences`) for both owners to decide, not a silent update of primitive implementations. The audit must consider dependency unsafe and primitive temporary-state limits; neither default-feature flags nor successful arithmetic tests establish those properties (`cond:wdguide:derivation-dependencies`), (`cav:wpractice:unsafe-check-limit`).

**Convention (Modules and dependencies stay separate)** · `conv:wdguide:derivation-modules` Preserve src/lib.rs with its cfg(test) tests module, src/tests.rs with its private Vector and vectors module, and src/tests/vectors.rs with the committed VECTORS slice. Introduce no public module, additional export, public backend, local arithmetic implementation or dependency on another wallet or consumer crate. The consumer host's import name changes to wallet_credential_derivation through its admitted dependency; its host and protected-memory responsibilities do not move into this library. This keeps the graph and behavior of (`dec:wdesign:credential-boundary`).

**Signature (Exact public types and constants)** · `sig:wdguide:derivation-values` Retain INPUT_LIMIT: usize = 1_048_576, MIN_ITERATIONS: u32 = 4096, MAX_ITERATIONS: u32 = 600_000, KEY_LENGTH: usize = 32, SALT_LENGTH: usize = 16 and VERIFIER_LENGTH: usize = 135. Retain the public tuple structs Input<'a>(pub &'a [u8]) and Output<'a>(pub &'a mut [u8]), with their existing custom Debug implementations and no additional derives. Error remains Bound or Primitive, deriving Clone, Copy, Debug, PartialEq and Eq, with no error payload or added trait. Constants and signatures preserve the pinned source of (`fact:wdguide:derivation-source`); they are not descriptor, key-custody or signing types.

**Definition (Caller-owned borrowed views)** · `def:wdguide:derivation-borrows` Input and Output consume one already supplied borrow per call and retain no storage. Output accepts any mutable byte slice: protection is the caller's obligation, not a property enforced by its tuple constructor. Neither view acquires a protected container or creates an accessor to one. Preserve the constant Debug strings CredentialInput([REDACTED]) and CredentialOutput([REDACTED]); do not inspect or format their contents. The caller owns authorization, protection and exit accounting before constructing the view; this interface grants no generic callback or writer over mapped secrets (`dec:wdesign:credential-boundary`), (`spec:wdesign:credential-construction`).

**Signature (Exact borrowed operations)** · `sig:wdguide:derivation-functions` Keep the four public function signatures in (`listing:wdguide:derivation-functions`) and their source bodies, including primitive calls, validation order, direct destinations and error conversions. The listing gives signatures, not replacement implementations. No function gains async, allocation, a returned secret array, an additional parameter or an alternate representation (`def:wdguide:derivation-primitives`), (`def:wdguide:derivation-verifier`).

**Listing (Operation signatures)** · `listing:wdguide:derivation-functions`

```rust
pub fn salted_password(password: Input<'_>, salt: Input<'_>, iterations: u32, output: Output<'_>) -> Result<(), Error>;
pub fn mac(key: Input<'_>, message: Input<'_>, output: Output<'_>) -> Result<(), Error>;
pub fn stored_key(client_key: Input<'_>, output: Output<'_>) -> Result<(), Error>;
pub fn verifier(salt: Input<'_>, stored_key: Input<'_>, server_key: Input<'_>, output: Output<'_>) -> Result<(), Error>;
```

**Definition (Unchanged primitive arithmetic)** · `def:wdguide:derivation-primitives` salted_password applies PBKDF2 with Hmac<Sha256> directly to the supplied 32-byte destination, bounding both borrowed inputs by INPUT_LIMIT and iterations inclusively by MIN_ITERATIONS and MAX_ITERATIONS. mac applies HMAC-SHA-256 to bounded key and message inputs and finalizes directly into exactly 32 output bytes. stored_key hashes exactly 32 client-key bytes into exactly 32 output bytes using the existing finalize_into path. Bounds refuse as Error::Bound before writes; primitive errors map to Error::Primitive without retained dependency diagnostics. Preserve the operations and their protocol messages without substitution or normalization. The consumer's host retains its own limits and compile-time agreement with these constants; this library does not inherit the host's measured performance admission (`dec:wdesign:credential-boundary`), (`cav:wdguide:derivation-consumer-admission`).

**Definition (Fixed verifier formatting)** · `def:wdguide:derivation-verifier` verifier requires a 16-byte salt, 32-byte stored key, 32-byte server key and exactly 135 output bytes before writing. Retain the SCRAM-SHA-256$600000: prefix, the existing field offsets and separators, standard padded base64 and no line ending or terminator. It writes directly into the caller's destination and does not establish that the keys were derived from that salt, password or iteration count. The format and fixed work factor move unchanged; changing either remains joint under (`dec:wdesign:credential-boundary`). The borrowed formatter supplies neither credential custody nor a descriptor.

**Recall (Retain the compiled definition check)** · `recall:wdguide:derivation-fixed-factor` Preserve const { assert!(MAX_ITERATIONS == 600_000) }; in verifier. It checks consistency of immutable executable definitions under (`rule:wpractice:compiled-definitions`), not an outside input and not a newly adopted invariant. Do not replace it with a runtime refusal, a fallback work factor or a debug-only check. The caller's iteration input to salted_password remains separately bounded, and the 4096-round vector does not widen verifier's fixed format (`def:wdguide:derivation-verifier`).

**Caveat (No first-party site is moved here)** · `cav:wdguide:derivation-unsafe` The supplied Rust source contains no explicit unsafe site. Preserve that state and inherit the workspace denies under (`sec:wpractice:unsafe-code`), (`rule:wpractice:unsafe-default`); this move needs no first-party unsafe inventory row for the arithmetic crate. Dependency implementations and macro-generated unsafe remain dependency-admission subjects under (`cav:wpractice:dependency-unsafe`) and (`cav:wpractice:unsafe-check-limit`). A source-token census is not a macro-expansion or dependency-soundness proof, and no consumer unsafe admission is imported as local permission.
