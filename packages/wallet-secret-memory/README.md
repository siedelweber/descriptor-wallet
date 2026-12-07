# Owned wallet secret memory · `guide:wdguide:memory-crate`

**Definition (Scope)** · `def:wdguide:memory-crate-scope` This package owns the moved Linux mapping and operations credential mechanism from the handover. The mapping remains private; only the closed operations credential facade is public (`def:wdguide:memory-scope`), (`conv:wdguide:memory-modules`).

**Specification (Protected roles)** · `spec:wdguide:memory-crate-roles` `OperationsProtection` establishes the two-page credential budget; `OperationsCredential` holds the independent password and verifier homes and supports checked completion (`sig:wdguide:memory-protection`), (`sig:wdguide:memory-credential`).

**Specification (Public surface)** · `spec:wdguide:memory-crate-surface` The root exports `Error` and `credential`. The facade exports only the operations roles, credential and delivery errors, the two owned receiver roles and `acquire_receivers`. No byte accessor or generic home is exported (`tab:wdguide:memory-public-differences`).

**Caveat (Held work)** · `cav:wdguide:memory-crate-holds` Consumer uptake, the shared pin, caller census, installation and integration remain held. The socket bridge, wallet-key access and native execution are outside this mapping and credential move (`open:wdesign:shared-boundary`), (`gate:wdguide:memory-move`).

**Record (Moved evidence)** · `rec:wdguide:memory-crate-evidence` The twenty-two unit tests, the external kernel-limit test and thirteen doctests retain the handover controls with re-homed paths and labels. They give finite mapping, credential and delivery evidence, not proof of kernel behavior or physical erasure (`tab:wdguide:memory-tests`), (`def:wdguide:memory-harness`), (`cav:wdguide:memory-erasure-limit`).
