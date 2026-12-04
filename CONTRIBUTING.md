# Contributing · `guide:wpractice:contributing`

**Preamble (A change has a reason)** · `pref:wpractice:change-with-reasons` A contribution changes what this repository says, establishes or does. Begin with the reason and the evidence it needs, so someone else can follow the grounds for accepting it (`goal:wframe:descriptor-custody`). The steps of a change are in (`alg:wpractice:change`); the sections below explain their reasons.

## Make the reasoning visible · `sec:wpractice:reasoning`

**Principle (Review is the main check)** · `prin:wpractice:review-confidence` Review is the main check: it examines why a property holds and where its premises enter. The architecture makes that reasoning local (`arg:wpractice:local-reasoning`); adoption states what must be preserved (`rule:wpractice:invariant-adoption`); deliberate failures challenge the checks (`rule:wpractice:invariant-tests`). The final explanation of a change belongs to its reviewer (`rule:wpractice:commit-writer`). A passing check does not replace the reasoning.

**Argument (Responsibility makes reasoning local)** · `arg:wpractice:local-reasoning` If descriptor values, signing, live custody and the durable custody contract have distinct owners, a change to one can be examined at the boundary it affects. If key custody and a consumer's purpose are entangled, a signature can conceal an assumption about the action it serves. The planned split (`proposal:wframe:crate-plan`) is therefore part of making review possible, not merely a way to distribute code into packages.

**Warning (Confidence without a subject)** · `warn:wpractice:confidence-substitution` A green check is easy to carry farther than its evidence. When the claim grows but its evidence stays the same, examine the missing argument. The checker limit (`obs:wpractice:linter-boundary`), the mock limit (`cav:wpractice:mock-evidence`) and an unexplained commit (`warn:wpractice:history-without-reasons`) give concrete cases.

## How the work grows · `sec:wpractice:development`

**Definition (Document stages)** · `def:wpractice:document-stages` A concept fixes meaning, premises and boundaries; a design assigns responsibilities and mechanisms; a guide makes the designed boundary buildable. These are the successive subjects of (`rule:wpractice:development-order`).

**Rule (Development order)** · `rule:wpractice:development-order` The order holds across descriptors, signing and custody, with their shared boundaries. Finish the concept set, fully labelled and cross-referenced, before designs; finish the design set on the same terms before guides. Implementation begins after the first domain guide is finished. Use (`def:wpractice:document-stages`) and (`crit:wpractice:finished-set`); these two introductory documents finish none of those stages.

**Criterion (A finished set)** · `crit:wpractice:finished-set` A set is ready for the next stage in (`rule:wpractice:development-order`) when its paragraphs have fitting mints and its statements lead to their grounds, consequences, examples or limits, or explain why they stand alone. Citations resolve; open decisions name who decides and what waits. The census (`verif:wpractice:paragraph-census`) and kind examination (`req:wpractice:kind-review`) check the text; review examines its reasoning (`prin:wpractice:review-confidence`). The record in (`rule:wpractice:completion-record`) makes that examination findable; a clean label check alone is not completion.

**Rule (Recording completion)** · `rule:wpractice:completion-record` The set's entry document names the covered documents and records their completed examination against (`crit:wpractice:finished-set`). Record outstanding decisions and what waits on them, as illustrated by (`ex:wpractice:finished-set`), so the next stage does not treat an open choice as settled.

**Example (A set's entry document)** · `ex:wpractice:finished-set` A concept entry names the descriptor, signing and custody documents, cites their shared boundaries, and records that their kinds, links and arguments were examined. An open choice names its owner and the work it holds. This supplies the record required by (`rule:wpractice:completion-record`), without claiming that the open choice was decided.

**Fact (Declared document homes)** · `fact:wpractice:document-homes` [.linter/owners.toml](.linter/owners.toml) admits docs/ for documents and adr/ for records. Concepts, designs and domain guides can live under docs/; adoption decisions can live under adr/ (`rule:wpractice:invariant-adoption`). The org.peer-network. prefix in the org.peer-network.descriptor-wallet. declaration namespaces is shared with peer-network-rs and elements-oracle, whose declarations use the same prefix: it names whose declaration schema a file follows, not a dependency on the consumer. The packages/ subtree belongs to DESCRIPTORWALLET under (`dec:wpractice:code-home`); the concept homes are (`dec:wpractice:concept-homes`).

**Decision (Concept documents' homes)** · `dec:wpractice:concept-homes` The wallet concept set lives in docs/concepts/wallet/, with README.md as its entry and its descriptor, signing and custody documents beside it. These responsibilities share one wallet boundary rather than a document tree divided by consumer purposes. Navigation cites statement labels, so moving a file changes no reference (`rule:wpractice:label-stability`). This home refines (`fact:wpractice:document-homes`); the code home is fixed by (`dec:wpractice:code-home`).

**Decision (Design documents' homes)** · `dec:wpractice:design-homes` The wallet design set lives in docs/designs/wallet/, with README.md as its entry and the other documents beside it. The custody contract and its wallet-side realization belong in this set; the consumer's storage implementation remains at its owner (`dec:wframe:consumer-storage`). This home follows the domain boundary of (`dec:wpractice:concept-homes`) and the stage distinction in (`def:wpractice:document-stages`); the separate code-home decision is (`dec:wpractice:code-home`).

**Decision (Guide documents' homes)** · `dec:wpractice:guide-homes` Wallet guides live under docs/guides/wallet/. Each guide has a subject subdirectory and a README.md entry beside its supporting documents. Each guide records its own examination under (`rule:wpractice:completion-record`). These homes continue the domain and stage distinctions of (`dec:wpractice:design-homes`) and leave the code home to (`dec:wpractice:code-home`).

**Decision (Code home and shared toolchain)** · `dec:wpractice:code-home` The repository owner adopts a Cargo workspace in this repository, with one directory per crate under packages/, owned by DESCRIPTORWALLET. Workspace packages use edition 2024 and AGPL-3.0-only, and publish = false leaves any release with the repository owner (`dec:wpractice:licence-text`); the virtual root uses resolver 3. rust-toolchain.toml selects the same rolling nightly channel as peer-network-rs, with rustfmt and clippy, not an immutable compiler revision. Documents and code share a repository, label check and history; the intended consumer composes these crates, so one compiler selection avoids choosing two behaviours for the same code. Its dependency pinning practice remains open in (`open:wframe:consumer-pins`). The packages/ partition brings Rust source under the declared label and test policies, but a clean check without code establishes no source coverage (`fact:wpractice:document-homes`), (`obs:wpractice:linter-boundary`). Dependency source pins remain decisions for the work that first uses them; implementation still follows the completed guide for its subject (`rule:wpractice:development-order`).

## Give the reason a home · `sec:wpractice:statement-homes`

**Motivation (Memory of reasons)** · `mot:wpractice:label-memory` Labels let a later change find the reason it is about to disturb. A definition can lead to the argument that uses it, a warning to the case that exposes it, and a decision to its limits. That web is the point of naming statements, as the insight in AGENTS.md explains (`intuit:wfoundation:kind-is-the-thinking`).

**Definition (Prose paragraph)** · `def:wpractice:prose-paragraph` A prose paragraph is a block of running sentences, bounded by blank lines or a displayed block. Its head, mint and body occupy one source line. A heading or display is not itself a prose paragraph; prose around or inside displays follows (`conv:wpractice:display-boundaries`) and (`rule:wpractice:displayed-prose`). This is the unit counted by (`verif:wpractice:paragraph-census`).

**Convention (Display boundaries)** · `conv:wpractice:display-boundaries` Put a blank line before and after each display and its identifying head. This makes the paragraph boundaries in (`def:wpractice:prose-paragraph`) visible in source. Put the head immediately before the display, outside any fence, in the form used by (`tab:wpractice:direction-kinds`) and (`listing:wpractice:occurrences`).

**Rule (Prose around displays)** · `rule:wpractice:displayed-prose` Lists and tables may enumerate names, values, short phrases and citations. A sentence, reason or instruction in an item or cell becomes its own headed paragraph under (`rule:wpractice:paragraph-mint`). Introduce every display with such a paragraph. Prose resumed after a display opens another paragraph, even when it continues the same argument. The display also has its own identity under (`rule:wpractice:structural-separation`).

**Rule (Paragraph mint)** · `rule:wpractice:paragraph-mint` Every prose paragraph opens an environment with exactly one non-structural label at its bold head, giving its reason a home (`mot:wpractice:label-memory`). Split different kinds of statement as in (`ex:wpractice:split-paragraph`), using (`def:wpractice:prose-paragraph`). The linter misses omissions; (`verif:wpractice:paragraph-census`) checks them.

**Rule (Structural separation)** · `rule:wpractice:structural-separation` Titles, divisions and displays each carry a structural mint of their own, in addition to the non-structural mint of their introducing prose (`rule:wpractice:paragraph-mint`). Titles use the declared Document extension, such as guide; sections use sec. Tables, fenced listings, lists, figures and diagrams follow (`conv:wpractice:display-kinds`). These identities stay separate for the reason in (`just:wpractice:separate-identities`).

**Convention (Naming displays)** · `conv:wpractice:display-kinds` Use Table/tab for a table, Listing/listing for a fenced code or text listing, Figure/fig for a figure and Diagram/diag for a diagram. A bullet or numbered list of data is an Exhibit/exhibit; its items do not each mint. Other displayed objects use their registered kind (`[PEERNETWORK-conv:kinds:displays]`). All these mints count as structural here, although Listing belongs to the registry's computation family. A bare bold head names the object; explanation belongs in the introducing paragraph (`rule:wpractice:displayed-prose`).

**Justification (Separate identities)** · `just:wpractice:separate-identities` A division or display may remain while its explanation changes, and an argument may move without changing its meaning. Separate names let a citation distinguish the object from what is being said about it (`rule:wpractice:structural-separation`).

**Example (One paragraph becomes two)** · `ex:wpractice:split-paragraph` “Give prose its own mint, because the division may stay while its argument changes” combines a duty with its reason. Here the duty is (`rule:wpractice:structural-separation`) and the reason is (`just:wpractice:separate-identities`); each points to the other. The split lets a citation ask either what to do or why.

**Explanation (Choosing a kind)** · `expl:wpractice:kind-choice` A kind says what a statement is doing: reporting a fact, taking a premise, undertaking a promise or leaving a choice open. Choose from the whole registry (`[PEERNETWORK-sig:kinds:registry-data]`), not a short house list. The distinctions in (`crit:wpractice:kind-fit`) help with easily confused directions.

**Criterion (A fitting kind)** · `crit:wpractice:kind-fit` Ask what the reader is being asked to accept. If another kind would leave that question unchanged, the paragraph needs more thought (`intuit:wfoundation:kind-is-the-thinking`). The six distinctions in (`tab:wpractice:direction-kinds`) help apply (`expl:wpractice:kind-choice`); they do not extend the registry. For conditions and caveats, use (`prin:wpractice:conditions-and-caveats`).

**Table (Six kinds of direction)** · `tab:wpractice:direction-kinds`

|Kind|What is at issue|Local example|
|----|----------------|-------------|
|Rule|Permitted or required conduct|(`rule:wpractice:paragraph-mint`)|
|Requirement|A demanded property of a deliverable|(`req:wpractice:kind-review`)|
|Convention|A chosen working form among alternatives|(`conv:wpractice:invariant-predicates`)|
|Principle|A governing reason for the practices|(`prin:wpractice:review-confidence`)|
|Procedure|Actions in their order|(`alg:wpractice:change`)|
|Gate|A requirement before proceeding|(`gate:wpractice:label-check`)|

**Principle (Conditions and caveats)** · `prin:wpractice:conditions-and-caveats` A condition is what must be met for a statement to hold; a caveat is what a reader needs to know beside a statement and changes nothing of its truth; what fixes the statement's subject is neither and belongs to its definition. Ask of each item: if it failed, would the statement lose its warrant? Then it is a condition. If the statement would stand and only something a reader might conclude from it would not, it is a caveat (`ex:wpractice:check-condition-and-limit`), (`nonex:wpractice:condition-subject`), (`cav:wpractice:failed-hypothesis`).

**Example (Passing and relying on a check)** · `ex:wpractice:check-condition-and-limit` Clean label and formatting results are conditions of passing the current gate (`gate:wpractice:label-check`): a failed check means that gate has not passed. A clean check can still admit a false argument (`obs:wpractice:linter-boundary`); that caveat leaves the successful check intact and defeats the inference that its success proves the argument. These are the two roles distinguished by (`prin:wpractice:conditions-and-caveats`).

**Non-example (The subject and another subject)** · `nonex:wpractice:condition-subject` That a prose paragraph is bounded by blank lines or a display defines it (`def:wpractice:prose-paragraph`); it is neither a condition nor a caveat of a statement about paragraphs. That a consumer accepts a signature is no condition of its mathematical validity: a valid signature may still serve an inadmissible action, which a reader of a validity claim needs to know as a caveat, not as a premise (`prin:wpractice:conditions-and-caveats`).

**Caveat (Failure need not refute the conclusion)** · `cav:wpractice:failed-hypothesis` Failure of a sufficient hypothesis removes that guarantee, not necessarily the conclusion; missing evidence may leave the conclusion unknown. The question in (`prin:wpractice:conditions-and-caveats`) therefore tests the stated dependence, not its converse. It does not by itself decide whether a premise is assumed, established or required of a caller, or whether a useful caution is best written as a warning or a remark (`crit:wpractice:kind-fit`).

**Requirement (The kind question)** · `req:wpractice:kind-review` A review counts and lists the registry kinds used and examines their fit by (`crit:wpractice:kind-fit`). Expect breadth, but prefer an honest repeated kind to an ornamental one. The count makes the choices inspectable; it is not a quota or a verdict on understanding.

**Notation (Label forms)** · `ntn:wpractice:label-forms` Labels have the lowercase form ``kind:area:name`` with hyphens permitted in the name (`[PEERNETWORK-lang:labels:label-language]`). Bare single backticks mint at a head; enclosing parentheses cite locally; a bracketed registered prefix selects an import (`[PEERNETWORK-inf:labels:same-owner-citation]`), (`[PEERNETWORK-inf:labels:imported-citation]`). Double backticks and fences display spellings only. See (`ex:wpractice:occurrence-forms`).

**Example (Occurrence forms)** · `ex:wpractice:occurrence-forms` The notation in (`ntn:wpractice:label-forms`) distinguishes the occurrences in (`listing:wpractice:occurrences`). This paragraph explains the example; the separate Listing head identifies its displayed text, as (`rule:wpractice:structural-separation`) requires.

**Listing (Label occurrences)** · `listing:wpractice:occurrences`

```text
Mint: **Goal (Keys under descriptors)** · `goal:wframe:descriptor-custody`
Local citation: (`goal:wframe:descriptor-custody`)
Imported citation: (`[PEERNETWORK-dec:storage:postgresql]`)
Displayed spelling only: ``goal:wframe:descriptor-custody``
```

**Convention (Areas)** · `conv:wpractice:areas` An area names a subject at its first definition, not its current filename (`[PEERNETWORK-inf:labels:authorship-warrant]`). This repository uses wframe for the wallet's purpose and boundaries, wpractice for its development practice, wfoundation for the insight in AGENTS.md and wwallet for the shared descriptor, signing and custody subject of its concept set (`guide:wwallet:concept`). Keeping those three concepts in one subject area makes their common wallet boundary visible. The wdesign area names the design of that same boundary across public values, signing coordination, custody and the durable contract (`plan:wdesign:wallet`), so its mechanism statements remain distinct from the concept meanings they implement; the pinned import uses none of these areas. The w makes each area name the wallet's subject and keeps label mentions without an owner (`cav:wpractice:commit-mentions`) unambiguous between two repositories that share one practice. A domain's concept and design may share an area. An area is not an owner prefix; confusing the two risks (`warn:wpractice:mirrored-labels`).

**Warning (Mirrored labels)** · `warn:wpractice:mirrored-labels` If a local label equals an imported label, omitting the import prefix silently selects the local statement. Resolution cannot catch that mistake. The areas in (`conv:wpractice:areas`) avoid it here, including in AGENTS.md; renewal rechecks the overlap (`alg:wpractice:registry-renewal`). Shared practice is no permission to copy imported spellings.

**Rule (Stable names)** · `rule:wpractice:label-stability` A label follows its statement across file moves; its area names the subject of its first definition (`conv:wpractice:areas`). Rename only for a deliberate change of meaning or subject, updating affected citations together. A stable spelling preserves a route, not unchanged text (`mot:wpractice:label-memory`). Historical mentions keep their old spelling (`cav:wpractice:commit-mentions`). An imported owner's prefix changes through (`alg:wpractice:registry-renewal`).

**Fact (Imported registry)** · `fact:wpractice:imported-registry` [.linter/imports/peer-network.toml](.linter/imports/peer-network.toml) holds peer-network-rs's export at its recorded source.commit; [.linter/owners.toml](.linter/owners.toml) registers PEERNETWORK for citations from DESCRIPTORWALLET. This identifies names, subject to (`cav:wpractice:citation-and-adoption`). Renewal is (`alg:wpractice:registry-renewal`); independent source retrieval uses (`fact:wpractice:source-location`).

**Fact (Imported source location)** · `fact:wpractice:source-location` The public source for (`fact:wpractice:imported-registry`) is [peer-network-rs](https://github.com/siedelweber/peer-network-rs). Its `source.commit` identifies the selected revision for independent retrieval and reading under (`cav:wpractice:citation-and-adoption`); renewing that revision follows (`alg:wpractice:registry-renewal`).

**Caveat (A citation is not adoption)** · `cav:wpractice:citation-and-adoption` A resolving imported citation establishes a place in that exported registry. It does not establish truth, unchanged content, or adoption as a rule here. Read the source statement and say what reliance on it means; importing the neighbour's labels does not import its whole house (`fact:wpractice:imported-registry`).

**Procedure (Renewing an import)** · `alg:wpractice:registry-renewal` Replace the whole export and the kinds relation in .linter/environments.toml from the same selected source commit; the relations must agree. When the source root is renamed, update the registered owner, import, may_cite row and imported citation prefixes together to follow that export. This changes an owner selector, not local label names (`rule:wpractice:label-stability`). Read changed meanings even under retained spellings (`cav:wpractice:citation-and-adoption`), check for mirrored labels (`warn:wpractice:mirrored-labels`), and run (`gate:wpractice:label-check`). The commit records the source transition under (`conv:wpractice:commit-locators`).

## Put a preserved property to the test · `sec:wpractice:preserved-properties`

**Rule (Adopting an invariant)** · `rule:wpractice:invariant-adoption` Before asserting a property as an invariant, write it with kind inv, argue its premises and limits, and obtain the repository owner's adoption. Record adoption as a labelled decision beside the statement or in adr/, with reciprocal citations (`ex:wpractice:adoption-record`). This makes the choice to require preservation visible to review (`prin:wpractice:review-confidence`). An assertion checks that choice; it does not make it (`rule:wpractice:assertion-labels`). The commit locates the adoption record rather than replacing it (`conv:wpractice:commit-locators`).

**Example (An adoption record)** · `ex:wpractice:adoption-record` Suppose a proposed invariant says that accepted entries have strictly increasing positions. Its adoption decision identifies the repository owner's acceptance and cites the defining statement; that statement cites the decision back. An assertion cites the invariant, not the decision. This illustrates (`rule:wpractice:invariant-adoption`); it adopts no such property here.

**Observation (Adopted invariants and their homes)** · `obs:wpractice:current-invariants` The repository's first local invariant is (`inv:wdesign:callback-panic-fatal`), adopted by the repository owner in (`dec:wdesign:callback-panic-adoption`), both in [docs/designs/wallet/signing.md](docs/designs/wallet/signing.md). The boundary decisions in the README remain decisions, and the consumer's custody invariant stays with its own records (`rem:wframe:custody-records`). Future local adoption follows (`rule:wpractice:invariant-adoption`) and adds its defining route under (`rule:wpractice:invariant-routes`); a resolving imported citation alone is not local adoption (`cav:wpractice:citation-and-adoption`).

**Rule (Invariant routes)** · `rule:wpractice:invariant-routes` When adoption under (`rule:wpractice:invariant-adoption`) introduces an invariant in an unrouted place, add its route here in the same change; remove a route when its place retains no invariant. The wallet design route is [docs/designs/wallet/signing.md](docs/designs/wallet/signing.md), containing (`inv:wdesign:callback-panic-fatal`) and its adoption decision (`dec:wdesign:callback-panic-adoption`); the current adoption status is (`obs:wpractice:current-invariants`).

**Rule (Labelled assertions)** · `rule:wpractice:assertion-labels` Every debug assertion cites the property adopted under (`rule:wpractice:invariant-adoption`), following (`[PEERNETWORK-rule:foundation:assertion-labels]`). Review examines whether the expression tests that property; the failure example is (`ex:wpractice:controlled-failure`). Cite the property's label, not this rule in its place.

**Convention (A shared predicate)** · `conv:wpractice:invariant-predicates` Generally express an invariant check as a const fn predicate used by the debug assertion and its tests. That makes the same condition available for inspection and deliberate violation. The debug assertion is absent from release builds; const fn alone does not remove a runtime call. Compiled definitions have the exception described in (`rule:wpractice:compiled-definitions`).

**Rule (Invariant tests)** · `rule:wpractice:invariant-tests` Exercise deliberately broken conditions and uncommon paths through (`def:wpractice:testing-harness`). Should-fail cases expose checks that accept everything (`ex:wpractice:controlled-failure`). A mock's evidence has the limits in (`cav:wpractice:mock-evidence`). State what a passing test establishes.

**Example (A check that must reject)** · `ex:wpractice:controlled-failure` A predicate that always returns true passes every ordinary success case. A should-fail case supplies a condition that violates the cited invariant and expects the assertion to reject it; it would expose that defective predicate (`rule:wpractice:invariant-tests`).

**Definition (Testing harness)** · `def:wpractice:testing-harness` The testing harness is the part of the design that gives mocks access to controlled violations and assertion paths without obscuring the code being examined. It makes the experiment in (`ex:wpractice:controlled-failure`) possible; it is not an alternative implementation of the argument.

**Caveat (What a mock establishes)** · `cav:wpractice:mock-evidence` A mock can demonstrate the response to the condition it supplies. It does not establish that the real dependency supplies that condition or behaves like the mock. Record that limit when interpreting the test, rather than turning a convenient substitute into evidence about the service it replaces (`warn:wpractice:confidence-substitution`).

## Definitions fixed in the program · `sec:wpractice:compiled-definitions`

**Rule (Compiled definitions)** · `rule:wpractice:compiled-definitions` Review immutable definitions fixed in the executable, alone and together, and retain compile-time checks. Where needed, check the definition and the choice of it once at first use, in a debug assertion citing the adopted invariant; a test reaches that use (`ex:wpractice:fixed-definition`). Release builds carry neither that check nor its record of having run. A release use needing a total representation waits for one, rather than hiding a fallible construction (`just:wpractice:definition-fault`). The predicate may be non-const where (`conv:wpractice:invariant-predicates`) does not fit; outside values remain distinct (`nonex:wpractice:outside-values`).

**Justification (No input refusal can repair it)** · `just:wpractice:definition-fault` A caller cannot repair a disagreement between definitions fixed in the executable. Calling it an input refusal, fallback or cached failure conceals the defect instead of exposing what the answer relies on (`goal:wframe:descriptor-custody`). That is the reason for (`rule:wpractice:compiled-definitions`), not permission to stop validating outside values.

**Example (A fixed definition)** · `ex:wpractice:fixed-definition` Suppose a built-in profile selects one of two built-in schemas. A first-use debug assertion checks that the selected schema is the profile's schema, and a test reaches that selection. A wrong selection is a defect in the executable, not a document the caller can repair (`just:wpractice:definition-fault`). This is the distinction checked by (`rule:wpractice:compiled-definitions`).

**Non-example (Outside values)** · `nonex:wpractice:outside-values` Supplied values, including output stored by the same program, are not fixed definitions of the executable. They keep public-contract validation even when producer and reader share source. Malformed or unsupported input is a caller-facing case, unlike the compiled disagreement in (`just:wpractice:definition-fault`).

## Remember why it changed · `sec:wpractice:commits`

**Definition (A commit's reason)** · `def:wpractice:commit-reason` A labelled statement records a reason that holds in a tree; a commit records why that tree differs from its parent or parents. Its subject helps a reader find the change, its body explains the transition, and Git's metadata records the identity under which it was accepted and when. That identity need not identify the writer of the work or message (`def:wpractice:acceptance-roles`). The message complements the living web of (`mot:wpractice:label-memory`); it does not replace a defining statement or its adoption record (`conv:wpractice:commit-locators`).

**Definition (Owner and maintainer)** · `def:wpractice:acceptance-roles` The repository owner decides repository policy; the maintainer is that owner or a delegate authorized by the owner to publish accepted changes. The commit carries the designated maintainer's Git identity, and the maintainer signs it before publication (`gate:wpractice:commit-publication`). This publishing role is distinct from producing the work and examining it (`rule:wpractice:commit-writer`).

**Rule (Who writes the commit)** · `rule:wpractice:commit-writer` The reviewer is someone other than the work's author, writes the message and creates the unsigned commit under the maintainer's Git identity (`def:wpractice:acceptance-roles`). The author may propose wording and evidence; the reviewer answers for the final account matching the accepted tree, including its limits. A maintainer may also be the author or reviewer, but an author cannot become an independent reviewer by changing roles: without another reviewer, publication waits. The reason is (`arg:wpractice:commit-accountability`).

**Argument (An explanation independent of intent)** · `arg:wpractice:commit-accountability` The author's proposal preserves why the work was attempted; the reviewer must explain why the result warrants acceptance (`prin:wpractice:review-confidence`). Those accounts can differ when a change establishes less than intended or exposes another cause. Writing the final message tests that distinction and gives a later reader an account of the accepted result, rather than a transcript of the attempt (`def:wpractice:commit-reason`).

**Rule (One significant reason)** · `rule:wpractice:commit-unit` One commit carries one significant reason, with the documents, code and affected citations needed to make it whole. Small advances toward that reason are not separate commits. Two or three commits illustrates a possible division of large work, neither a minimum nor a maximum: each commit must be independently intelligible and pass the check (`gate:wpractice:label-check`). This keeps both examination and reversal local (`rule:wpractice:commit-revert`).

**Convention (A findable subject)** · `conv:wpractice:commit-subject` Use Conventional Commits form: `type(area): what the change does`, a blank line, then a body. Choose the primary purpose from (`tab:wpractice:commit-types`), with a concrete verb and object rather than “update” alone. The area names the changed subject: reuse its label area when that is the subject, otherwise use a short domain or component name. It is not a label mint or an owner selector, and needs no new label area (`conv:wpractice:areas`).

**Table (Commit purposes)** · `tab:wpractice:commit-types`

|Type|Primary purpose|
|----|---------------|
|docs|Documentary meaning or explanation|
|feat|New implemented capability|
|fix|Correction of implemented behaviour|
|refactor|Implementation structure under the same contract|
|chore|Repository, dependency, tooling or check maintenance|
|revert|Deliberate reversal of an identified change|

**Requirement (A reason that stands alone)** · `req:wpractice:commit-body` Say what changes from the parent, or what combining the parents changes, why it is warranted, and the evidence or limits needed to judge it (`def:wpractice:commit-reason`). The body must stand on its merits: no date or name of a person, agent, loop, model, machine, step, review or letter, and nobody's word as the reason. Do not repeat Git's identity or time fields, add tool-attribution trailers or a generated-with line. If the reason cannot be stated without that history, the change is not ready (`gate:wpractice:commit-publication`).

**Convention (Message layout)** · `conv:wpractice:commit-layout` Use basic Markdown in the body, one source line per paragraph without manual wrapping, as in (`listing:wpractice:first-commit`). Footers are optional Conventional Commits metadata, not a second narrative or attribution list. Mark an incompatible exposed-contract change with `!` before the subject's colon or a `BREAKING CHANGE:` footer, and explain the affected callers and required adaptation; ordinary internal edits need neither (`conv:wpractice:commit-subject`).

**Warning (History without reasons)** · `warn:wpractice:history-without-reasons` Repeated “update” subjects hide changes in a long list; a body that lists files or says only that checks passed leaves the next reader unable to explain or safely undo the change. The linter does not read commit messages. Read the message against the diff and ask what the parent could not express or do, and why this replacement is justified (`req:wpractice:commit-body`); a green tree is not that answer (`warn:wpractice:confidence-substitution`).

**Caveat (Historical label mentions)** · `cav:wpractice:commit-mentions` A message mentions a label as ``kind:area:name`` in doubled backticks or as ``[OWNER-kind:area:name]``; it mints nothing and no checker resolves the mention (`ntn:wpractice:label-forms`). Verify the spelling and its defining source when writing it. A later rename does not repair the old message: its label must be read in the recorded tree or imported source commit, using the old-to-new mapping recorded by the rename (`conv:wpractice:commit-locators`).

**Convention (Locating changes of authority or name)** · `conv:wpractice:commit-locators` Alongside the reason, include the locators in (`tab:wpractice:commit-locators`) when those changes occur. An adoption message points to the labelled decision required by (`rule:wpractice:invariant-adoption`), never supplies adoption by itself. Renewal follows (`alg:wpractice:registry-renewal`), and a rename follows (`rule:wpractice:label-stability`); their messages preserve a route for historical mentions (`cav:wpractice:commit-mentions`).

**Table (Transition locators)** · `tab:wpractice:commit-locators`

|Change|Locators in the message|
|------|-----------------------|
|Invariant adoption|Invariant label and adoption-decision label|
|Imported registry renewal|Imported owner, old and new full source commit IDs, changed meanings or ownership|
|Label rename|Old and new owner-qualified spellings, reason for the rename|

**Rule (Reversal is another change)** · `rule:wpractice:commit-revert` Use `revert(area): what is undone` and identify the original full signed public commit ID in the body, not its unsigned precursor (`verif:wpractice:signed-correspondence`). Explain why reversal is needed now and what remains if it is partial. Restore a coherent tree with its citations and checks, rather than assuming an old patch still fits (`rule:wpractice:commit-unit`). A reversal appends to history; it does not erase the original reason (`gate:wpractice:commit-publication`).

**Rule (Linear integration for now)** · `rule:wpractice:linear-integration` Until the transition in (`dec:wpractice:merge-transition`), main advances by fast-forwarding an examined, signed sequence without merge commits. Moving work onto a changed main does not carry its earlier examination to the resulting tree; apply (`rule:wpractice:integration-examination`) before signing. Public main history is never rewritten (`gate:wpractice:commit-publication`).

**Decision (Merge-only integration at public stability)** · `dec:wpractice:merge-transition` On the project's public stable release, main changes to merge-only integration, replacing (`rule:wpractice:linear-integration`). The policy in force at integration applies even to work examined before the release. Integrate with a merge commit, not by rebase, squash or fast-forward; examine and sign the merge under (`rule:wpractice:integration-examination`) and (`gate:wpractice:commit-publication`).

**Argument (Sequence now, examined bases later)** · `arg:wpractice:integration-history` A linear foundation makes the sequence of accepted reasons easy to follow, but moving work to a new base requires another examination (`rule:wpractice:linear-integration`). A merge preserves the base and tree on which the branch was examined, even when signing replaces its commit identifiers; the combined tree still needs examination. At public stability, preserving those examined bases takes priority over a single sequence (`dec:wpractice:merge-transition`), without changing the order of documents (`rule:wpractice:development-order`).

**Rule (Examine the integration result)** · `rule:wpractice:integration-examination` When the integration base or conflict resolution changes, the reviewer examines the resulting diff, tree and message again and reruns the checks before the maintainer signs. This applies to a rebased sequence now and a merge result later; a mechanically clean operation is not an examination. If main moves again, repeat for the new integration result (`arg:wpractice:integration-history`), (`alg:wpractice:change`).

**Verification (Signed correspondence)** · `verif:wpractice:signed-correspondence` Signing creates a different commit object and identifier. The maintainer checks that its tree and exact message match those examined and that its parents, in order, are the intended signed parents; where signing replaces a parent, check that parent's correspondence too. A mismatch returns to the reviewer; a changed base or resolution requires (`rule:wpractice:integration-examination`). Later historical references use the signed public ID (`rule:wpractice:commit-revert`).

**Gate (Publishing history)** · `gate:wpractice:commit-publication` The maintainer signs only after the reviewer has examined the integration result and written its unsigned commit (`rule:wpractice:commit-writer`), (`rule:wpractice:integration-examination`). Verify signed correspondence before integration into main or other publication (`verif:wpractice:signed-correspondence`); every public commit, including a merge commit, is signed. Follow the active integration policy and its reason (`rule:wpractice:linear-integration`), (`dec:wpractice:merge-transition`), (`arg:wpractice:integration-history`). Public main history is never rewritten: a correction requires another commit (`rule:wpractice:commit-revert`), not an amended public message. The message still needs the judgement in (`warn:wpractice:history-without-reasons`).

**Example (The documentary foundation)** · `ex:wpractice:first-commit` The founding change's primary purpose is documentary meaning, so its type is docs under (`tab:wpractice:commit-types`), even though checking declarations accompany it. The short message in (`listing:wpractice:first-commit`) illustrates that reason and layout, not the published message verbatim. Git history holds the exact accepted wording; an example does not replace the reviewer's account (`rule:wpractice:commit-writer`).

**Listing (Illustrative foundation message)** · `listing:wpractice:first-commit`

```text
docs(wpractice): establish the documentary foundation

Descriptor Wallet has two questions to explain: which descriptors match a type, and how to sign supplied data with a particular descriptor's key and admitted program. Generic key custody belongs here; domain purpose and the database client remain with the consumer.

Introduce the purpose and the discipline for keeping reasons reachable before concepts, designs and guides lead to implementation. Label checking makes the statement web inspectable; it establishes label and Markdown conformance, not the truth of the arguments.

No wallet library is implemented or released by this foundation.
```

## Complete the change · `sec:wpractice:change`

**Decision (Deferred licence text)** · `dec:wpractice:licence-text` The full code licence text is deferred until before the project's public stable release; LICENSE-CODE gives its address for now (`fact:wframe:licences`). This release item remains with the repository owner (`def:wpractice:acceptance-roles`), alongside the integration transition in (`dec:wpractice:merge-transition`).

**Procedure (Review the change)** · `alg:wpractice:change` Read the affected rules and identify the evidence boundary. Revise reasons and citations together under (`rule:wpractice:label-stability`), keep files within (`fact:wpractice:document-homes`), and examine the complete diff, including licence effects, against (`prin:wpractice:review-confidence`). The deferred licence text is recorded in (`dec:wpractice:licence-text`). Check each significant commit under (`gate:wpractice:label-check`); its reviewer writes the message under (`rule:wpractice:commit-writer`). Publication waits for (`gate:wpractice:commit-publication`).

**Procedure (Running the check)** · `alg:wpractice:label-check` The declarations target superloop-lint version 0.15.1 from the superloop-tools repository. From the repository root, run `superloop-lint check --root .` and `superloop-lint fmt --check README.md CONTRIBUTING.md AGENTS.md`, including every other changed Markdown path. The success condition and manual complements are in (`gate:wpractice:label-check`).

**Gate (Current label check)** · `gate:wpractice:label-check` The gate is run for every contribution before signing (`rule:wpractice:integration-examination`), including contributions from authors without superloop-lint installed. Label changes require clean results from (`alg:wpractice:label-check`), with the manual paragraph census (`verif:wpractice:paragraph-census`) and kind examination (`req:wpractice:kind-review`). The present verification entry checks labels and Markdown only; its limits are (`obs:wpractice:linter-boundary`).

**Observation (What passes unnoticed)** · `obs:wpractice:linter-boundary` The linter checks mint/head agreement, kinds, uniqueness, citation resolution and declared ownership. It can still pass a prose paragraph with no environment, an assertion that checks the wrong property, or a false argument with resolving citations. That is why its clean result is evidence about labels, not the confidence sought in (`prin:wpractice:review-confidence`).

**Verification (Paragraph census)** · `verif:wpractice:paragraph-census` Count prose blocks under (`def:wpractice:prose-paragraph`) against non-structural paragraph mints; the counts must agree. Count structural mints separately by title, division and display family (`conv:wpractice:display-kinds`). A bare display head and its data add no prose paragraph; its introduction and any resumed prose do. Check each display's own mint and introduction, then examine kinds and citations (`req:wpractice:kind-review`). This covers omissions the linter allows (`obs:wpractice:linter-boundary`).

**Convention (Source lines)** · `conv:wpractice:prose-form` Keep each Markdown paragraph, list item and table row on one source line, so the unit being changed is also the unit being read (`def:wpractice:prose-paragraph`).
