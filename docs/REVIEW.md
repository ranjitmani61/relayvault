# RelayVault engineering review and release decision

> Historical rc1 assessment. For the later candidate see [rc3 changes and compatibility limits](RELEASE.md#030rc3-release-notes).

**2026-12-23 · 0.3.0rc1 · local candidate**

Recommend a supervised local evaluation by developers switching assistants. Keep sensitive originals and recovery under a trusted operator. Require independent review before high-sensitivity deployments. Defer public release, shared production service and commercial commitments. The main gain is a checkable continuation workflow with a concurrency guard, explicit evidence and exact recovery. Benefits to actual developer productivity remain an open question.

| Evidence | Where to inspect |
| --- | --- |
| First handoff and working acceptance task | [Quickstart](../README.md), [three-client scenario](DEMO.md) |
| State format, transactions and interfaces | [Architecture](ARCHITECTURE.md), [API and compatibility matrix](INTERFACES.md) |
| Security engineering | [Trust boundaries](SECURITY.md), [recognition limits](DETECTION.md), [recovery](RECOVERY.md), [reporting](../SECURITY.md) |
| Validation and investment | [Benchmarks with samples](BENCHMARKS.md), [pilot evidence](VALIDATION.md), [competitive review and strategy](MARKET.md) |
| Delivery | [Release notes and verification](RELEASE.md), [contributing](../CONTRIBUTING.md) |

## Independent baseline

The starting checkout was clean on main at `16ba671`, with 12 commits from the original release through the safe field-slot change. The two tags were v0.1.0 and v0.2.0. The latter points to `a10518e`, after the concurrent initialization and WAL fix. Later changes include CI dependency scanning, registry metadata, instructions and safer review errors. Source still reported 0.2.0. All 11 original application modules, three scripts, the demo, tests and corpora, metadata, lockfiles, Docker build, workflows and both existing guides were in scope. No previous general performance harness was in the tracked tree. The original detector report measured curated containment and benign alarms. Historical provider results are recorded in [release history](RELEASE.md#recorded-live-provider-contracts).

Before edits, `.venv/bin/python -m pytest -m 'not live' -q` on macOS and Python 3.12.16 gave **153 passed, 1 deselected in 17.04 s**. The starting environment passed pip check. No real vault, private transcript, production configuration or live provider credential was needed. Evaluation used new homes, synthetic files, isolated client settings and archived code. Public metadata and package digests were checked separately from local builds.

* The [PyPI distribution](https://pypi.org/project/relayvault/0.2.0/#files) matched the published wheel digest. Its engine bytes matched the tag. The original local wheel with the same version was different and lacked the concurrent-startup fix. The original sdist SHA-256 started `eec49941`, versus `826abf1c` in PyPI metadata. Original files were preserved. See [wheel hashes](VALIDATION.md).
* The [official registry record](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.ranjitmani61%2Frelayvault/versions/0.2.0) returned active and latest with the expected name and stdio command. The checked-in manifest validated against its [declared schema](https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json). Its public version remains 0.2.0 until publication is authorized and verified.
* Open repository items observed were dependency proposals for MCP, Hatchling, editables and cryptography. Major SDK or cipher library changes need compatibility work and are not assumed safe from version range alone. The hash-locked runtime audit found no known advisories. Development audit reported 30 findings against filelock 4.2.10. The regenerated development lock changes only that pin and hashes to 4.7.0. Both final audits were clean at run time. This covers reported Python package advisories, not base OS packages, compiler integrity or undisclosed defects.

### What was already sound

The original product had a coherent local core. SQLite transactions serialized automatic appends. Full content hashes, keyed row and head integrity, independently derived keys and authenticated record identity justified retaining format v2. Strict default restoration, workspace checks, conservative review, copied maintenance, local-only approval, real MCP transports and synthetic provider exercises were valuable. The CI matrix, pinned actions and manual trusted publisher workflow were worth preserving. The principal gaps involved failure paths, readiness claims and cross-client semantics. Replacing SQLite, building a web UI or adding remote classification would not directly address those gaps.

## Prioritized backlog and previously missed requirements

Severity is impact under the stated assumptions. **P0** blocks the affected use, **P1** can cause loss, disclosure or incorrect continuation, **P2** limits usability, evidence or scale. “RC” means the acceptance behavior was exercised locally. The tables identify evidence, affected users, dependencies and the remaining closure condition.

| Priority and affected workflow | Baseline evidence and consequence | Action, dependency and acceptance |
| --- | --- | --- |
| P0 operator recovery | Restoring from an empty directory initialized keys and an empty database in the source and reported success. A typo could look like a successful restore. | RC requires existing private files, validates the read-only snapshot and publishes exclusively. Missing, truncated, wrong-key, uncommitted WAL and interrupted cases in [recovery tests](../tests/test_recovery.py) preserve source data and refuse partial publication. |
| P1 local confidentiality | Passing a secret to the first model before commit defeats later masking. Same-UID agents can read key material. | RC demo preprocesses before the first tool call. Separate service and operator identities remain a P0 prerequisite for hostile agents. Independently demonstrate denial of home, environment, CLI, backups and recovery routes before shared use. |
| P1 concurrent writers | An explicit parent skipped head verification. Two receivers could silently displace work. A post-transaction receipt scan could report failure after persisting data. | RC checks the current head even on forks, compares optional expectations and scans the receipt before commit. Six competing guarded writers yield one winner. Forced receipt failure leaves no rows. See [continuity tests](../tests/test_continuity.py). Clients must negotiate support. |
| P1 integrity and replay | A missing secret could pass full verification. An earlier valid head could obscure newer retained writes. Even an internally consistent old snapshot can be stale. | RC checks snapshot membership, schema, metadata and local order. A separately trusted receipt rejects an older valid copy. External automation and trusted freshness records remain deployment responsibilities. |
| P1 credential placement | Set equality accepted reordered or duplicated provider tokens. A valid token can be copied into another field. | RC checks the exact synthetic artifact and permits an independently approved masked-file digest before CLI restoration. [Wire tests](../tests/test_providers.py) reject swaps and duplicates across five provider envelopes. Intentional edits still require trusted review. |
| P1 developers with real configuration | The challenge exposed missed DSN credentials, refresh tokens, international identifiers and overlapping spans. A structured password label could be detached from a weak value. | RC extends deterministic detection and protects map fields. Compare [exact labels](DETECTION.md), raw outputs and seeded escaped strings. Residual 7/44 misses rule out unattended confidentiality guarantees. |
| P1 API clients | SDK coercion could drop fields or expose supplied values in validation errors. The published server accepted two supposedly guarded creates. Stdio grants could be supplied as strings instead of permission lists. | RC validates shapes and explicit grants, rejects duplicate access keys in JSON, sanitizes errors, caps HTTP buffering and limits restoration expansion. Verify malformed MCP arguments in replies and stderr, REST chunked 413, 401/403 and active grants. Test each real proxy separately. |
| P1 operators handling files | File identity and size could change between checks and reads. An unsafe migration map could be copied. Directory publication could replace an empty racing target. | RC checks opened descriptors and final components, bounds reads, checks metadata and uses exclusive rename on tested platforms. Parent directories and concurrent editor control remain trusted. |
| P1 release maintainers | Different archives shared version labels. A direct wheel build could include arbitrary package-directory files. The former Linux runtime linked SQLite 3.46.1 without a documented WAL reset fix in its [vendor changes](https://metadata.ftp-master.debian.org/changelogs/main/s/sqlite3/sqlite3_3.46.1-7+deb13u2_changelog). | RC narrows packaging and container contexts, checks archive membership and hashes, pins base manifests and requires a newer runtime SQLite. Release requires a clean rebuild, installed smoke and artifact review. |
| P2 receiving agents | The five original state fields lacked concise evidence, constraints, uncertainty and approval slots. Long histories duplicate lineage in the prompt. No local CLI commit or checkout. | RC adds typed optional context, CLI parity and compact output with verified ancestry. A three-role fixture exercises two writes, receiver shutdown, a failed test, its repair, stale retry and recovery. No claims of model cognition. |
| P2 maintainers and researchers | Two frozen tickets have near-identical underlying fixes. Scoring only gates source release. Five assignments had zero recorded participant outcomes. | Preserve the frozen rehearsal. Pre-register a different second bug, blinded independent acceptance, isolated receiver and numeric outcomes in the [pilot amendment](VALIDATION.md). Obtain authorization before recruitment, spending or collecting external data. |

### Failed attempts and corrections

The first added continuity run had eight failures and one passing interruption check against the older behavior. The process-stop check already recovered the previous commit. A later integrated run caught five multiline assignment and folded-header regressions with 274 other tests passing. All five are now regression cases alongside a blank dotenv assignment. A subsequent three-test failure covered a malformed SQLite value and the two new operator checks. Four final failing checks prompted broader damaged-marker recognition and single-pass record authentication during full verification. All were rerun. A historical drill initially approved the fixture before checking pending review. Reordering the harness verified the intended gate. The optional SDK 2 test exposed verbose fallback validation logging, leading to the conservative MCP log level. Early builds with inconsistent provenance were kept separate.

## Final evidence

| Check | Result and boundary |
| --- | --- |
| macOS 15.7.5 arm64, CPython 3.12.16 / 3.11.18 | 292 passed, zero failed, zero skipped and one live test deselected on each. 29.50 / 26.59 s. Linked SQLite 3.54.1 / 3.53.1. |
| Linux arm64 disposable Python slim containers, 3.12.16 / 3.11.18 | Same 292 passed and one live deselected on each, 29.37 / 29.28 s. Offline test containers included loopback transports. These matrix images linked SQLite 3.46.1. The separate deployment image uses Alpine and SQLite 3.54.1. |
| Live selection without opt-in | One explicit skip, 292 deselected. No provider billing, live continuation or refreshed customer evidence. |
| Protocol and product | [Compatibility matrix](INTERFACES.md). Three default tools discovered by Codex and connection reported by Claude Code. SDK 2.4.1 client auto mode completed stdio write/read. Separate real REST check exercised missing auth, append, conflict, checkout and chunked rejection. |
| Recovery | Git 0.1.0 and published 0.2.0 through upgrade, backup, rotation and restore with custom salt, two branches and three checkpoints. A 0.2.0 reader verified and extended an RC checkpoint when carrying forward its reserved artifact. |
| Detection | Original 26 positives and 17 benign examples passed. New challenge precision 37/40, recall 37/44, benign alarms 3/28, exact round trips 72/72. Misses can round-trip unchanged. |
| Delivery | Ruff lint and formatting, pip check, two lock audits, local builds, archive validation, wheel and source installations in separate environments, both demos, non-root container and maintenance smoke. No hosted Actions run, publication, Windows test, third-party penetration test or external provider call. |
| Product evidence | Frozen kit checksums 22/22. Both reference ticket solutions passed 7/7 in mechanical replay. No participants. One earlier reported calibration gate of 4/4 cannot establish task continuation. |

## Acceptance and release gates

| Criterion | Decision and completion requirement |
| --- | --- |
| 1. Genuine need | Plausible. Multiple products target interrupted coding work. P2 requires observed use and repeat adoption. |
| 2. Accurate transfer | Demonstrated with scripted roles. P1 requires independent user and agent tasks against hidden acceptance checks. |
| 3. Protection at the boundary | Conditional on local preprocessing and review. P0 for any claim of automatic protection of unrelated model traffic. |
| 4. Authorized recovery | Demonstrated for supported synthetic values, known key and trusted operator. Lost keys and hidden copies remain risks. |
| 5. Authorization | Scoped application paths tested. P0 before hostile shared use requires OS separation, revocation and tenant isolation tests. |
| 6. History | Sound within stated keyed-record assumptions. P1 for unattended freshness requires independent capture and monitoring of receipts. |
| 7. Interruption | Process interruption, staged copy and rollback covered. P1 for production needs physical fault, disk-full, sustained contention and recovery-objective drills. |
| 8. Onboarding | Clean installs, first-checkpoint and recovery examples executed. P2 needs independent setup times and observed errors. |
| 9. Integration | Partial, by client and protocol. P1 before claiming named end-to-end integrations requires approved runs recording model, versions and outcomes. |
| 10. Tests | Non-live suite passes all four local environments. Live selection skipped as designed. |
| 11. Performance | Local latency and byte measurements only. P2 requires preregistered comparative task outcomes before efficiency claims. |
| 12. Delivery | Local artifacts verified. P1 before release requires CI on the exact revision, current advisory checks, operator sign-off and approved live gate. |
| 13. Limitations | Documented for this scope. Re-evaluate on every policy, SDK and key-management change. |
| 14. Independent assessment | Reviewable code, fixtures, raw timings and trust model available. P1 requires an actual external assessment before claiming assurance. |
| 15. Intended maturity | Suitable for a supervised single-owner pilot. Shared production and commercial launch remain blocked. |

## Roadmap and final judgment

1. **Before public release**, review the exact diff, run hosted CI and confirm the private reporting channel. Rehearse restore with a separate operator. Run an authorized synthetic contract against each provider being advertised, including the stricter echo check. Do not update the registry until the published package and digests are verified.
2. **Before making a productivity claim**, execute the amended paired pilot. Count failed setups and rescues. Compare with Markdown plus operator recovery and then a close alternative with equivalent secret custody. Evaluate the burden of writing checkpoints before adding automatic capture or a UI.
3. **Before relying on unattended agents**, test a separately permissioned broker and signed-in principals, per-operation audit, gateway budgets, cancellation, branch receipts, retry IDs and retention. Evaluate native SDK v2 in a compatibility branch. Test long histories under sustained multiprocess load and verify that stale approvals cannot silently replace new ones.
4. **Before a team offering**, secure a design partner and deployment cost model. Require tenant separation, external key custody and recovery, role management, independent audit, region and deletion policy, availability objectives and incident ownership. Start with optional support or maintained integrations. Avoid hosted plaintext custody until evidence justifies the operational burden.

**Implementation and engineering** are strong enough for local evaluation, with backward-readable state and reproducible regression checks. **Security** is bounded by the OS owner, detector coverage, key custody and independently retained evidence. **Usability** is demonstrated mechanically and remains unmeasured with new developers. **Production readiness** is limited to supervised evaluation, with no operational SLA. **Commercial readiness** is exploratory. **Technical differentiation** is the combination of explicit branch-aware state, reviewed export, local restoration and an inspectable verification procedure. The [primary-source comparison](MARKET.md) establishes overlap and a testable positioning hypothesis, without proving unique technology or market leadership.
