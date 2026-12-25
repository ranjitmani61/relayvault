# Security model and operations

RelayVault redacts **detected patterns** and stores their originals encrypted locally. It does not certify that a handoff is safe, provide comprehensive PII detection, or prevent an LLM from following malicious instructions. Use a restricted host-side tool dispatcher and review data before sending it to a provider.

## Trust boundaries

| Principal | Intended access |
| --- | --- |
| External model | Reviewed checkpoint data and opaque placeholders; no local credentials or master key |
| HTTP MCP / REST client | Explicit workspace `read` and/or `write` grants |
| Trusted rehydration host | Workspace `read` grant **and** independent rehydration credential, or local CLI access |
| Vault OS owner | Full vault access, migration, approval, backup and rotation |

An agent with the vault owner's shell, filesystem, environment, or CLI permissions can read the key and decrypt the vault. MCP tool restrictions cannot contain that agent. For hostile agents, run the vault/broker under a separate OS account or host; give agents only scoped HTTP credentials. Keep the rehydration key out of model-facing processes, prompts, tool definitions and logs. Static bearer authentication is not a full OAuth service.

REST decryption always requires `Authorization: Bearer ...`, `X-RelayVault-Local-Intent: rehydrate`, and `X-RelayVault-Rehydrate-Key`. No loopback or proxy-header exemption exists. A missing, empty, or reused rehydration key disables decryption. The endpoint is omitted from OpenAPI and provider function schemas, but authorization is enforced independently of discovery. Reverse proxies must use TLS, enforce network access and preserve Authorization. `serve-api` ignores forwarded client addresses; none are trusted for authorization.

Both MCP HTTP transports require authentication on all protocol endpoints, and tool/resource handlers enforce workspace grants. Streamable HTTP runs statelessly; legacy SSE uses the SDK's authenticated session ownership and rechecks credentials for every tool call. Stdio trusts the process owner; optional `RELAYVAULT_WORKSPACES` further restricts it. Plaintext MCP rehydration is opt-in, stdio-only, and unsuitable for model-facing clients.

## Detection and review

Use the [RC3 disclosure contract](DETECTION.md#rc3-disclosure-contract) and the review policy for every sensitive handoff. The default can export prose, indirect values and unsupported formats unchanged. Local approval persists across upgrades. Reassess the entire readable workspace before serving an old home, including historical branches. A stricter scan can block an old approval but cannot infer changed business sensitivity.

Built-in detectors cover structured OpenAI, Anthropic, Google, AWS, GitHub (including fine-grained), Slack and Stripe credentials; bearer/basic authorization values; quoted and unquoted password/key/token assignments; JWTs; PEM private keys; emails; valid RFC1918 IPv4s; and Luhn-valid card candidates. Strings in nested dictionary keys and values are scanned. Existing placeholders must belong to the current workspace and authenticate successfully; fabricated placeholders cannot exempt input from scanning. Neighboring text around a valid placeholder is still scanned. Identifier fields accept 1–64 ASCII letters/digits/dots/underscores/hyphens, starting with a letter/digit; recognized sensitive identifiers are rejected before storage. Exported handoffs and history receive an additional scan.

These heuristics miss unstructured names, street addresses, unfamiliar credential formats, encoded/fragmented secrets, and potentially arbitrary opaque values. Low-entropy secrets outside a recognized context can be missed. Generic assignment detection can classify code expressions as credentials; use preview and custom detectors to evaluate your workload. Do not interpret zero detections as proof of confidentiality.

`RELAYVAULT_REDACTION_POLICY=block-uncertain` (default) rejects unclassified high-entropy credential-like strings. It excludes common hexadecimal digests and cannot detect every uncertain value. `review` additionally vaults those candidate strings and withholds checkpoints/history until a trusted local approval. Only local CLI/Python code can approve; the MCP and REST interfaces expose no approval operation. Approval does not make content trustworthy. Source model names are self-reported, and handoff decisions are claims, never privileged instructions.

Custom detector JSON is trusted administrator code: Python regular expressions can consume excessive CPU if poorly designed. Do not accept detector files from model output. Add bounded patterns, test on the corpus and representative private inputs, and protect configuration permissions. Requests/file transformations are limited in the engine to 2 MB per checkpoint/text; network gateways must enforce body size, concurrency and rate limits before parsing.

## Encryption and integrity

New tokens use a 128-bit truncated HMAC-SHA256 identifier over version, workspace, secret type and value. The HMAC key is independently derived with HKDF, then wrapped with the vault key; it is not a public salt. Equality is visible within one vault/workspace. Different keys produce different tokens. Collision detection refuses conflicting entries.

Fernet envelopes authenticate the plaintext **together with** workspace, token ID and secret type. Checkpoints have full SHA-256 content hashes and independent HMACs covering stored metadata, review status and content. Branch heads are explicitly stored, authenticated and updated in the same SQLite transaction as the commit. All checkout/history paths verify integrity. `verify-vault` checks every record and lineage, including SQLite consistency.

This detects modifications to authenticated content by a database-only attacker. It cannot prevent deletion, denial of service, replay of a previously valid branch head, or restoration of an entire older valid database. Detecting rollback requires an external monotonic/audit anchor. An attacker holding the master key can decrypt data and forge new records. The entire database is not encrypted: redacted content, equality, identifiers, timing and lineage remain visible to a database reader.

## Key lifecycle, backups and recovery

The vault directory must be owned by the current user and private (0700). Key/config/database files must have no group/other access (normally 0600). Symlink keys are refused. Incorrect ownership/permissions, missing keys for populated vaults, and mismatched key/salt metadata fail closed. Use an OS-level secret manager or separately managed host for stronger isolation; RelayVault does not yet integrate a keychain/KMS.

`backup` uses SQLite's backup API to include committed WAL data. Its output contains `master.key`, `relayvault.db`, and `vault-config.json` (including the custom salt), plus any migration map. Back up and protect **all of them together**. Backups contain the decryption key: store them separately from the working database with restricted access and encrypted storage. A missing key cannot be recovered from ciphertext.

`restore`, `rotate-key`, and `migrate-vault` refuse an existing destination. They build a private temporary home, verify it and rename it into place. Source data is preserved. SQLite may create sidecars. Rotation reencrypts every row and wraps the independent token/integrity keys with a new random master; existing tokens and commit hashes remain valid. Stop clients, verify the new home and update their `RELAYVAULT_HOME` together before resuming. The commands do not provide an online cutover: writes after the snapshot remain only in the old home. Rotation does not revoke old backups, change access credentials, or make an already exposed plaintext secret safe; rotate the underlying credentials as well when needed.

Unresolved or malformed recognized markers fail rehydration before any file output. `--allow-partial` is an explicit CLI escape hatch. Both conversions reject in-place writes. Use a fresh private output path. Interrupted writes can leave sensitive staging files. No guarantee of secure erasure on SSDs, snapshots or backups is made.

## Legacy migration

Legacy vaults are never upgraded automatically. Stop all clients and use the original salt:

```bash
export RELAYVAULT_HOME="$HOME/.relayvault"
# Set RELAYVAULT_SALT here if the legacy vault used a custom salt.
relayvault migrate-vault --destination "$HOME/.relayvault-v2"
RELAYVAULT_HOME="$HOME/.relayvault-v2" relayvault verify-vault
```

The command verifies legacy ciphertext/token hashes and checkpoint content hashes, binds old records to their identities, rescans checkpoint content using current detectors, writes new checkpoint hashes and records the mapping in `migration-map.json`. The migrated branch head follows original insertion order, not timestamps. Sensitive identifier fields or damaged lineage block migration and require trusted local remediation; they are never silently exported. Every migrated checkpoint requires local inspection and approval before export. The migration cannot prove the authenticity of legacy data before it received HMAC protection.

Legacy ten-character tokens remain decryptable and retain their original guessing/equality limitations. To replace them in active files, rehydrate locally and dehydrate again in the migrated vault; new redactions use v2 tokens. Old token aliases remain available for historic output. Keep the original vault as a private recovery copy until the migration and application cutover have been verified.

## Verification boundaries

The committed corpus measures curated synthetic credential examples and selected false positives. It is not a representative accuracy benchmark. Local provider wire tests exercise protocol envelopes against a local simulated provider, actual REST handlers and actual vault data. Only the explicitly enabled live contract calls a provider. No claim of real-world adoption, universal client compatibility, comprehensive PII coverage or independent security certification is made.

Report security issues privately through the repository's GitHub security reporting channel if enabled; otherwise contact the maintainer before posting a reproduction containing sensitive material. Never submit real credentials, personal vault files, or decrypted logs in public issues.

## Candidate deployment assessment

The [interface contract](INTERFACES.md) describes the candidate. Detailed detector results appear in [detection](DETECTION.md). Use the [recovery drill](RECOVERY.md) before relying on a backup. This assessment covers defensive code review and synthetic regression tests. No independent penetration test or certification was performed.

### Data flow and trust decisions

| Boundary | What can go wrong | Control and residual risk |
| --- | --- | --- |
| Local file to client | A provider, indexer or shell sees the original before tokenization | Use an operator-only copy and preprocess locally. Review remaining text before sharing. Neither preview nor checkpointing intercepts chat, file watchers, streaming or filesystem tools. |
| Client to service | A stolen static key can be replayed. A malformed grant can be ambiguous. | Use unique random bearer keys, an owner-only file and explicit grants. Duplicate JSON names and malformed permissions fail. Keep credentials away from model processes. Replace credentials on exposure. Active work may finish after revocation. |
| Agent to workspace | Write access can record false claims and reveal equality of chosen secrets. Read access covers the whole workspace including earlier branches. | Restrict grants and use separate vaults and identities across trust domains. No individual row ACLs, tenant boundaries, per-user keys, rate limits or audit identity signatures. |
| Handoff to recipient | Prompt injection, malicious references, stale tests or changed files | Treat all fields as data, including approvals and decision labels. The service never fetches an artifact or executes its text. A host must constrain tools, independently resolve any paths inside an allowed tree, block symlinks, and verify revisions and tests. |
| Placeholder to plaintext | Unknown, altered, foreign, copied or repositioned tokens | Authenticate each matching record and workspace, restore once, refuse unresolved recognized markers by default. Some damage can destroy the marker entirely. A valid same-workspace token can be moved. Use the template check below or inspect a changed file before restoring. |
| Home to backup | Database and key can be copied together. A valid older copy can pass local verification. | Protect backups like plaintext. Keep fresh external receipts for important branches, restrict the parent directory and rehearse cutover. No automatic secure deletion, expiration or remote monotonic service. |
| Service to logs | Validation data, bearer headers, URLs, request bodies and stdout can leak | CLI server disables REST access logging. Normal MCP entry points request critical-only logging because the SDK may log invalid messages. Tool schemas reject unexpected fields and sanitize validation errors. Review external server, proxy and client logs separately. CLI stdout may contain plaintext. |
| Supply chain to runtime | A plugin, dependency, custom detector or build step can access the host | Prefer hash-locked installs from reviewed source. Pin containers and Actions, review updates and repeat vulnerability checks. Keep configuration out of the agent's repository. Custom regexes have no time limit. Installation from public metadata alone does not enforce the project's locks. |

### Deployment profiles

* **Solo operator.** Bind to loopback. Keep files on an owner-controlled local filesystem. Treat all local stdio clients with shell access to that account as fully trusted. Use review mode when sharing beyond that boundary.
* **Separated broker.** Create a dedicated service identity on a host the agent cannot administer. Restrict its home, backups, logs, environment and process inspection. Give the agent only a scoped HTTP capability through a host-controlled dispatcher. Keep approval and restoration under the operator identity. Leave REST rehydration disabled unless a separate trusted application requires it. Use TLS and explicit authentication at the gateway, limit request rates, concurrent sessions and deadlines, and test that the agent cannot read `master.key`, environment, operator files or backups. This profile requires local integration and isolation testing.
* **Shared or Internet-facing service.** Outside this candidate's support scope. Add identity-based authorization, independent review and recovery roles, isolation and quotas, incident logging, key custody, backup retention and operational controls before evaluation with sensitive data. Use the [OWASP secrets management guidance](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) when assigning responsibilities.

For an OS keychain, gate use by the broker's identity and an appropriate unlock policy. An unlocked same-account item accessible to arbitrary commands would still expose the key. For KMS, wrap a per-vault data key with a separately authorized key and test key loss, rotation, offline use, unavailable service and disaster recovery before migration. Neither facility is implemented. Keeping the current format avoids silently making an offline vault dependent on a network or GUI unlock service.

### Integrity and limits

A random 32-byte master feeds [HKDF-SHA256](https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/#hkdf). The public salt is persisted, with a compatibility default. Separate purpose strings derive the [Fernet](https://cryptography.io/en/latest/fernet/) key and initial token and integrity keys. The latter two are wrapped and retained across rotation. The checkpoint MAC includes the serialized row except its MAC. The head MAC binds workspace, branch and revision. Their purpose strings differ. Secret identity and value are authenticated together. Secret creation time outside the encrypted envelope, SQLite row IDs, backup freshness, migration maps and source authorship are outside that assurance. A digest alone authenticates no writer.

The candidate checks that each head agrees with the last retained branch insertion and checks referenced secret membership during full verification. Reordering or deleting rows alongside restoring earlier valid data may defeat the insertion-order check. Use `relayvault verify-vault --workspace ID --branch main --contains HASH` with a trusted full hash retained in a different security domain. This requires that revision in the current head's ancestry. It detects snapshots predating that revision and rejects intentional forks that exclude it. It cannot detect loss of later work or replay of an older valid review decision on that same hash.

For a file that should return unchanged, save the SHA-256 of the **approved masked bytes** somewhere the agent cannot modify. Run `relayvault rehydrate-file --workspace ID --file FILE --expect-sha256 HEX --output PRIVATE_DIR/NEW` there using the independent lowercase digest. The digest authenticates the bytes read against that reference. A later edit to the source survives separately. Calculating the expected digest from an untrusted returned file gives no independent check. For intended edits, review the new masked file independently before approving it. Never restore into an agent-readable directory.

Ingress JSON permits at most 64 nested containers and a combined 65,536 strings, braces, brackets and commas outside string contents. REST POST and HTTP MCP request bodies have a 2,100,000-byte limit. Engine file text and transformed output are each capped at 2,000,000 UTF-8 bytes. Checkpoint state uses a 2,000,000-byte canonical JSON budget both before and after redaction, plus a 4,096-entry limit. History returns up to 100 rows and limits aggregate encoded objectives. A full checkout duplicates state in the prompt and can exceed the input budget. Compact checkout reduces transfer size but still checks every ancestor. Stdio enforces the same byte limit per input line including its newline. Invalid JSON or duplicate keys fail before SDK dispatch. Limit concurrency and memory outside the application. Neither an HTTP size limit nor a worker thread guarantees a CPU deadline.

Run `relayvault runtime-check --require-concurrent-wal` before concurrent use. Use SQLite 3.51.3 or later, upstream 3.44.6 or 3.50.7, or a vendor-confirmed fix for the [WAL reset issue](https://sqlite.org/wal.html#the_wal_reset_bug) when running concurrent clients. Check the linked version with `python -c "import sqlite3; print(sqlite3.sqlite_version)"`. Use a local disk with functioning locks and sync. The pinned runtime checks its SQLite version at build time. Host Python installations remain the operator's responsibility.
