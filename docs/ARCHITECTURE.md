# Architecture and persistence contract

RelayVault is an explicit task snapshot store. Clients decide when to save, which evidence matters and how to verify it. Each commit is a full snapshot of a task with one optional parent. A workspace contains branches and shares one token namespace. Branching can cross branches within a workspace. A branch name has no access-control effect.

```text
operator-only original -> preview / local tokenization -> reviewed input
                                                              |
                        CLI or stdio / bearer-scoped REST or HTTP MCP
                                                              |
strict checkpoint model -> validate -> writer transaction -> authenticated receipt
                                      |        |
                              encrypted rows   checkpoint + head
                                      |        |
trusted restoration <------ local key |        +--> verified read -> review gate
                                                               -> outbound scan
                                                               -> untrusted receiver data
```

[CLI](../relayvault/cli.py), [REST](../relayvault/rest_api.py) and [MCP](../relayvault/mcp_server.py) call the same [engine](../relayvault/engine.py). [Contracts](../relayvault/contracts.py) describe public shapes. MCP preserves its required collection arguments. [Access](../relayvault/access.py) evaluates grants, while owner-only operations remain local by default. [Detection](../relayvault/redaction.py) returns spans without storage. [Crypto](../relayvault/crypto.py) owns key loading and derivation. [Files](../relayvault/files.py) and [maintenance](../relayvault/maintenance.py) publish staged outputs. [Providers](../relayvault/providers.py) is an opt-in synthetic checkout contract, independent of the server request path.

## Storage format v2

| Object | Role and invariant |
| --- | --- |
| `vault_meta` | One `keys-v2` entry. Its encrypted key envelope must match the master and salt. Existing schemas must match the v2 definitions. Custom tables or indexes can cause rejection. |
| `secret_vault` | Token primary key, workspace, kind, ciphertext and time. Stable ID for identical value, kind, vault and workspace. On insert conflict, decrypt and compare. Never silently overwrite mismatched plaintext. |
| `checkpoints` | Full SHA-256 primary key over the sorted ASCII-escaped Python JSON payload with default separators and no NaN. Includes workspace, branch, parent, model, objective, time and decoded collections. MAC additionally binds stored JSON representations, counts and review flags. Approval changes the MAC and preserves the content hash. |
| `branch_heads` | Composite workspace and branch key. Authenticated reference to an existing matching revision. Insertion order determines recency, independent of wall-clock changes. |
| `master.key`, `vault-config.json` | Private OS files outside SQLite. Configuration carries the public salt. Back up together with a coherent database snapshot. |

After tokenization, typed context uses the artifact label `relayvault-context.v1.json`. The canonical JSON contains `format="relayvault.context/1"`, `notes` and a binding using the existing MAC with purpose `context-v1` over workspace, branch, creation time and notes. The stored artifact remains part of the v2 hash. Only an authenticated canonical envelope bound to this revision is decoded. An ordinary file with the same name can be stored without typed context. Rename the file before combining it with new notes. Unbound rc1 notes and raw copies by older writers remain accessible as artifacts. Explicitly review and re-enter those notes when continuing.

## Operation boundaries

* Initialization uses private files, exclusive key creation, WAL setup with bounded retries, a schema transaction and atomic config publication. Opening a legacy database requires explicit migration. Never delete or recreate a missing key to clear an error.
* Writes use an independent SQLite connection with foreign keys enabled, trusted schema disabled, a 15-second busy timeout and FULL synchronization. `BEGIN IMMEDIATE` serializes writers before selecting the head. Validate metadata and precondition, choose and verify the parent, tokenize, insert, authenticate head and scan the receipt in that transaction. Exceptions roll back token and checkpoint writes. A transport disconnect after commit can still leave the client uncertain of success.
* Checkout opens a read transaction, verifies the selected row and referenced secrets, applies the review gate, walks the same-workspace parents and checks each MAC and hash. Presentation and outbound scanning use that snapshot. History verifies heads for included branches and the ancestry and references of each returned row. Both operations also verify loaded key metadata. Pending ancestors contribute only hashes to full lineage. Full verification separately checks the schema, key envelope, SQLite integrity, every secret, references, heads, parent existence and cycles. Each secret is decrypted once in that verification snapshot. Optional external receipts set a lower bound for one branch.
* Standalone file tokenization commits records before publishing transformed bytes. Separate-file publication uses an exclusive hard link in a private directory and never replaces an existing path. A failed write can leave unused encrypted records. Backups and rotation stage a new home on the destination filesystem. Separate filesystem and database operations are not one distributed transaction.
* No pruning runs automatically. Full snapshots grow with content and commit count. Secret deletion must account for references in external files and older backups. Before implementing garbage collection, design a reference inventory, operator-approved retention and recovery tests. Cross-host replication, merge conflict resolution and remote key services are outside the current design.

For deployment assumptions see [security](SECURITY.md), for operation steps see [recovery](RECOVERY.md), and for measurement see [benchmarks](BENCHMARKS.md).
