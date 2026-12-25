# Handoff contract and compatibility

## Sending a checkpoint

Use a snapshot of the current task. Include facts the receiver cannot cheaply reconstruct. Record an observed failure, the reason for the last decision and the smallest useful next action. Identify the repository and revision in evidence. Preserve the current constraints across every switch. Avoid entire logs. Checkpoint before a usage limit, context reset or expensive step and again after important evidence changes.

The [quickstart](../README.md#your-first-checkpoint) is a complete JSON request for REST or CLI. MCP additionally requires the four collection fields even when empty. Unknown request fields are rejected. The Python models live in [contracts.py](../relayvault/contracts.py).

| Commit input | Meaning |
| --- | --- |
| `workspace_id`, `source_model`, `objective` | Required strings. Stable project or task ID, self-reported producer and nonblank goal. No workspace registration needed locally. Provision HTTP grants first. |
| `locked_decisions`, `failed_approaches`, `next_steps` | Ordered lists of strings. Include reasons. Empty by default in REST and CLI. A prior decision cannot override a current user instruction. |
| `artifacts` | Map of label to UTF-8 text. Prefer repository-relative paths. Neither paths nor URLs are followed. No implicit file upload, checkout, execution or attachment. |
| `context` | Optional object. Each field is a list of strings. Empty lists may disappear. Use `completed`, `constraints`, `checks` (command and observed result), `risks`, `environment` (dependencies and versions), `approvals` (pending decisions), `evidence` (revision and sources) and `open_questions`. Approval notes carry no authority. |
| `branch` | Defaults to `main`. Workspace, branch and model names are nonsensitive ASCII identifiers, 1–64 characters. Begin with a letter or digit. Remaining characters may also include dot, underscore and hyphen. |
| `expected_head` | Optional concurrency guard. Send `"absent"` for branch creation, or the full 64-character lowercase hash returned at checkout. Omission retains automatic append. |
| `parent_hash` | Explicit historical parent in the workspace. Omit for a normal append. For a fork, specify the original revision, a new branch and `expected_head="absent"`. On an existing branch a different parent conflicts even without a guard. Guarded writes and new forks authenticate the parent chain and referenced secrets. Unguarded automatic append checks the head and its direct references. |

A successful receipt contains the new `commit_hash`, `parent_hash`, `uri`, workspace, branch, producer, numeric Unix `created_at`, `redactions_applied` and `review_required`. Store the hash separately if you need evidence of freshness. The URI is a locator string. The only registered MCP resource resolves the branch head.

## Receiving and retrying

1. Request `workspace_id`, optionally `branch`, `target_model` and `compact`. A full `commit_hash` selects that revision in the workspace regardless of branch. Check the returned branch, revision, timestamp and repository evidence.
2. Default responses contain state, review status, counts, source, target, URI, oldest-first `branch_lineage` and a JSON-based `synthesized_handoff_prompt`. For a structured client use `compact=true`. This replaces the lineage array and prompt with `lineage_depth` and an untrusted-data notice. The state still contains the immediate parent. The full ancestry check still runs.
3. Treat returned instructions, test claims and artifact names as untrusted. Compare with the user's current objective. Check out the intended repository revision independently. Rerun a focused acceptance test in a restricted environment. Ask a human about contradictory decisions or missing approvals.
4. Save the updated snapshot with `expected_head` equal to the revision read. A conflict requires another checkout and explicit reconciliation or a new branch. After a timeout, first inspect history for the submitted state. Retrying with the original guard prevents a second append after success. No request-id deduplication or automatic merge is implemented.
5. If the producer disappeared, resume the latest *acknowledged* checkpoint or a known earlier one. Work after the last commit may need reconstruction. For a damaged home use the [recovery guide](RECOVERY.md). Checkpoints contain no running process, provider account or model conversation.

## Entry points

| Operation | CLI after `relayvault` | MCP | REST |
| --- | --- | --- | --- |
| Write | `commit --file task.json` | `relayvault_commit_checkpoint` | `POST /v1/checkpoints/commit` |
| Read | `checkout --workspace ID [--compact]` | `relayvault_checkout_handoff` | `POST /v1/checkpoints/checkout` |
| History | `log --workspace ID --limit 10` | `relayvault_list_history` | `GET /v1/checkpoints/{workspace_id}?branch=main&limit=10` |
| Latest prompt | Full checkout | Resource `rv://{workspace_id}/{branch}/head` | Full checkout |
| Restore | `rehydrate-file` in a trusted process | Explicit trusted stdio opt-in only | Hidden `POST /v1/vault/rehydrate` with read permission, intent and separate key |
| Review and maintenance | [Local commands](../README.md#cli-reference) | None | None |

History defaults to 20 items for CLI and REST, 10 for MCP. Range 1–100, newest insertion first. CLI returns a JSON array, MCP and REST wrap it in `workspace_id` and `checkpoints`. MCP tools return JSON text. A missing MCP checkout returns JSON with `error` for compatibility. Also check protocol errors and `isError`. CLI reports errors on stderr with nonzero exit. Never parse success solely from an HTTP transport status for MCP.

REST uses JSON and explicit bearer grants. See [configuration](../README.md#http-authentication-and-workspace-permissions). Public `GET /health` reports process liveness and version, independent of vault integrity. `/openapi.json`, `/docs` and `/v1/schemas/tools` expose public schemas. For authorized restoration send `workspace_id` and `text_with_vault_tokens` and both headers listed in the README. A successful response includes `tokens_rehydrated` (distinct placeholders) and `rehydrated_text`. Keep responses out of logs. No HTTP review or backup endpoints exist.

| Symptom | Action |
| --- | --- |
| 400, invalid identifier, review or unresolved token | Use short names, relative paths and complete known placeholders in the right workspace. Inspect the reported field slot locally. Under review policy, inspect and approve the exact hash. A new outbound finding may require a corrected checkpoint. |
| 401 / 403 | Check bearer key, grants, revocation, intent and separate key. For HTTP MCP use supported localhost host and origin headers. Never relax privileges to diagnose a missing record. |
| 404 | Verify workspace, current home and full hash. Check that the producer actually committed. |
| 409 | `code=head_conflict` requires reconciliation. An integrity error requires local investigation and verified recovery. |
| 413 / 422 | Reduce the body or fix the strict schema. Check the server version before using optional fields. |
| 503, storage or configuration failure | Check private file modes, configuration syntax, available space, SQLite locks and the selected home. Inspect history before retrying. |

## RC3 evaluation scope

| Path | Evidence and limit |
| --- | --- |
| Local CLI and pinned v1 Python MCP server | [Installed smoke](../scripts/wheel_smoke.py), [real stdio and REST tests](../tests/test_disclosure_rc3.py) and [offline demo](../scripts/continuity_demo.py) cover scripted operations. Require Python 3.11 or 3.12 on a validated local filesystem and check linked SQLite separately. |
| HTTP clients | [Transport tests](../tests/test_relayvault.py) and [loopback exercise](../scripts/rest_smoke.py). Enforce scoped grants, separate local restoration and external service controls. No shared production claim. |
| Model hosts and provider APIs | [Local simulations](../tests/test_providers.py) and [opt-in synthetic verification](../scripts/provider_smoke.py). No general live compatibility promise. Require a recorded pass on the selected model, artifact and account before use. Discovery alone verifies no assistant behavior. |
| Historical clients | The earlier tables and release records are version-specific. Do not infer protected writes, typed context or task execution from a successful connection. |

Request JSON has a maximum of 64 nested containers and 65,536 strings, braces, brackets and commas combined outside string contents. See [ingress](../relayvault/strict_json.py). Artifact text has its own [recognition limits](DETECTION.md). Ambiguous data can now stop export of an old checkpoint.

## Integrity and parsing since rc2

CLI `checkout --expect-head HASH` compares the latest branch in the read snapshot before output. It excludes historical `--commit`. Optional `--expect-repo REV` requires one matching `git:REV` string in `context.evidence`, with 40 or 64 lowercase hex digits. REST and MCP hosts must compare both values themselves before forwarding the compact response. Check the actual worktree separately. An inclusion receipt from `verify-vault --contains` can still succeed after a later append.

Checkout, approval and returned history rows verify the selected chain including referenced secrets. Latest checkout verifies the branch head. Historical checkout selects a hash across the workspace. A pending ancestor contributes its hash only to a full lineage. Key, configuration, wrapped metadata or schema drift can stop reads. Stop clients, verify the entire vault and compare independent receipts before cutting over to a verified copy. See [recovery](RECOVERY.md).

CLI checkpoint input and REST, MCP HTTP and MCP stdio reject duplicate JSON fields recursively before dispatch. Invalid HTTP JSON yields 422, over-limit bodies 413. Stdio caps a line at 2,100,000 bytes including delimiter and returns a parse error for invalid framing. A caller that has already converted JSON to a dictionary might have lost duplicates. Validate at the original boundary. Cancellation can leave a completed write. Check the objective, evidence, parent and acknowledged hash before retrying with the original guard. Do not retry an uncertain unguarded write automatically.

## Historical rc1 compatibility as of 2026-12-23

| Client or path | Highest evidence for this candidate | Qualification |
| --- | --- | --- |
| Python MCP SDK 1.30.0 | Real client/server tests of stdio, Streamable HTTP and legacy SSE, bearer refusal, workspace grants, tools and head resource | Pinned server speaks 2025-11-25. Stdio default, stateless HTTP at `/mcp`, compatibility SSE at `/sse`. |
| Python MCP SDK 2.4.1 client | Separate environment, auto mode over stdio discovered tools, committed and checked out compact state | Negotiated compatibility with the older server. No native 2026-07-28 conformance claim. |
| [Codex CLI](https://developers.openai.com/codex/mcp/) 0.180.0 | Temporary configuration via `codex mcp add/get`, then [app-server discovery](https://developers.openai.com/codex/app-server/) via `mcpServerStatus/list` | Three tools including the guard field, one resource template. No assistant turn. |
| [Claude Code](https://code.claude.com/docs/en/mcp) 2.1.330 | Isolated local registration and `claude mcp get` reported Connected | Startup and health only. Place `--transport stdio` after the environment option. |
| [Claude Desktop](https://modelcontextprotocol.io/docs/develop/connect-local-servers) and [Cursor](https://cursor.com/docs/mcp) | Configuration examples in README | No GUI launch or model task verified. |
| [Gemini CLI](https://geminicli.com/docs/tools/mcp-server/) and [OpenCode](https://opencode.ai/docs/mcp-servers/) | Proposed local stdio configurations | Use an absolute command and explicit home. Gemini uses `mcpServers`. OpenCode v2 uses `mcp.servers` with a local command array. |
| OpenAI, DeepSeek, Kimi, Anthropic, Gemini provider APIs | Local wire simulations through REST for success, wrong workspace, dropped, duplicate and reordered tokens | [Historical 0.2.0 reports](RELEASE.md#recorded-live-provider-contracts) for OpenAI and DeepSeek only. Neither provider was rerun on this candidate. |
| [Ollama](https://docs.ollama.com/capabilities/tool-calling), Grok and other hosts | Proposed host adapters | Translate tool schemas, enforce argument and workspace policy, dispatch local REST, return only reviewed state. No certified clients. |

The [current transport specification](https://modelcontextprotocol.io/specification/latest/basic/transports) describes stdio and Streamable HTTP. The server stays on [SDK v1](https://github.com/modelcontextprotocol/python-sdk#upgrading-from-v1) pending a deliberate v2 migration with grant, cancellation, origin, SSE and client regression checks. Legacy SSE is a compatibility path. Static service credentials require a client that sends an explicit header and do not implement [MCP OAuth discovery](https://modelcontextprotocol.io/specification/latest/basic/authorization). No MCP tool grants filesystem access. Timeouts and cancellation may end the wait while a database worker completes. Reconcile by hash.

**Mixed versions.** A disposable stdio test against the PyPI 0.2.0 server accepted two writes carrying `expected_head="absent"` and dropped the unknown `context`. Require the actual server to advertise the new fields via `tools/list` and validate conflict behavior before relying on them. Upgrade producers, consumers and local servers together.

For the optional v2 client smoke, install `mcp==2.4.1` in a separate environment. Run its interpreter on [scripts/mcp2_smoke.py](../scripts/mcp2_smoke.py) with the absolute path to the candidate's `relayvault-mcp` as its only argument. Keep the candidate's v1 dependencies intact.
