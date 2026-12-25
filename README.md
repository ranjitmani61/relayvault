# RelayVault

<!-- mcp-name: io.github.ranjitmani61/relayvault -->

[![CI](https://github.com/ranjitmani61/relayvault/actions/workflows/ci.yml/badge.svg)](https://github.com/ranjitmani61/relayvault/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/relayvault.svg)](https://pypi.org/project/relayvault/)


**Resume a coding task in another assistant without handing it the original credentials.** Record the goal, the decision behind a change, the failing test and the next step. RelayVault keeps that checkpoint in local SQLite, replaces detected values with stable workspace tokens and lets a trusted operator restore them later.

**Local evaluation only.** Use synthetic inputs first. For real work, omit sensitive prose, unsupported formats and values split across files or fields. The default policy can export them unchanged. Use `RELAYVAULT_REDACTION_POLICY=review` on every process, including servers, before writing. Unknown content can still be readable in local storage and backups. Withhold approval on doubt. Check the [supported forms](docs/DETECTION.md#rc3-disclosure-contract).

**Protect the first request.** Run file preprocessing locally before sharing anything with an assistant. Inspect the result. Detection misses some secrets. Anything already in a prompt, transcript or accessible workspace may have reached a provider. An agent with your shell or vault files can recover the originals. [Read the security model](docs/SECURITY.md) before using sensitive data.

[Three-client demo](docs/DEMO.md) · [API and client matrix](docs/INTERFACES.md) · [Detection results](docs/DETECTION.md) · [Recovery](docs/RECOVERY.md) · [Engineering review](docs/REVIEW.md) · [Release guide](docs/RELEASE.md)

## Try the release candidate offline

This checkout targets **0.3.0rc3**. The [published 0.2.0 package](https://pypi.org/project/relayvault/0.2.0/) and registry entry predate guarded commits, compact checkout and the new local checkpoint commands. Existing 0.2.0 homes retain the v2 storage format. For 0.1.0, use the [copy migration](docs/RECOVERY.md). Back up before switching.

Use a trusted macOS or Linux shell with Git and Python 3.11 or 3.12. Replace `python3.12` with `python3.11` when needed. Choose a fresh environment outside the repository. Installation downloads packages. The demo itself needs no model, API key or network.

```sh
python3.12 -m venv "$HOME/.venvs/relayvault-rc"
. "$HOME/.venvs/relayvault-rc/bin/activate"
python -m pip install --require-hashes -r requirements-dev.lock
python -m pip install --no-deps --no-build-isolation -e .
relayvault --version
relayvault runtime-check --require-concurrent-wal
python -I scripts/continuity_demo.py
```

The demo creates a disposable Git project. It masks a local fixture, withholds each checkpoint until approval, resumes a failed test through REST after the MCP producer exits, rejects stale Git and checkpoint revisions, and checks exact recovery. The three roles are scripted. [See the checks and expected output](docs/DEMO.md).

**Sensitive handoffs require a trusted operator.** Enable `RELAYVAULT_REDACTION_POLICY=review` on all clients and the server before writing. Withhold unfamiliar or ambiguous content. Keep original files, review output, approved digests and recovered values outside agent access. File conversions now refuse `--in-place` because digest comparison cannot prevent an editor racing the final rename. Use `--output NEW` in a private directory. Redirecting stdout to an existing path can still truncate it.

## Your first checkpoint

Read the entire example before running it. This block approves a fixed synthetic example automatically. For other tasks, stop after inspection and review the exact masked content and instructions before approving. Run this from the activated environment. The example creates a disposable private directory and prints its path. Keep it until you finish inspecting the handoff.

```sh
(
  set -eu
  umask 077
  demo="$(mktemp -d)"
  echo "$demo"
  export RELAYVAULT_HOME="$demo/vault"
  unset RELAYVAULT_SALT RELAYVAULT_DETECTORS_FILE
  export RELAYVAULT_REDACTION_POLICY=review
  cat > "$demo/task.json" <<'JSON'
{
  "workspace_id": "orders",
  "source_model": "local-investigator",
  "objective": "Retry a timeout once without repeating invalid requests",
  "locked_decisions": ["Do not retry validation errors"],
  "failed_approaches": ["Catching Exception also retries bad input"],
  "context": {
    "checks": ["python -m unittest failed test_bad_request"],
    "constraints": ["Keep fetch(read) unchanged"],
    "approvals": ["Ask the maintainer before deploying"]
  },
  "artifacts": {"settings.env": "CONTACT=ops@example.org"},
  "next_steps": ["Catch TimeoutError and run the test suite"],
  "expected_head": "absent"
}
JSON
  relayvault commit --file "$demo/task.json" > "$demo/receipt"
  hash="$(python -c 'import json,sys; print(json.load(sys.stdin)["commit_hash"])' < "$demo/receipt")"
  relayvault inspect-checkpoint --workspace orders --commit "$hash"
  # For this fixed synthetic example only. Stop on any unexpected content.
  relayvault approve-checkpoint --workspace orders --commit "$hash" --reviewed
  relayvault checkout --workspace orders --target-model receiver --compact --expect-head "$hash"
  relayvault log --workspace orders
  relayvault verify-vault
)
```

Find the placeholder under `artifacts` and the test result under `context.checks`. For the next write, use the full `commit_hash` you read as `expected_head`. On conflict, check out again and reconcile or fork. Use a fresh workspace for each unrelated task. The source JSON remains on disk and must be protected.

## Resume the intended revision

Include one `git:<full lowercase revision>` in `context.evidence`. Record the observed failure in `context.checks` and preserve unresolved decisions. Retain the acknowledged checkpoint hash independently. In a trusted, clean project checkout with that hash in `RECEIPT`, run

```sh
(
  set -eu
  changes="$(git status --porcelain)"
  test -z "$changes"
  rev="$(git rev-parse --verify HEAD)"
  relayvault checkout --workspace orders --compact --expect-head "${RECEIPT:?missing receipt}" --expect-repo "$rev"
)
```

These comparisons catch a different head or mismatched Git evidence. They do not authenticate the producer's assertions, detect ignored files or freeze concurrent edits. Check the project identity and rerun acceptance tests in isolation. For unfinished local changes record a reviewed patch or a separate worktree snapshot. Never include a raw unreviewed diff.

## REST quickstart

For the published version, install `python -m pip install "relayvault==0.2.0"` in a separate environment. The REST example works with either version. Run in a private shell and keep credentials out of prompts and shell tracing. Prefer a private auth file for a long-running broker.

```bash
export RELAYVAULT_HOME="$(mktemp -d)"
export RELAYVAULT_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export RELAYVAULT_WORKSPACES='{"example":["read","write"]}'
relayvault serve-api --host 127.0.0.1 --port 8000
```

In another terminal, with the same environment and `RELAYVAULT_HOME`:

```bash
curl -sS -X POST http://127.0.0.1:8000/v1/checkpoints/commit \
  -H "Authorization: Bearer $RELAYVAULT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"workspace_id":"example", "source_model":"model-a", "objective":"Implement a retry handler"}'

curl -sS -X POST http://127.0.0.1:8000/v1/checkpoints/checkout \
  -H "Authorization: Bearer $RELAYVAULT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"workspace_id":"example", "target_model":"model-b"}'
```

The server also exposes `/openapi.json`, `/docs`, and `/v1/schemas/tools`. `RELAYVAULT_HOME` selects the data directory; the default is `~/.relayvault`. All clients that need to share a vault must use the same home and salt.

For development from a cloned repository, use the hash-pinned dependencies and editable install instead of the PyPI installation command:

```bash
python -m pip install --require-hashes -r requirements-dev.lock
python -m pip install --no-deps --no-build-isolation -e .
```

## Connect MCP clients

These examples run the server locally over stdio. By default the available tools are `relayvault_commit_checkpoint`, `relayvault_checkout_handoff`, and `relayvault_list_history`; agent rehydration is disabled. The CLI and REST examples below do not require an MCP client.

### Codex CLI

Run from the candidate's activated environment. Use a trusted home outside the working tree. These commands register a persistent local server. Choose a distinct name if you already have one.

```sh
codex mcp add relayvault --env "RELAYVAULT_HOME=$HOME/.relayvault" -- "$(command -v relayvault-mcp)"
codex mcp get relayvault
```

See the [Codex MCP guide](https://developers.openai.com/codex/mcp/) and [integration evidence](docs/INTERFACES.md). Check the server's advertised arguments before relying on a guarded commit.

### Quick setup with `uvx` (Claude Code, public 0.2.0)

If [uv](https://docs.astral.sh/uv/) (which provides `uvx`) and Claude Code are already installed, connect the published PyPI package without creating a project virtual environment. On macOS or Linux, first ensure the shared vault directory is owner-only:

```bash
mkdir -p "$HOME/.relayvault"
chmod 700 "$HOME/.relayvault"
claude mcp add --env "RELAYVAULT_HOME=$HOME/.relayvault" \
  --transport stdio \
  relayvault -- uvx --from relayvault==0.2.0 relayvault serve-mcp
claude mcp get relayvault
```

`uvx` installs or reuses the specified `relayvault==0.2.0` package when the MCP client launches the local stdio server. This matches the `uvx` runtime and `serve-mcp` argument advertised in [`server.json`](server.json). For other MCP clients, configure `command` as `uvx` and `args` as `["--from", "relayvault==0.2.0", "relayvault", "serve-mcp"]`. Set `RELAYVAULT_HOME` to an owner-only directory outside the project; agents with shell access to the vault owner's files can still access its local secrets (see [security limitations](docs/SECURITY.md)).

### Claude Code (project virtualenv alternative)

From the directory containing your `.venv`, use an absolute executable path so the server does not depend on the client's PATH. Set a shared vault home explicitly:

```bash
claude mcp add --env "RELAYVAULT_HOME=$HOME/.relayvault" \
  --transport stdio \
  relayvault -- "$PWD/.venv/bin/relayvault-mcp"
claude mcp get relayvault
```

See the [Claude Code MCP documentation](https://code.claude.com/docs/en/mcp) for scopes and troubleshooting.

### Claude Desktop

On macOS open the local server configuration file in Claude Desktop settings. Replace both example paths with **absolute paths** on your machine. Merge the entry with any existing `mcpServers`, then fully restart Claude Desktop.

```json
{
  "mcpServers": {
    "relayvault": {
      "command": "/absolute/path/to/relayvault/.venv/bin/relayvault-mcp",
      "args": [],
      "env": {"RELAYVAULT_HOME": "/absolute/path/to/.relayvault"}
    }
  }
}
```

See [MCP's local server configuration guide](https://modelcontextprotocol.io/docs/develop/connect-local-servers).

### Cursor

Add this entry to `.cursor/mcp.json` in a project or `~/.cursor/mcp.json` for the current user. Replace the example paths with absolute paths, and restart or reload Cursor.

```json
{
  "mcpServers": {
    "relayvault": {
      "type": "stdio",
      "command": "/absolute/path/to/relayvault/.venv/bin/relayvault-mcp",
      "args": [],
      "env": {"RELAYVAULT_HOME": "/absolute/path/to/.relayvault"}
    }
  }
}
```

See [Cursor's MCP configuration](https://cursor.com/docs/mcp). Do not set `RELAYVAULT_ALLOW_AGENT_REHYDRATE` in model-facing client configurations unless the client is trusted to receive plaintext secrets.

## REST and provider function calling

Run RelayVault locally as shown in Quickstart. The `/v1/schemas/tools` response contains two model-facing function definitions for `openai_deepseek_kimi_grok`, `anthropic_claude`, and `google_gemini`; it never contains a rehydration function. The following examples send a **new request to an external provider**, may incur charges, and require that provider's credentials and access to a compatible model. Use only reviewed, redacted content.

### OpenAI, DeepSeek, and Kimi: Chat Completions

Choose one configuration and a model available to your account. These examples target the Chat Completions tool format; some OpenAI models require the Responses API instead.

```bash
# OpenAI:
export PROVIDER_URL='https://api.openai.com/v1/chat/completions'
export PROVIDER_API_KEY="$OPENAI_API_KEY"

# DeepSeek (use instead of the two lines above):
# export PROVIDER_URL='https://api.deepseek.com/chat/completions'
# export PROVIDER_API_KEY="$DEEPSEEK_API_KEY"

# Kimi / Moonshot international (use instead):
# export PROVIDER_URL='https://api.moonshot.ai/v1/chat/completions'
# export PROVIDER_API_KEY="$KIMI_API_KEY"

export MODEL='replace-with-a-chat-completions-model-available-to-your-account'
python - <<'PY'
import os
import httpx

schemas = httpx.get('http://127.0.0.1:8000/v1/schemas/tools').raise_for_status().json()
response = httpx.post(
    os.environ['PROVIDER_URL'],
    headers={'Authorization': 'Bearer ' + os.environ['PROVIDER_API_KEY']},
    json={
        'model': os.environ['MODEL'],
        'messages': [{'role': 'user', 'content': 'Check out the latest handoff for workspace example.'}],
        'tools': schemas['openai_deepseek_kimi_grok'],
    },
    timeout=60,
)
response.raise_for_status()
print(response.json())
PY
```

This prints the provider response, including any proposed tool calls. The application must validate the function name and arguments, execute only the intended local endpoint (`/v1/checkpoints/commit` or `/v1/checkpoints/checkout`) with `RELAYVAULT_API_KEY`, and return the tool result to the provider in its required format. Sending schemas alone does **not** execute the functions. Never pass either RelayVault credential to the provider. See [OpenAI Chat Completions tools](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create), [DeepSeek Chat Completions](https://api-docs.deepseek.com/api/create-chat-completion/), and [Kimi provider configuration](https://moonshotai.github.io/kimi-code/en/configuration/providers.html).

### Gemini: generateContent

Set `GEMINI_API_KEY` and choose an available model in `MODEL`. This example converts the exported function parameters to Gemini's `parametersJsonSchema` field and prints any proposed function call; the application must validate, execute, and return results as described above.

```bash
export MODEL='replace-with-a-gemini-model-available-to-your-account'
python - <<'PY'
import os
import httpx

schemas = httpx.get('http://127.0.0.1:8000/v1/schemas/tools').raise_for_status().json()
declarations = []
for group in schemas['google_gemini']:
    for function in group['function_declarations']:
        declarations.append({
            'name': function['name'],
            'description': function['description'],
            'parametersJsonSchema': function['parameters'],
        })
response = httpx.post(
    'https://generativelanguage.googleapis.com/v1beta/models/' + os.environ['MODEL'] + ':generateContent',
    headers={'x-goog-api-key': os.environ['GEMINI_API_KEY']},
    json={
        'contents': [{'parts': [{'text': 'Check out the latest handoff for workspace example.'}]}],
        'tools': [{'functionDeclarations': declarations}],
    },
    timeout=60,
)
response.raise_for_status()
print(response.json())
PY
```

See the [Gemini function declaration reference](https://ai.google.dev/api/generate-content) for provider schema and response details. Provider model availability and supported schemas can change; test the integration against your selected model before deployment.

## HTTP authentication and workspace permissions

Stdio trusts the OS user running the server. Both HTTP MCP transports and REST require explicit workspace grants. For a single client use the Quickstart environment above; for multiple clients set `RELAYVAULT_AUTH_FILE` to a private 0600 JSON file:

```json
{
  "coding-agent": {
    "key": "replace-with-a-unique-random-agent-key",
    "workspaces": {"example": ["read", "write"]}
  },
  "reviewer": {
    "key": "replace-with-another-random-key",
    "workspaces": {"example": ["read"]}
  }
}
```

This file takes precedence over `RELAYVAULT_API_KEY` / `RELAYVAULT_WORKSPACES`. Wildcard workspaces are not accepted. Send the selected client's key as `Authorization: Bearer ...`. For HTTP MCP, use `relayvault serve-mcp --transport streamable-http --port 8090` (`/mcp`), or legacy `--transport sse` (`/sse`). These listeners bind to localhost; expose them through an authenticated TLS deployment only after configuring network controls. Clients must support explicitly supplied bearer headers; RelayVault is not an OAuth authorization server.

REST rehydration is disabled until a **different** `RELAYVAULT_REHYDRATE_KEY` is configured. It requires the ordinary credential, workspace read permission and both additional headers, even on loopback:

```bash
# Set on the trusted server and rehydration host; do not give it to the agent.
export RELAYVAULT_REHYDRATE_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
# Restart the server with this environment, then send a local restoration request:
curl -sS http://127.0.0.1:8000/v1/vault/rehydrate \
  -H "Authorization: Bearer $RELAYVAULT_API_KEY" \
  -H 'X-RelayVault-Local-Intent: rehydrate' \
  -H "X-RelayVault-Rehydrate-Key: $RELAYVAULT_REHYDRATE_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"workspace_id":"example","text_with_vault_tokens":"paste the exact vaulted output here"}'
```

The endpoint is absent from OpenAPI/tool schemas. **Proxy deployments require the separate rehydration key**, just like local deployments; client addresses and forwarding headers never grant decryption privileges.

## Detection preview and local review

The default `block-uncertain` policy rejects unclassified high-entropy credential-like strings. Review mode also withholds checkpoint exports until a trusted local review:

```bash
export RELAYVAULT_REDACTION_POLICY=review
relayvault preview-file --workspace example --file config.py
private="$(mktemp -d)"
relayvault dehydrate-file --workspace example --file config.py --output "$private/config.masked" --reviewed
# After an MCP/REST commit, use the returned commit hash:
relayvault inspect-checkpoint --workspace example --commit COMMIT_HASH
relayvault approve-checkpoint --workspace example --commit COMMIT_HASH --reviewed
```

Review the actual output for unstructured PII and unexpected credentials before approving. There is no model-facing approval tool. Optional `RELAYVAULT_DETECTORS_FILE` points to trusted JSON such as `[{"name":"EMPLOYEE_ID","pattern":"EMP-[0-9]{6}"}]`; add bounded patterns and regression cases for your domain.

## CLI reference

| Command | Purpose and options |
| --- | --- |
| `serve-mcp [--transport stdio\|sse\|streamable-http] [--port 8090] [--allow-agent-rehydrate]` | MCP; stdio default. HTTP requires bearer keys and workspace grants. Plaintext opt-in is stdio-only. |
| `serve-api [--host 127.0.0.1] [--port 8000]` | REST; requires bearer keys and workspace grants. |
| `preview-file --workspace ID --file PATH` | Display detected spans as preview markers and an uncertainty count without vaulting the file. |
| `dehydrate-file --workspace ID --file PATH [--output NEW] [--expect-sha256 HEX] [--reviewed]` | Vault detected values; review policy requires explicit local review. |
| `rehydrate-file --workspace ID --file PATH [--output NEW] [--allow-partial] [--expect-sha256 HEX]` | Restore tokens; unresolved/malformed tokens fail by default. |
| `commit --file TASK.json` | Read a local checkpoint request using the [REST schema](docs/INTERFACES.md). |
| `checkout --workspace ID [--branch BRANCH] [--commit HASH or --expect-head HASH] [--expect-repo REV] [--target-model ID] [--compact]` | Return verified state. Compact omits the duplicate prompt and ancestry list. |
| `log --workspace ID [--branch BRANCH] [--limit N]` | Integrity-checked, redacted history. |
| `inspect-checkpoint --workspace ID --commit HASH` | Trusted local preview of a pending checkpoint. |
| `approve-checkpoint --workspace ID --commit HASH --reviewed` | Approve that exact reviewed checkpoint for export. |
| `verify-vault [--workspace ID --contains HASH [--branch BRANCH]]` | Verify the vault and optionally require an externally remembered revision in this branch. |
| `backup --destination NEW_DIR` | Consistent SQLite snapshot with key and salt configuration. |
| `restore --source BACKUP_DIR --destination NEW_DIR` | Verify and restore into a new home. |
| `rotate-key --destination NEW_DIR` | Reencrypt into a new home; preserve tokens and checkpoint IDs. |
| `migrate-vault --destination NEW_DIR` | Explicit legacy migration; preserve old token recovery and require local checkpoint reviews. |

Prefix commands with `relayvault`. `--expect-sha256` checks the exact masked input against an independently trusted lowercase digest before restoring. File commands support UTF-8 and preserve original bytes/line endings on successful round trips. Linux and macOS `--output` creates a new 0600 file in a private directory. See the [recovery drill](docs/RECOVERY.md). `relayvault-mcp` is the stdio entry point. Stop clients before maintenance/cutover and update their `RELAYVAULT_HOME` together; maintenance commands never overwrite the source or an existing destination.

## Security model & limitations

- **Caught patterns:** structured API keys, contextual bearer/basic credentials, quoted/unquoted secret assignments, JWTs, PEM private keys, emails, validated private IPv4s and Luhn-valid card candidates. Nested dictionary keys and values are scanned; sensitive identifier fields are rejected. Detection remains heuristic.
- **Not comprehensively caught:** prose PII such as human names and street addresses without additional NER, encoded or fragmented credentials, unknown secret formats and arbitrary low-entropy values. Zero detections do not establish safety. A curated corpus is not a real-world accuracy score.
- **Local secrets:** v2 tokens use a secret HMAC key with 128-bit identifiers. Fernet authenticates values together with their record identity. Checkpoint/head HMACs detect modifications; whole-database rollback and deletion require external protections.
- **Keys and backups:** keep `master.key`, `relayvault.db` and `vault-config.json` (including any custom salt) together. Use `backup` for a consistent WAL snapshot, restrict access and protect backups separately. Existing ownership and permissions are checked. Lost keys cannot be recovered.
- **Prompt injection:** handoffs are untrusted task data with self-reported provenance. Review and host-enforced tool permissions remain necessary. Prompt wording cannot establish a security boundary.
- **OS boundary:** an agent with the vault owner's shell/filesystem access can decrypt secrets. Use a separate account/host and scoped HTTP credentials to isolate such an agent; do not give it the master or rehydration key.

Read the full [security model, migration and recovery guide](docs/SECURITY.md) before deployment. `server.json` describes the verified PyPI package, now [published in the official MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.ranjitmani61%2Frelayvault/versions/0.2.0). See [release verification](docs/RELEASE.md).

## Verify and measure

```bash
python -m pytest -v -m "not live"
python -I scripts/continuity_demo.py
python demo_multi_model.py
python scripts/redaction_report.py
ruff check .
ruff format --check .
pip-audit --require-hashes -r requirements.lock
python -m build
```

The default demo runs an actual MCP stdio producer, REST consumer and separate-key restoration with synthetic data in a temporary vault. It calls no external model. The CI workflow targets Python 3.11/3.12 on Ubuntu/macOS, lint, corpus, demo, wheel installation and dependency vulnerabilities. Hash-pinned runtime/development lockfiles support reproducible installation; see the release guide to regenerate them.

For authorized live verification, use a fresh installed wheel and choose one command in a private terminal. The script checks model access with a privately prompted provider API key. Never enter an application session token or RelayVault server key.

```bash
python -I scripts/provider_smoke.py openai gpt-5.4-mini
python -I scripts/provider_smoke.py anthropic claude-haiku-5-5
python -I scripts/provider_smoke.py deepseek deepseek-flash
```

This sends synthetic scrubbed data to the chosen provider and may incur charges. The runner sends real tool definitions, requires a checkout call, validates its workspace/name/arguments, dispatches through REST, returns the tool result and checks all expected tokens before local restoration. The candidate requires a byte-exact echo of the synthetic artifact, including token order and whitespace. The normal test suite uses a local simulated provider for wire-format tests and explicitly skips the live contract. Passing local tests is not proof of live provider interoperability or user adoption.
