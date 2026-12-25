# Release verification

RelayVault v0.2.0 is published on PyPI and has passed an independent clean installation. `server.json` now identifies this verified PyPI distribution for MCP Registry submission. Committing the manifest does **not** publish the registry listing. For subsequent releases, use these gates:

1. Run the pinned install, lint, full local suite, synthetic corpus report, demo and dependency audit from README.
2. Build the wheel/sdist. Install the wheel in a clean environment and test its CLI/MCP entry points. CI repeats this on Python 3.11/3.12 and Linux/macOS.
3. Run the opt-in live contract with a selected model and synthetic data. Record provider, model, date, outcome and token-preservation result; API schema compatibility alone is not successful interoperation.
4. Complete a trusted-publisher PyPI release from an authorized account. This repository does not publish automatically.
5. Verify the exact version via the official PyPI JSON API, compare artifact digests against the built artifacts, and test installation from PyPI in a clean environment. Only then update the PyPI package entry in `server.json`, validate against the current MCP Registry schema, and publish registry metadata separately after approval.
6. Verify migration and recovery using a disposable legacy vault before changing a personal/production home.

Runtime and development lockfiles are hash-pinned. Regenerate both deliberately and review/audit the diff:

```bash
pip-compile pyproject.toml --generate-hashes --strip-extras -o requirements.lock
pip-compile pyproject.toml --extra dev --generate-hashes --strip-extras --allow-unsafe -c requirements.lock -o requirements-dev.lock
```

Dependabot's `pip` update scan excludes the convenience `requirements.txt` shim, because its
`-r requirements.lock` reference fails to resolve in Dependabot's temporary directory.
It still scans `pyproject.toml`. After dependency version changes, regenerate **both**
hash-pinned lockfiles with the commands above, run the CI/audit suite, and review the
dependency diff before merging. Do not disable hash verification to make bot PRs pass.

For product validation, recruit users with a concrete handoff workflow and measure setup time, detector misses/false positives on consented workloads, cross-client task completion, and recovery success. These outcomes cannot be established by adding more synthetic unit tests.

## MCP Registry submission

The `server.json` manifest advertises the verified PyPI package `relayvault==0.2.0`, with `uvx` and the `serve-mcp` CLI argument over stdio. The PyPI README contains the matching `mcp-name` ownership marker. Version `0.2.0` was [published in the official MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.ranjitmani61%2Frelayvault/versions/0.2.0) on 2026-11-23 and its public registry record was verified as `active` and `isLatest: true`.

For a future version, on a trusted machine install the official `mcp-publisher` CLI, then run these as distinct steps:

```bash
mcp-publisher validate
mcp-publisher login github
# Once the manifest has passed validation and publication is approved:
mcp-publisher publish
```

Authenticate as the GitHub account `ranjitmani61` so the `io.github.ranjitmani61/*` namespace is authorized. Validate the public listing after publication. Do not enable agent rehydration in model-facing MCP client configurations.

## Recorded live provider contracts

| Date | Provider | Model | Outcome | Token preservation |
| :--- | :--- | :--- | :--- | :--- |
| 2026-11-23 | `openai` | `gpt-4o-mini` | Passed (`test_live_provider_contract`) | 4/4 synthetic tokens preserved and locally rehydrated |
| 2026-11-23 | `deepseek` | `deepseek-chat` | Passed (`test_live_provider_contract`) | 4/4 synthetic tokens preserved and locally rehydrated |

## 0.3.0rc1 release notes

Prepared locally on 2026-12-23. The minor increment adds optional cross-interface state, guarded writes, compact reads, CLI commit and checkout, verification receipts and approved-template checks. `rc1` is the Python prerelease spelling. The public manifest deliberately remains on 0.2.0. Use a distinct environment for the candidate and keep the published hashes separate. No registry update, public upload, tag or hosted workflow run is implied.

* Existing callers can still use the standard snapshot fields and default full response. Use [the new contract](INTERFACES.md) when both ends support it. Never assume an older server enforces a new argument.
* Stricter validation rejects empty objectives, invalid hashes, ambiguous permission maps, damaged token markers, reserved metadata labels, oversized transformations and unsupported schema customizations. New detectors may block an older checkpoint or classify a previously visible value. Rehearse on a copy with the real detector policy. Do not edit old rows to bypass a failure.
* The v2 database format remains in use. Review the [upgrade and rollback procedure](RECOVERY.md). Keep a verified pre-upgrade snapshot and account for post-cutover writes before reverting. Legacy migration is explicit.
* The provider smoke now verifies the exact returned config, including ordering and whitespace. Recorded 0.2.0 results are weaker historical evidence. A new approved provider run is a public release gate.
* Runtime Python requirements and the SDK major stay unchanged. The development lock updates filelock to 4.7.0. Container stages use pinned base digests, with a non-root Alpine runtime checking SQLite 3.51.3 or later. Refresh these deliberately and test native dependencies and maintenance on each architecture.

## Local release checks

Use a fresh development environment with hash-pinned dependencies as in the README. Run these from the full checkout. Use a clean build directory separate from historical archives.

```sh
set -eu
ruff check .
ruff format --check .
python -m pip check
python -m pytest -q -m 'not live'
python scripts/redaction_report.py
python scripts/detection_eval.py
python -I scripts/continuity_demo.py
RELAYVAULT_DEMO_LIVE=0 python demo_multi_model.py
pip-audit --require-hashes -r requirements.lock
pip-audit --require-hashes -r requirements-dev.lock
out="$(mktemp -d)"
python -m build --no-isolation --outdir "$out"
python scripts/check_dist.py "$out"
```

The checker verifies the exact file list, source bytes, package version and MCP marker. Review the uppercase Markdown docs included in the sdist and every allowlist change before release. Build again into a second directory and compare hashes. Test each archive in its own fresh virtual environment. Install runtime dependencies with `python -m pip install --require-hashes -r requirements.lock`, then install the selected archive with `python -m pip install --no-deps PATH`. The source install uses isolated build dependencies from the build backend. Run `python -m pip check`, `python -I scripts/wheel_smoke.py` and `python -I scripts/continuity_demo.py` there. Run the historical check in the recovery guide. For the container run `docker build -t relayvault-ci .` and `python scripts/docker_smoke.py` in a disposable Docker environment.

Check the actual revision, maintainers' review, CI jobs, vulnerability results, platform matrix, migration rehearsal and authorization together before any distribution. The manual workflow can publish once dispatched. Gate it with repository environment protections. Verify the signed provenance and actual public archive hashes before changing the registry entry. Never use a matching filename as proof of origin.

## 0.3.0rc2 release notes

Prepared for private review on 25 December 2026. Preserve rc1 and published 0.2.0 separately. Run the [demo](DEMO.md) with Git installed, then repeat `python -I scripts/rest_smoke.py` and `python -I scripts/upgrade_smoke.py PATH_TO_PUBLISHED_WHEEL` using each clean installation from the Git checkout. Run `python scripts/isolation_smoke.py IMAGE` against the Linux runtime. Use [the recovery guide](RECOVERY.md) for private backups.

* File conversions retire `--in-place` on all platforms. Use `--output NEW` under a private directory on Linux or macOS. Pin independent SHA-256 digests for reviewed inputs.
* Existing branches reject an explicit parent other than their head. Fork on a new branch. Legacy migrations that would rewrite an existing branch stop and require manual reconciliation on a copy. Optional CLI checkout guards compare a trusted branch receipt and full Git evidence.
* Read transactions verify loaded metadata and selected ancestry including secret references. Full lineage limits pending ancestors to revision hashes. New context uses a bound v2-compatible artifact. Unbound rc1 notes and copied-forward legacy envelopes remain raw files. Inspect them before manually carrying reviewed context into a new revision.
* Duplicate keys are rejected at JSON ingress. Stdio requests over 2,100,000 bytes including the delimiter are refused. Run `relayvault runtime-check --require-concurrent-wal` for concurrent clients. Failure requires an upgraded linked runtime or documented vendor evidence.
* New [configuration patterns](DETECTION.md) may change redaction or block old exports. Unknown forms and ambiguous disclosures still require trusted local review.
* The synthetic contract now masks before MCP, restricts the subprocess environment, pins the compact REST result, and checks exact restoration even on live runs. [DeepSeek thinking mode](https://api-docs.deepseek.com/guides/thinking_mode/) is disabled for forced named choice. Its [JSON output](https://api-docs.deepseek.com/guides/json_mode/) carries a single string including its final newline. The [OpenAI function](https://developers.openai.com/api/docs/guides/function-calling) and [Anthropic Messages](https://platform.claude.com/docs/en/agents-and-tools/tool-use/overview) adapters also require exact JSON-framed echoes. Test model access and behavior separately.

## 0.3.0rc3 release notes

Prepared for supervised evaluation on 25 December 2026. Public distribution, registry changes and shared production remain on hold. The public manifest still identifies 0.2.0.

* New [source-span detection](DETECTION.md#rc3-disclosure-contract) protects supported multiline mappings, escaped JSON keys and composite values, credentials with encoded suffixes, Arabic labels and simple split expressions. Ambiguous inputs including duplicate JSON names and YAML references can be refused, including on historical export. Stricter request nesting and structural limits apply across transports.
* Use a trusted operator for original preprocessing, the review policy on every writer and server, and independently retained receipts and masked digests. Default detection cannot determine sensitive prose. Never expose an existing vault based only on earlier approval.
* No schema upgrade from v2. Both file conversions still reject `--in-place`. Use a new private destination. Unbound rc1 context and copied historical envelopes remain ordinary artifacts. Carry approved notes forward explicitly in a new revision. Preserve guards, check the exact head and confirm the Git revision in the real checkout. [Rehearse upgrade and rollback](RECOVERY.md) before cutover.
* Provider checks compare the complete masked artifact and require an approved checkout before sending tool results. The [live runner](../scripts/provider_smoke.py) prompts privately for API credentials. Run `python -I scripts/release_holdout.py` and repeat with `--reserve`. Run the [installed checks](#local-release-checks) against the exact artifact. Run live tests only with explicit authorization. Consult the [scope matrix](INTERFACES.md#rc3-evaluation-scope) before relying on any integration.

Before publication, require a clean reviewed revision, matching reproducible archives, clean advisories, hosted CI on that exact SHA including all matrix and container jobs, an independent human recovery drill and a tested private reporting channel. Check environment reviewer protection and require separate authorization for publication. Compare the workflow build hashes with the reviewed files **before** granting the publish job permission. If the bytes change, stop and review again. Verify provenance and public hashes after an authorized upload. Tagging, registry changes and announcements are separate decisions.
