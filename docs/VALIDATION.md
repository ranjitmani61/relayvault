# Testing whether a handoff actually helps

## Evidence available on 2026-12-23

| Evidence class | Observation | Inference limit |
| --- | --- | --- |
| Synthetic, frozen facilitator kit | All 22 checksum entries matched. The scripted dry run below reproduced both tickets' expected failures, repairs and recovery checks. | Demonstrates the mechanics with staff solutions. No AI or participant fixed a bug in this run. |
| Historical developer calibration at `16ba671` | One recorded score vector for the first receiver gate was 1, 1, 1, 1. No matching second scored gate or completed paired scorecard was available in the reviewed material. | This score was neither independently regraded nor checked against transcript order. It cannot establish an isolated switch, a working integration, successful recovery or end-to-end completion. |
| Controlled human pilot | The five-person assignment exists. The reviewed scorecard contained a header and zero participant rows. | No paired timing, token, adoption, comprehension or preference result. |
| Independent customers | No independent outcome records in the reviewed evidence. | No evidence of conversion, willingness to pay or production reliability. |

The kit and calibration evidence are external to this repository. Only the protocol, synthetic kit, inventory and numeric score were used. Personal transcripts, raw model output, private vaults, fixtures in calibration storage and operator escrow remain outside this report. Historical provider contract reports address a different question from task success.

### Mechanical replay

Both the local distribution and the published 0.2.0 wheel were checked independently with the frozen kit using Python 3.12.16 and the project environment's dependencies. A temporary wrapper ran `python -B -m relayvault.cli` from outside the checkout with the chosen wheel first on `PYTHONPATH`, an empty temporary home and no inherited credentials. The wheel import path was checked. The kit's `PILOT_RELAYVAULT` pointed at the wrapper. These are CLI checks, separate from a clean installation test.

| Ticket | Original public | Original combined | Partial fix combined | Staff reference combined | Release gates | Local recovery |
| --- | --- | --- | --- | --- | --- | --- |
| Webhook | 2/3 | 3/7 | 4/7 | 7/7 | Both blocked before scoring, both released after | Private copy and token restoration accepted, wrong bytes rejected |
| Import | 2/3 | 3/7 | 4/7 | 7/7 | Same | Same |

Both runs reported disposable data removed. The failures are deliberately seeded. The two artifacts produced the same table but have **different bytes**. Use the published artifact for historical comparison.

| Wheel provenance | SHA-256 |
| --- | --- |
| PyPI 0.2.0 | `172ed31ace06384361872f3e2b56889f67f7236a411ed0010584eba46c9e847c` |
| Pre-existing local dist 0.2.0 | `63d7fdd7fc60c561fa2e7c6370dc1753dc4bc0168b84f30a667dc598a0cc04d0` |

For operators with the external kit, use a disposable, offline account with a separate verified wheel installation. From the kit root run the following after assigning the installed CLI's absolute path to `PILOT_RELAYVAULT`.

```sh
shasum -c SHA256SUMS
PILOT_RELAYVAULT="${PILOT_RELAYVAULT:?set an absolute CLI path}" python3 -B staff/dry_run.py
```

The sequencing script only checks for a score file before releasing source. It accepts all-zero ratings and does not enforce mount isolation, score correctness or session continuity. The scripted reference test does not exercise publishing or retrieving a checkpoint through an agent.

## Proposed study amendment before enrollment

Preserve the frozen kit and every failed attempt. Version and freeze a separate amendment with hashes of software, fixtures, clients, prompts, model IDs, scoring rules and analysis code before observing outcomes. Obtain explicit recruitment, recording and spending authorization, informed consent, retention limits, and a stop procedure before any human or hosted trial.

**High risk of learning the answer.** The two tickets share the same control flow, identifier-lifetime bug and change to the default attempt count. Switching the error class and function name does little to prevent the second arm benefiting from the first. Keep the existing pair as a rehearsal. For the measured study, replace one ticket with a comparably sized but distinct failure, such as a cursor that advances past an unacknowledged batch, followed by a changed boundary rule. Independently validate the new oracle and pilot difficulty with people outside the study. If retaining the frozen tickets, flag carryover and disclose first-period outcomes separately. With five pairs the first order occurs three times and the other twice. Show every order and ticket.

**Critical risk of disclosing the synthetic secret or the answer.** Treat every replay as untrusted code. Keep the verifier, expected digest, test oracle, scores and plaintext in an operator-only account. Run submitted code in a disposable, network-disabled worker. Before each gate prove denial of shell, source, prior logs, competing memories and operator files with an inert receiver. Use a distinct vault principal and scoped client. Do not mount its home in a model-facing process. Release only staged source after the summary is locked. Stop on plaintext exposure, save a sanitized incident record and investigate before resuming. No raw transcripts, credentials or stable token values in shared results.

**High risk of biased timing and scoring.** Use the same frozen clients, task budget, fresh images, provider order, prior context and onboarding in both arms. Charge setup, document creation and required approvals to the right method. Allow versioned Markdown and an operator-only secret copy. Withhold scores and hints until both arms end. Blind the second rater to method where feasible, preserve both scores and adjudicate mismatches before analysis. Recheck order and independent acceptance in a fresh sandbox. Record setup failures and timeouts in the assigned denominator.

### Measures to add to the existing scorecard

Record pseudonymous event IDs and monotonic offsets. Keep one row per attempt with a parent attempt ID for retries. Preserve raw **numeric outcomes and sanitized events** until the consented deletion date. Exclude plaintext, full prompts, personal paths and raw tool outputs. Give every missing value a reason.

| Outcome | Operational definition |
| --- | --- |
| Activation and interruption | Measure from opening the arm card to setup success, first durable write and first accurate receiver summary separately. Close the first client after acknowledgement. Record whether the receiver could resume from the intended revision without help. Test an unacknowledged write in a separate fault drill. |
| Fidelity | At each gate, before source access, score the four existing bits for objective, current failure, decision with reason and next action. Separately count required constraints preserved, omissions, contradicted facts, invented claims and wrong historical locators against a frozen key. Record missing summaries as missing and gates with early access as invalid. |
| Correct continuation | Both switches, intact public tests, independent hidden and public tests passing, and no facilitator rescue. Also report success at each stage, original-reason recovery, evidence match and byte-exact local verification separately. An invalid gate cannot establish comprehension. |
| Effort | Keep exclusive phase durations and wall time. Annotate waits separately. Time source release to first correct action. Count repeated reads or searches that rederive recorded facts separately from deliberate verification. Record unplanned repairs, permission requests and rescues. |
| Context and cost | Capture serialized handoff bytes, per-turn billed input, output and cached tokens when reported by the provider. Keep model IDs and billing categories separate. Report unavailable counts explicitly. Never infer token savings from bytes. |
| Privacy and reliability | Score labeled synthetic spans, missed and spurious replacements, unexpected disclosures at each boundary, unsupported recoveries, restoration mismatches, cleanup and client launch failures. Record all detector blocks and review time. |
| Adoption | After each arm ask for ease and confidence on fixed 1–5 scales. After both ask which method the participant would keep, the decisive event and any blocker. With separate consent, check voluntary repeat use on eligible switches after two weeks. Preference alone does not establish retention or willingness to pay. |

### Decision rule

Keep the kit's 60-minute arm cap including five minutes reserved for cleanup. Show incomplete times as censored and report paired completion, failures, abstentions, all five pair differences and their median where defined. Sum setup, both writes, both retrievals with summaries, both recovery tasks and cleanup for handoff effort. Compute percentage saved as `100 × (Markdown − RelayVault) / Markdown` only for complete comparable pairs with positive baseline. Do not count a missing pair as a win.

Preserve the frozen thresholds. Continue improving if at least four of five finish both switches and acceptance without rescue, at least three save 20% handoff effort or achieve unaided recovery missed by Markdown, and no exposure or lower paired coding pass count occurs. Simplify if three or more value a recovered item but overhead offsets it. Redirect if Markdown matches or beats coding and recovery for four or more without a qualifying effort gain for those users and four or more choose it. Report overlaps as mixed, with privacy incidents taking priority. An inconclusive pilot is a valid outcome.

Before a general efficiency claim, repeat with independent users, different bug families, balanced client directions and a sample size based on observed variability and an agreed practical effect. In a separate comparison give the nearest competing handoff tool the same protected secret manager and isolation budget. Publish denominators, uncertainty, costs and failed attempts subject to consent. No external enrollment or new provider usage took place in this review.

### Candidate replay

With the 0.3.0rc1 wheel installed in a fresh environment, the CLI reported the expected version. The 22 kit checksums matched again. The same two ticket rows, gates, recovery successes, wrong-byte rejection and cleanup reproduced. This checks compatibility with the synthetic rehearsal. It adds no participant observations.
