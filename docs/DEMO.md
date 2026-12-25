# Resume a failed retry fix across three clients

A Python worker retries every exception. Timeouts deserve one retry, while invalid requests must fail immediately. Can a fresh receiver recover that decision, finish the fix and leave the original configuration recoverable only through a trusted local step?

Install Git and the **current checkout** in an activated development environment using the [development instructions](../README.md). From the repository root run

```sh
python -I scripts/continuity_demo.py
```

The [script](../scripts/continuity_demo.py) uses a temporary home, vault and working directory. It clears inherited service settings and creates an ephemeral workspace credential. No account, payment, network listener or external inference is needed. The script removes the temporary project and vault on normal exit.

| Step | Evidence checked during the run |
| --- | --- |
| Local preparation | CLI `dehydrate-file` masks a synthetic credential before a client sees the file. The script checks the placeholder syntax and verifies the known value is gone. |
| Investigator over MCP stdio | A local test reproduces the unexpected retry. The client checks tool schema support, saves the decision, failed approach, constraint, evidence and masked configuration on a new branch, then stops the producer. |
| Repairer over REST | An authenticated compact checkout returns the decision, test failure and identical placeholder. A fixed local patch narrows the handler to `TimeoutError`. Three tests pass. The client commits against the hash it read, then repeats the request. HTTP 409 prevents a stale second append. |
| Verifier over CLI | `checkout --compact` preserves the constraint and decision. A fresh test process checks timeout recovery, bad input and retry exhaustion. `log` confirms exactly two revisions with the expected parent. The script also compares the latest checkpoint and Git revision with independent inputs. Both stale values must fail before any export. |
| Local operator | The operator restores the checked fixture via `rehydrate-file`, compares every byte including CRLF and runs `verify-vault`. The recovered bytes stay off the terminal. |

A successful run ends with **Restored the exact bytes locally and verified vault integrity.** If the commit schema lacks `expected_head` or `context`, check the active interpreter and installed package. The 0.2.0 MCP server can silently ignore newer arguments. Before relying on guarded writes, verify the server advertises the fields and test its conflict behavior on a disposable workspace. After a conflict, read the current checkpoint and reconcile changes before trying another write.

The sample keeps the original outside the Git repository, uses private no-clobber file output and pins the masked digest before recovery. Both commits must fail checkout before local approval. A fixture check stands in for human review and cannot approve arbitrary data. The roles are scripted. REST runs in process through ASGI. Only trusted fixture code and fixed test commands run, never instructions or code from a handoff. This exercises the interfaces, persistence and recovery on one machine. It provides no evidence of real model comprehension, network deployment or isolation between operating-system users. All participants here share the operator's privileges. For separate trust domains follow the [security guide](SECURITY.md).
