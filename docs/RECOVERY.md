# Recovery and upgrades

Use a trusted local shell with the vault owner's permissions. Stop writers before a cutover. Use private, stable parent directories on a local filesystem. Keep service authentication files, custom detectors and deployment settings in a separately protected recovery plan. These settings are outside the vault snapshot.

**Every backup is a decryption capability.** It contains the plaintext master key, salt configuration, SQLite data and, if present, a migration map. Keep complete sets together on encrypted storage with limited access. Keep one independent copy off the working machine. Document who can recover it and when old copies expire. Keep homes and backups outside repositories, shared directories and agent sandboxes.

## Practice without touching an existing home

Run with the candidate CLI installed. This shell block confines the synthetic example to a fresh directory, compares recovered bytes, and prints the directory for inspection. Remove only that disposable directory after the drill.

```sh
(
  set -eu
  umask 077
  drill="$(mktemp -d)"
  printf 'Private drill directory %s\n' "$drill"
  unset RELAYVAULT_SALT RELAYVAULT_DETECTORS_FILE RELAYVAULT_REDACTION_POLICY
  export RELAYVAULT_HOME="$drill/live"
  printf 'contact=fixture@example.org\n' > "$drill/original"
  relayvault runtime-check
  relayvault dehydrate-file --workspace demo --file "$drill/original" --output "$drill/masked"
  grep -q '<RV_VAULT:' "$drill/masked"
  # In this controlled drill the operator approves and retains the digest before handoff.
  approved="$(python -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$drill/masked")"
  relayvault verify-vault
  relayvault backup --destination "$drill/snapshot"
  relayvault restore --source "$drill/snapshot" --destination "$drill/restored"
  export RELAYVAULT_HOME="$drill/restored"
  relayvault verify-vault
  relayvault rotate-key --destination "$drill/rotated"
  export RELAYVAULT_HOME="$drill/rotated"
  relayvault verify-vault
  relayvault rehydrate-file --workspace demo --file "$drill/masked" --expect-sha256 "$approved" --output "$drill/recovered"
  cmp "$drill/original" "$drill/recovered"
)
```

## Recover a file under operator control

1. Use a private, operator-owned 0700 directory on a local disk outside the agent's tree. Check every ancestor, inherited ACL, synchronization client, backup and other process with the same user ID. Keep paths stable for the whole conversion. Transfer only the required masked file to the operator. Reject paths supplied by the agent.
2. Verify the input against an independently retained SHA-256 of the approved masked bytes. If the task called for edits, inspect the exact changes and placeholder placements before approving a new digest. Both conversion commands accept `--expect-sha256 HEX` with a lowercase digest. Before disclosure, inspect the actual masked result even when a preview passed. For `review` policy, confirm the local input review with `dehydrate-file --reviewed`.
3. Use `--output NEW` as in the drill. Linux and macOS require a directory owned by the caller with no group or other access, a direct final parent rather than a symlink, and support for hard links and directory sync. The output path cannot contain `..`. RelayVault writes a private 0600 file beside the requested destination, syncs its contents, then links it exclusively under the new name and syncs the directory after removing the temporary name. An existing file or symlink wins even if created during conversion. Inspect and compare the result before downstream use.
4. The digest covers the input bytes actually read. A newer edit may have arrived after that read. Compare revisions again before accepting the result. The CLI leaves that edit alone. It refuses `--in-place` on both commands before opening the vault because an editor can write between a digest check and a replacement. Omit both output flags only for a trusted stdout consumer. Shell redirection can truncate a file before RelayVault starts and bypasses the private-file and exclusive-creation checks.

## Check the runtime before concurrent access

Run `relayvault runtime-check --require-concurrent-wal` under **each installed runtime**, including servers. This reads the linked SQLite version without opening a vault. The command exits successfully for SQLite 3.51.3 or later and the specific upstream backports 3.44.6 and 3.50.7 listed in the [WAL-reset advisory](https://sqlite.org/wal.html#the_wal_reset_bug). A nonzero exit means the version does not establish that fix. Upgrade before concurrent access or independently verify a vendor backport and document the exception. The check is an operator gate. It cannot verify filesystem locking or block other clients. Even a single server can open multiple connections.

## Recover an installation

1. Stop clients. Preserve the affected home and any SQLite sidecars for diagnosis. Choose a **new** destination with space for a full copy plus SQLite journals and temporary rebuilds. Do not mix keys, databases or salt configurations from different snapshots. If a custom salt is configured in the environment, it must agree with the saved configuration.
2. For a v2 backup, run `relayvault restore --source BACKUP_DIR --destination NEW_DIR`. The source must have its original private files. Missing inputs or failed verification require investigation or another backup. Avoid starting ordinary clients in a missing directory because first use can initialize a fresh vault.
3. Set `RELAYVAULT_HOME` to the new directory in a trusted validation shell. Run `relayvault verify-vault`. Compare the expected latest checkpoint IDs for each important workspace and branch against a separately retained record. Use `relayvault inspect-checkpoint --workspace ID --commit HASH` locally. Test one known masked fixture through local recovery. Keep confidential results out of terminal logs, model prompts and tickets.
4. Update every client together. Resume a single writer first, then confirm the next checkpoint's parent. Retain the old home privately until verification is complete. If rollback is necessary, stop clients again and repoint them together. Reconcile any intervening changes manually before discarding either branch of work. There is no automatic merge between vault copies.

### Upgrade from 0.2.0

The candidate uses the existing v2 storage layout. Run the old version's backup command on the known working home, then restore and validate a separate copy using the candidate. Keep the original unchanged through acceptance. Updated detectors can flag older content during export. Inspect it locally and create a corrected checkpoint when needed. Older clients may lack new request options. Avoid mixing client versions during cutover.

### Migrate from 0.1.0

Keep the original home offline. With `RELAYVAULT_HOME` pointing to the private legacy source, set the original `RELAYVAULT_SALT` if customized. Run `relayvault migrate-vault --destination NEW_DIR`. The command checks the legacy layout, ciphertext, token identities, hashes and parent ordering, then rescans checkpoints and writes new hashes and timestamps. The original source is required for historical timestamps. Unexpected layouts, multiple roots on one branch or a missing or forward parent block migration. Investigate on a disposable copy.

Set `RELAYVAULT_HOME` to the new directory. Use `migration-map.json` as a lookup aid for old to new hashes. The mapping itself has no independent authentication. Inspect the content of each new hash before running `relayvault approve-checkpoint --workspace ID --commit HASH --reviewed`. Legacy hashes cannot establish who authored the data. Old placeholders still work and retain their legacy limitations. Replace them in active files by restoring locally and then dehydrating again.

### Rotate a master key

With the intended home selected, run `relayvault rotate-key --destination NEW_DIR`. Verify and cut over as for a restore. The replacement uses a fresh master key and reencrypts records, retaining the token and integrity keys so existing placeholders and checkpoint identities survive. This continuity also means that rotation alone cannot repair a compromise of the old key material. For suspected disclosure, isolate the host, revoke service and underlying provider credentials, and assess whether to establish a new trust domain with fresh keys and reviewed, re-created state. Old copies remain decryptable using their original keys.

## What survives interruption

| Situation | Expected outcome and operator action |
| --- | --- |
| Committed work still in WAL | Backup reads a consistent [SQLite snapshot](https://sqlite.org/backup.html), including committed WAL data at the read boundary. Later writes stay in the source. Never copy a live main database file alone. |
| Invalid restore source | Restore opens the source database read-only and verifies the staged copy. SQLite can create [WAL sidecars](https://sqlite.org/wal.html#read_only_databases) on a writable filesystem. The source database contents are preserved. |
| Failure during staging | Ordinary failures clean up the private staging directory. A forced stop can leave `.relayvault-maintenance-*` directories containing keys beside the destination. Restrict access, confirm that no process is operating on them, then remove only identified abandoned copies. Retry into a fresh destination. |
| Failure near publication | Check whether the destination exists. If present, verify before use. A crash or directory sync failure after rename can leave a complete destination even if success was never reported. On Linux and macOS the command requires filesystem support for [exclusive rename](https://man7.org/linux/man-pages/man2/rename.2.html) or [Darwin RENAME_EXCL](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stdio.h). Other platforms use the host rename semantics after an existence check. |
| Local file conversion interrupted | Stop conversion processes and inspect both the private directory and the requested output. A forced stop can leave a partial or complete 0600 `.relayvault-write-*` file containing plaintext. If publication finished, two names may refer to the same inode. Verify the result before using it. Remove only confirmed abandoned temporary names, without truncating them. Retry to a fresh name. Publication and token storage are separate operations, so unused records can remain. |
| Secret or key missing | Stop and recover a known matching set. Recreating the master key does not recover the old ciphertext. Never use partial restoration to declare success. |

Local file commands check the final input component, preserve UTF-8 bytes and line endings on a successful round trip, and reject oversized inputs. New output files do not copy source hard links, modes, extended attributes or ACLs. Secure erasure and durability through physical storage failure are outside the guarantee.

Verification cannot establish backup freshness, recover work never committed, or prove that every previously stored standalone token is still present. Anchor expected branch hashes and an archive digest in an independently controlled, append-only log when these risks matter. Compare against the latest trusted entry before recovery. This is an operator procedure. RelayVault does not supply an external monotonic log, automated retention, distributed locking or automatic recovery across hosts.

## Repeat the historical compatibility check

From a full repository checkout with development dependencies installed, obtain the [published 0.2.0 wheel from PyPI](https://pypi.org/project/relayvault/0.2.0/#files). Supply its local path to the smoke test.

```sh
python scripts/upgrade_smoke.py /path/to/relayvault-0.2.0-py3-none-any.whl
```

The script verifies the wheel digest and reads the 0.1.0 engine from Git commit `eefda54fc12d4dfa598ec471b98d749e7d279263`. It creates three synthetic checkpoints on two branches with a custom salt in each historical format, then checks the candidate's migration or restore path, backup, rotation, historical parent hashes or mapped equivalents, legacy review requirements and local rehydration. It runs historical code using current dependencies. Full historical runtime environments and real customer vaults are outside the test.

## Checking freshness with a trusted receipt

Retain the workspace, branch and latest acknowledged full hash outside the vault, for example in a separately controlled append-only record. After restoring, run `relayvault verify-vault --workspace orders --branch main --contains HASH` with the independently retained hash. A missing ancestor may indicate rollback, the wrong home, a fork or a deliberate branch rewrite. Investigate before allowing new writes. A successful result establishes inclusion of that particular revision only. Pair it with an independently retained archive digest if you need to verify an exact backup, including files and unreferenced secrets.

For an exact head comparison, use `relayvault checkout --workspace orders --branch main --expect-head HASH --expect-repo REV --compact`. Supply the latest trusted branch receipt and an independently determined full Git revision. Checkout requires a single matching `git:REV` item in the checkpoint's evidence when the repository guard is present. It does not inspect the working tree. A newer branch head also fails this equality check. Review differences, then use the accepted head as the next write's `expected_head`. Another writer could have advanced the branch since the read.

## RC2 cutover and two-operator rehearsal

Use the candidate in a clean virtual environment and the retained RC2 wheel. Stop all clients before a real cutover. Back up with RC2, use the candidate to restore to a new home, verify retained receipts and rehearse recovery there. Keep the original home offline. Restart all clients together against the new home only after reviewing historical access. To roll back, stop the candidate, preserve a verified copy of its state and reconcile intervening writes. Point the original runtime at its original home for **offline recovery**. Rolling back also restores the old detection gaps. Keep disclosure disabled until reviewed changes have been safely reapplied.

Historical approvals persist. Current scans can refuse export of a previously approved checkpoint. Use local inspection and a corrected replacement. Old approved prose can still pass. If any earlier approvals are uncertain, keep that vault offline and re-create only the reviewed state in a fresh vault. A new approved head does not revoke access to an older approved revision.

### First operator

From the full checkout run this rehearsal with isolated Python. It loads the digest-pinned RC2 wheel with current dependencies and uses disposable homes. It checks eight historical records, requires six newly unsafe exports to fail and checks exact recovery. After a guarded candidate write it checks that the original home stayed byte-identical, reopens it with RC2, confirms the old head, rejects the newer receipt and recovers the original bytes.

```sh
umask 077
drill="$(mktemp -d)"
python -I scripts/rc2_upgrade_smoke.py dist/0.3.0rc2/relayvault-0.3.0rc2-py3-none-any.whl --prepare "$drill/kit"
printf 'Private synthetic kit %s\n' "$drill/kit"
```

Omit `--prepare` and its argument for a disposable self-test. A prepared kit contains decryption keys. Transfer it only under authorized private custody to a second operator. Keep permissions private, with directories 0700 and files 0600 owned by the recipient. Give them the four printed values through an independent authenticated channel. Never include a kit in release evidence.

### Second operator

Use a separate clean installation of the verified candidate. Set `KIT` to the absolute path of a disposable private copy and set `RECEIPT`, `MANIFEST`, `TEMPLATE` and `EXPECTED` to the four independently retained hexadecimal values. Verify that all parent paths are trusted. Never execute a shell file from a backup.

```sh
(
  set -eu
  umask 077
  unset RELAYVAULT_SALT RELAYVAULT_DETECTORS_FILE
  export RELAYVAULT_REDACTION_POLICY=review
  check="$(mktemp -d)"
  export RELAYVAULT_HOME="$check/restored"
  cd "$KIT"
  python -I - "$MANIFEST" <<'PY'
import hashlib, pathlib, sys
root = pathlib.Path("backup")
if root.is_symlink() or not root.is_dir():
    raise SystemExit("Unsafe backup directory")
files = [pathlib.Path("masked"), *sorted(root.iterdir())]
if any(p.is_symlink() or not p.is_file() for p in files):
    raise SystemExit("Unsafe backup member")
manifest = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p}\n" for p in files).encode()
if hashlib.sha256(manifest).hexdigest() != sys.argv[1]:
    raise SystemExit("Unexpected backup or template")
PY
  relayvault --version
  relayvault restore --source backup --destination "$RELAYVAULT_HOME"
  relayvault verify-vault --workspace drill --branch main --contains "$RECEIPT"
  relayvault checkout --workspace drill --compact --expect-head "$RECEIPT" > /dev/null
  relayvault rehydrate-file --workspace drill --file masked --expect-sha256 "$TEMPLATE" --output "$check/plain"
  python -I - "$check/plain" "$EXPECTED" <<'PY'
import hashlib, pathlib, sys
if hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest() != sys.argv[2]:
    raise SystemExit("Recovered bytes differ")
print("Receipt, branch head and recovered bytes verified")
PY
  printf 'Private recovery directory %s\n' "$check"
)
```

Record date, operator, platform, candidate revision and wheel digest, receipt comparison, byte comparison and any deviations. Stop on any error. Secure or dispose of both private copies under the local retention policy. The self-test alone leaves the second-operator gate pending.
