"""Rehearse RC2 backup, stricter export rules, authorized recovery and rollback.

Run with the installed candidate's Python and -I. Optionally keep a private,
synthetic backup and masked template for an independent operator.
"""

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

RC2 = "84893d31fbe094c6b07cf0518c2f38f949d3d1ccebd5421e0cc5d0e359ceb671"
SCOPE = ["--workspace", "drill"]
CASES = {
    "arabic": "كلمة المرور: زعفران",
    "alias": "alias: &vault canary\npassword: *vault",
    "anchor": "password: &fixture |\n  hawthorn",
    "split": 'PASSWORD="winter" + "garden"',
    "multi": "password: saffron\n  hawthorn",
    "json": r'{"pass\u0077ord":{"user":"canary"}}',
    "main": "password: |\r\n  saffron\r\n  hawthorn\r\n",
    "prose": "The phrase for the drill is stone fence.",
}

# Import the pinned archive directly using the candidate runtime dependencies.
OLD = """
import sys
sys.path.insert(0, sys.argv.pop(1))
import relayvault
assert relayvault.__version__ == "0.3.0rc2"
"""
SEED = """
import json
from pathlib import Path
from relayvault.engine import RelayVaultEngine
from relayvault.maintenance import backup_vault
vault = RelayVaultEngine()
receipts = {}
for branch, text in json.load(sys.stdin).items():
    result = vault.commit_checkpoint("drill", "sender", text, [], [], {}, [],
                                     branch=branch, expected_head="absent")
    receipt = receipts[branch] = result["commit_hash"]
    vault.approve_checkpoint("drill", receipt)
    assert vault.checkout_handoff("drill", branch=branch)["reviewed"]
backup_vault(vault, Path("snapshot").absolute())
print(json.dumps(receipts))
"""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fingerprints(directory):
    return {path.name: sha(path.read_bytes()) for path in directory.iterdir()}


def exercise(work, wheel, prepare):
    old = work / "rc2.whl"
    old.write_bytes(wheel)
    original, snapshot, candidate = (work / name for name in ("original", "snapshot", "candidate"))

    def run(*args, home=candidate, refused=False, data=b""):
        result = subprocess.run(
            [sys.executable, "-I", *args],
            cwd=work,
            input=data,
            capture_output=True,
            env={
                "PATH": os.defpath,
                "HOME": str(work),
                "RELAYVAULT_HOME": str(home),
                "RELAYVAULT_REDACTION_POLICY": "review",
            },
            timeout=30,
        )
        if result.returncode != int(refused) or (refused and result.stdout):
            raise RuntimeError("Unexpected CLI outcome. Check the installed version and recovery policy")
        return result.stdout

    def cli(*args, **kwargs):
        return run("-m", "relayvault.cli", *args, **kwargs)

    def rollback(*args, **kwargs):
        return run("-c", OLD + "from relayvault.cli import main; main()", old, *args, home=original, **kwargs)

    version = cli("--version").decode().strip()
    receipts = json.loads(run("-c", OLD + SEED, old, home=original, data=json.dumps(CASES).encode()))
    head = receipts["main"]
    before = fingerprints(original)
    # Restore a separate working copy. A SQLite reader can create sidecars.
    source = shutil.copytree(snapshot, work / "input")
    cli("restore", "--source", source, "--destination", candidate)
    cli("verify-vault", *SCOPE, "--contains", head)
    template = work / "masked"
    for branch, receipt in receipts.items():
        local = json.loads(cli("inspect-checkpoint", *SCOPE, "--commit", receipt))
        assert local["reviewed"] and local["branch"] == branch
        args = ["checkout", *SCOPE, "--compact", "--branch", branch, "--expect-head", receipt]
        if branch in ("main", "prose"):
            assert json.loads(cli(*args))["objective"] == local["objective"]
        else:
            cli(*args, refused=True)
        test = work / "test-input"
        test.write_bytes(local["objective"].encode())
        expected = CASES[branch].encode()
        raw = cli("rehydrate-file", *SCOPE, "--file", test, "--expect-sha256", sha(test.read_bytes()))
        assert raw == expected
        if branch == "main":
            assert b"<RV_VAULT:" in test.read_bytes() and b"hawthorn" not in test.read_bytes()
            template.write_bytes(test.read_bytes())

    change = work / "change.json"
    change.write_text(
        json.dumps(
            dict(workspace_id="drill", source_model="tester", objective="new work", expected_head=head)
        )
    )
    receipt = json.loads(cli("commit", "--file", change))
    assert receipt["parent_hash"] == head
    cli("verify-vault", *SCOPE, "--contains", receipt["commit_hash"])
    assert before == fingerprints(original)
    rollback("verify-vault", *SCOPE, "--contains", head)
    rollback("verify-vault", *SCOPE, "--contains", receipt["commit_hash"], refused=True)
    state = json.loads(rollback("checkout", *SCOPE, "--compact", "--expect-head", head))
    assert state["objective"].encode() == template.read_bytes()
    restored = work / "rolled-back"
    rollback(
        "rehydrate-file",
        *SCOPE,
        "--file",
        template,
        "--expect-sha256",
        sha(template.read_bytes()),
        "--output",
        restored,
    )
    assert restored.read_bytes() == CASES["main"].encode()

    if prepare:
        # Keep only synthetic inputs. Transfer checksums and the receipt independently.
        from relayvault.maintenance import destination_directory

        with destination_directory(prepare) as stage:
            shutil.copytree(snapshot, stage / "backup")
            shutil.copyfile(template, stage / "masked")
            files = [stage / "masked", *sorted((stage / "backup").iterdir())]
            manifest = "".join(f"{sha(p.read_bytes())}  {p.relative_to(stage)}\n" for p in files)
            (stage / "SHA256SUMS").write_text(manifest)
        print("Retain these synthetic values independently of the protected kit")
        print("RECEIPT=" + head)
        print("MANIFEST=" + sha(manifest.encode()))
        print("TEMPLATE=" + sha(template.read_bytes()))
        print("EXPECTED=" + sha(restored.read_bytes()))
    print(
        f"RC2 -> {version} -> original RC2 PASS. 6/6 affected exports withheld, 8/8 exact local restorations."
    )
    print("Previously approved prose remains exportable. Rollback excludes the candidate-only write.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path, help="Retained RC2 wheel")
    parser.add_argument("--prepare", type=Path, help="New kit directory under an existing private directory")
    args = parser.parse_args()
    if not __debug__ or not sys.flags.isolated:
        parser.error("Use python -I without optimization")
    if args.prepare:
        info = args.prepare.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            parser.error("Use a private parent directory (0700)")
    if args.wheel.is_symlink() or not args.wheel.is_file():
        parser.error("Expected a regular RC2 wheel file")
    wheel = args.wheel.read_bytes()
    if sha(wheel) != RC2:
        parser.error("Unexpected RC2 digest")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="rv-upgrade-") as root:
        exercise(Path(root), wheel, args.prepare)


if __name__ == "__main__":
    main()
