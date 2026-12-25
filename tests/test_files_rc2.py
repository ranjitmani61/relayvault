"""CLI release regressions. All file contents and paths are synthetic."""

import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import sys

import pytest

from relayvault import cli, files


def run(*args):
    return subprocess.run([sys.executable, "-m", "relayvault.cli", *args], capture_output=True, timeout=20)


@pytest.mark.parametrize("command", ["dehydrate-file", "rehydrate-file"])
def test_conversions_retire_in_place_before_any_write(tmp_path, command):
    target = tmp_path / "source"
    target.write_bytes(b"synthetic@example.org\r\n")
    result = run(command, "--workspace", "demo", "--file", target, "--in-place")
    assert result.returncode == 1 and not result.stdout and b"--output" in result.stderr
    assert target.read_bytes() == b"synthetic@example.org\r\n"
    assert list(tmp_path.iterdir()) == [target]


def test_reviewed_input_digest_blocks_changed_plaintext_before_masking(vault, tmp_path):
    source, output = tmp_path / "original", tmp_path / "masked"
    source.write_bytes(b"synthetic@example.org\n")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    args = ["dehydrate-file", "--workspace", "demo", "--file", source, "--output", output, "--expect-sha256"]
    result = run(*args, "a" * 64)
    assert result.returncode == 1 and not result.stdout and not output.exists()
    with vault._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM secret_vault").fetchone()[0] == 0
    assert run(*args, digest).returncode == 0
    assert b"<RV_VAULT:" in output.read_bytes()


@pytest.mark.parametrize("race_output", [False, True])
def test_newer_edit_survives_even_after_input_digest_passes(
    vault, tmp_path, monkeypatch, capsys, race_output
):
    source, output = tmp_path / "input", tmp_path / "output"
    original = "fixture@example.org\r\n"
    masked, _ = vault.redact_text("demo", original)
    source.write_bytes(masked.encode())
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    link = os.link

    def editor_at_publication(*args, **kwargs):
        source.write_bytes(b"newer input")
        if race_output:
            output.write_bytes(b"newer output")
        return link(*args, **kwargs)

    monkeypatch.setattr(os, "link", editor_at_publication)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "relayvault",
            "rehydrate-file",
            "--workspace",
            "demo",
            "--file",
            str(source),
            "--expect-sha256",
            digest,
            "--output",
            str(output),
        ],
    )
    if race_output:
        with pytest.raises(SystemExit) as exc:
            cli.main()
        assert exc.value.code == 1 and "already exists" in capsys.readouterr().err
        assert output.read_bytes() == b"newer output"
    else:
        cli.main()
        assert output.read_bytes() == original.encode()
    assert source.read_bytes() == b"newer input"
    assert not list(tmp_path.glob(".relayvault-write-*"))


def test_private_output_checks_boundaries(tmp_path):
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(private)
    target = private / "result"
    with pytest.raises(OSError):
        files.publish_output(alias / target.name, b"secret")
    assert not target.exists()
    private.chmod(0o755)
    with pytest.raises(ValueError, match="0700"):
        files.publish_output(target, b"secret")
    private.chmod(0o700)
    existing = private / "existing"
    existing.write_bytes(b"new")
    target.symlink_to(existing)
    with pytest.raises(ValueError, match="exists"):
        files.publish_output(target, b"secret")
    assert target.is_symlink() and existing.read_bytes() == b"new"
    assert not list(private.glob(".relayvault-write-*"))


@pytest.mark.parametrize("fail_sync", [1, 2])
def test_failed_fsync_leaves_no_partial_file(tmp_path, monkeypatch, fail_sync):
    destination = tmp_path / "output"
    sync = os.fsync
    calls = 0

    def interrupt(fd):
        nonlocal calls
        calls += 1
        if calls == fail_sync:
            raise OSError("simulated disk full")
        sync(fd)

    monkeypatch.setattr(os, "fsync", interrupt)
    with pytest.raises(OSError):
        files.publish_output(destination, b"complete")
    assert not list(tmp_path.glob(".relayvault-write-*"))
    if fail_sync == 1:
        assert not destination.exists()
    else:
        assert destination.read_bytes() == b"complete"
        with pytest.raises(ValueError, match="exists"):
            files.publish_output(destination, b"retry")
        assert destination.read_bytes() == b"complete"


def test_interrupted_plaintext_publication_is_private_and_recoverable(vault, tmp_path):
    source, output = tmp_path / "source", tmp_path / "output"
    original = b"synthetic@example.org\n"
    source.write_text(vault.redact_text("demo", original.decode())[0])
    args = ["rehydrate-file", "--workspace", "demo", "--file", source, "--output", output]
    interrupted = subprocess.run(
        [
            sys.executable,
            "-c",
            "import os; from relayvault.cli import main; os.link = lambda *a, **k: os._exit(79); main()",
            *args,
        ],
        capture_output=True,
        timeout=20,
    )
    assert interrupted.returncode == 79 and not output.exists()
    (stage,) = tmp_path.glob(".relayvault-write-*")
    assert stat.S_IMODE(stage.stat().st_mode) == 0o600
    stage.unlink()
    assert run(*args).returncode == 0 and output.read_bytes() == original


@pytest.mark.parametrize(
    "extra",
    [
        r'"expected_head":"private-example","expected\u005fhead":"absent"',
        '"context":{"checks":["private-example"],"checks":[]}',
        '"artifacts":{"private-example":"one","private-example":"two"}',
    ],
)
def test_duplicate_json_rejection_before_opening_vault(tmp_path, extra):
    request = tmp_path / "private-example.json"
    request.write_text('{"workspace_id":"demo","objective":"synthetic","source_model":"test",' + extra + "}")
    result = run("commit", "--file", request)
    assert result.returncode == 1 and b"private-example" not in result.stderr and not result.stdout
    assert "unique field names" in result.stderr.decode() and not (tmp_path / "home").exists()


def test_cli_argument_and_path_errors_hide_inputs(tmp_path):
    path = tmp_path / "private-example"
    for args in (["commit", "--file", path], ["runtime-check", "--private-example"]):
        result = run(*args)
        assert result.returncode != 0 and b"private-example" not in result.stderr and not result.stdout


def test_runtime_check_reports_link_without_touching_vault(tmp_path):
    result = run("runtime-check")
    report = json.loads(result.stdout)
    assert result.returncode == 0 and report["sqlite_version"] == sqlite3.sqlite_version
    gated = run("runtime-check", "--require-concurrent-wal")
    assert gated.returncode == (0 if report["wal_reset_fix_by_version"] else 1)
    assert not (tmp_path / "home").exists()


@pytest.mark.parametrize(
    "version,ready", [((3, 51, 2), False), ((3, 44, 6), True), ((3, 50, 7), True), ((3, 51, 3), True)]
)
def test_concurrent_wal_version_gate(monkeypatch, version, ready):
    monkeypatch.setattr(sqlite3, "sqlite_version_info", version)
    monkeypatch.setattr(sys, "argv", ["relayvault", "runtime-check", "--require-concurrent-wal"])
    if ready:
        cli.main()
    else:
        with pytest.raises(SystemExit) as exc:
            cli.main()
        assert exc.value.code == 1


def checkpoint(tmp_path, evidence, expected_head="absent"):
    request = tmp_path / "request.json"
    request.write_text(
        json.dumps(
            {
                "workspace_id": "demo",
                "objective": "synthetic-private-goal",
                "source_model": "session1",
                "expected_head": expected_head,
                "context": {"evidence": evidence},
            }
        )
    )
    result = run("commit", "--file", request)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)["commit_hash"]


@pytest.mark.parametrize("size", [40, 64])
def test_checkout_guards_bind_branch_head_and_repository(tmp_path, size):
    revision = "ba" * (size // 2)
    evidence = ["check: unit tests failed", "git:" + revision]
    first = checkpoint(tmp_path, evidence)
    args = ["checkout", "--workspace", "demo", "--compact", "--expect-repo", revision]
    assert json.loads(run(*args, "--expect-head", first).stdout)["commit_hash"] == first
    second = checkpoint(tmp_path, evidence, expected_head=first)
    assert json.loads(run(*args, "--expect-head", second).stdout)["commit_hash"] == second
    assert json.loads(run(*args, "--commit", first).stdout)["commit_hash"] == first
    for extra in (
        ["--expect-head", first],
        ["--commit", first, "--expect-head", second],
        ["--expect-head", first, "--expect-head", second],
        ["--expect-repo", revision],
        ["--workspace", "demo"],
        ["--branch", "old", "--branch", "main"],
    ):
        result = run(*args, *extra)
        assert result.returncode != 0 and not result.stdout and b"synthetic-private-goal" not in result.stderr


@pytest.mark.parametrize(
    "evidence,revision",
    [
        ([], "a" * 40),
        (["git:" + "a" * 40], "b" * 40),
        (["git:" + "a" * 40] * 2, "a" * 40),
        (["git:" + "a" * 40, " Git:invalid"], "a" * 40),
        (["git:short"], "short"),
        (["git:" + "A" * 40], "A" * 40),
    ],
)
def test_checkout_blocks_unmatched_or_ambiguous_evidence(tmp_path, evidence, revision):
    checkpoint(tmp_path, evidence)
    result = run("checkout", "--workspace", "demo", "--expect-repo", revision)
    assert result.returncode == 1 and not result.stdout
    assert b"Git revision" in result.stderr and b"synthetic-private-goal" not in result.stderr
