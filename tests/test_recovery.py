"""Destructive fault simulation is confined to disposable synthetic homes."""

import os
import sqlite3
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from relayvault import files, maintenance
from relayvault.engine import RelayVaultEngine


def cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "relayvault.cli", *args],
        capture_output=True,
        text=True,
        timeout=20,
    )


@pytest.mark.parametrize("command", ["backup", "rotate-key", "verify-vault"])
def test_maintenance_cli_rejects_missing_home(tmp_path, command):
    destination = tmp_path / "output"
    options = [] if command == "verify-vault" else ["--destination", destination]
    result = cli(command, *options)
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    assert not (tmp_path / "home").exists()
    assert not destination.exists()


@pytest.mark.parametrize("damage", ["empty", "no-db", "no-config", "truncated", "no-keys", "tampered"])
def test_restore_never_initializes_or_repairs_source(tmp_path, vault, damage):
    source = tmp_path / "source"
    destination = tmp_path / "output"
    if damage == "empty":
        source.mkdir(mode=0o700)
    else:
        vault.redact_text("demo", "hello@example.org")
        maintenance.backup_vault(vault, source)
        db = source / "relayvault.db"
        if damage == "no-db":
            db.unlink()
        elif damage == "no-config":
            (source / "vault-config.json").unlink()
        elif damage == "truncated":
            db.write_bytes(b"")
        else:
            conn = sqlite3.connect(db)
            try:
                with conn:
                    if damage == "no-keys":
                        conn.execute("DELETE FROM vault_meta")
                    else:
                        conn.execute("UPDATE secret_vault SET raw_value='damaged'")
            finally:
                conn.close()

    def data():
        # A read-only SQLite connection may create WAL sidecars.
        return {p.name: p.read_bytes() for p in source.iterdir() if not p.name.startswith("relayvault.db-")}

    before = data()
    result = cli("restore", "--source", source, "--destination", destination)
    assert result.returncode == 1 and not result.stdout
    assert "Traceback" not in result.stderr
    assert data() == before
    assert not destination.exists()
    assert not list(tmp_path.glob(".relayvault-maintenance-*"))


@pytest.mark.parametrize("name", ["migration-map.json", "vault-config.json"])
def test_backup_rejects_substituted_metadata(tmp_path, vault, name):
    metadata = vault.home / name
    other = tmp_path / "other"
    if metadata.exists():
        metadata.rename(other)
    else:
        files.atomic_write(other, b"{}")
    metadata.symlink_to(other)
    with pytest.raises((ValueError, RuntimeError)):
        maintenance.backup_vault(vault, tmp_path / "backup")
    assert not (tmp_path / "backup").exists()


def test_failed_rotation_never_publishes_partial_home(tmp_path, vault, monkeypatch):
    value = "synthetic@example.org"
    token, _ = vault.redact_text("demo", value)
    destination = tmp_path / "rotated"
    write = maintenance.atomic_write
    master_writes = 0

    def interrupt(path, *args, **kwargs):
        nonlocal master_writes
        if path.name == "master.key":
            master_writes += 1
            if master_writes == 2:
                raise OSError("simulated disk full")
        return write(path, *args, **kwargs)

    monkeypatch.setattr(maintenance, "atomic_write", interrupt)
    with pytest.raises(OSError, match="simulated disk full"):
        maintenance.rotate_key(vault, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(".relayvault-maintenance-*"))
    assert RelayVaultEngine(home=vault.home).rehydrate_text("demo", token) == (value, 1)
    maintenance.rotate_key(vault, destination)
    assert RelayVaultEngine(home=destination).rehydrate_text("demo", token) == (value, 1)


def test_one_complete_backup_wins_race(tmp_path, vault):
    destination = tmp_path / "backup"
    first, _ = vault.redact_text("demo", "one@example.org")
    second, _ = vault.redact_text("demo", "two@example.org")

    def attempt(_):
        try:
            maintenance.backup_vault(vault, destination)
            return True
        except ValueError as exc:
            assert "Destination" in str(exc)
            return False

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(attempt, range(4))) == 1
    engine = RelayVaultEngine(home=destination)
    assert engine.rehydrate_text("demo", f"{first} {second}") == ("one@example.org two@example.org", 2)
    assert not list(tmp_path.glob(".relayvault-maintenance-*"))


def test_atomic_write_drops_special_modes(tmp_path):
    target = tmp_path / "config"
    target.write_bytes(b"old")
    target.chmod(0o4750)
    files.atomic_write(target, b"new")
    assert stat.S_IMODE(target.stat().st_mode) == 0o750


def test_input_rejects_symlink_and_fifo_without_blocking(tmp_path):
    target = tmp_path / "config"
    target.write_bytes(b"private")
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises((ValueError, OSError)):
        files.read_input(link)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(ValueError):
        files.read_input(fifo)


def test_input_rechecks_byte_limit_on_read(tmp_path, monkeypatch):
    target = tmp_path / "config"
    target.write_bytes(b"x" * 2_000_000)
    assert len(files.read_input(target)) == 2_000_000
    fstat = os.fstat

    def grow_after_stat(fd):
        info = fstat(fd)
        with target.open("ab") as growing:
            growing.write(b"x")
        return info

    monkeypatch.setattr(files.os, "fstat", grow_after_stat)
    with pytest.raises(ValueError, match="2 MB"):
        files.read_input(target)


@pytest.mark.skipif(sys.platform not in ("darwin", "linux"), reason="requires exclusive directory rename")
def test_publish_preserves_racing_empty_directory(tmp_path, monkeypatch):
    stage, destination = tmp_path / "stage", tmp_path / "out"
    stage.mkdir()
    destination.mkdir()
    original = destination.stat().st_ino
    # Model a destination created between the final check and syscall.
    monkeypatch.setattr(type(destination), "exists", lambda path: False)
    with pytest.raises(ValueError, match="Destination"):
        files.publish_directory(stage, destination)
    assert destination.stat().st_ino == original


@pytest.mark.parametrize("suffix", ["-wal", "-shm", "-journal"])
def test_restore_refuses_symlinked_sidecar(tmp_path, vault, suffix):
    source, destination = tmp_path / "source", tmp_path / "out"
    maintenance.backup_vault(vault, source)
    sidecar = source / f"relayvault.db{suffix}"
    sidecar.unlink(missing_ok=True)
    external = tmp_path / "external"
    external.write_bytes(b"untouched")
    sidecar.symlink_to(external)
    with pytest.raises(RuntimeError, match="sidecar"):
        maintenance.restore_vault(source, destination)
    assert external.read_bytes() == b"untouched"
    assert not destination.exists()


def test_restore_excludes_uncommitted_wal_changes(tmp_path, vault):
    value = "synthetic@example.org"
    token, _ = vault.redact_text("demo", value)
    destination = tmp_path / "restored"
    with vault._connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM secret_vault")
        maintenance.restore_vault(vault.home, destination)
        conn.rollback()
    assert RelayVaultEngine(home=destination).rehydrate_text("demo", token) == (value, 1)


def test_cli_backup_restore_and_rotation_chain(tmp_path, vault):
    workspace = "test-workspace"
    text = " ".join(f"contact{i}@example.org" for i in range(160))
    redacted, count = vault.redact_text(workspace, text)
    assert count == 160
    backup = tmp_path / "backup"
    restored = tmp_path / "restored"
    rotated = tmp_path / "rotated"
    assert cli("backup", "--destination", backup).returncode == 0
    assert cli("restore", "--source", backup, "--destination", restored).returncode == 0
    assert cli("rotate-key", "--destination", rotated).returncode == 0
    for home in (backup, restored, rotated):
        assert RelayVaultEngine(home=home).rehydrate_text(workspace, redacted) == (text, count)


def test_interrupted_publication_leaves_private_stage_and_allows_retry(tmp_path, vault):
    token, _ = vault.redact_text("demo", "synthetic@example.org")
    destination = tmp_path / "out"
    process = subprocess.run(
        [
            sys.executable,
            "-c",
            """
import os, sys
from pathlib import Path
from relayvault import maintenance
from relayvault.engine import RelayVaultEngine
maintenance.publish_directory = lambda *args: os._exit(78)
maintenance.backup_vault(RelayVaultEngine(), Path(sys.argv[1]))
""",
            destination,
        ],
        timeout=20,
    )
    assert process.returncode == 78
    assert not destination.exists()
    (stage,) = tmp_path.glob(".relayvault-maintenance-*")
    assert stat.S_IMODE(stage.stat().st_mode) == 0o700
    assert stat.S_IMODE((stage / "master.key").stat().st_mode) == 0o600
    maintenance.backup_vault(vault, destination)
    assert RelayVaultEngine(home=destination).rehydrate_text("demo", token) == ("synthetic@example.org", 1)


def test_migration_refuses_unknown_empty_schema(tmp_path):
    from relayvault.crypto import load_master

    source = tmp_path / "source"
    destination = tmp_path / "target"
    load_master(source, create=True)
    conn = sqlite3.connect(source / "relayvault.db")
    try:
        conn.execute("CREATE TABLE checkpoints(unknown TEXT)")
        conn.execute("CREATE TABLE secret_vault(unknown TEXT)")
    finally:
        conn.close()
    with pytest.raises(RuntimeError, match="legacy vault layout"):
        maintenance.migrate_vault(source, destination)
    assert not destination.exists()
