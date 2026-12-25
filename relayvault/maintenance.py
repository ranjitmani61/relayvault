"""Copy-based maintenance: existing homes are never overwritten.

Backups contain plaintext master key material and must be kept private. Rotation
writes and verifies a replacement home; stop clients before switching to it.
"""

import hashlib
import os
import shutil
import sqlite3
import stat
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path

from cryptography.fernet import InvalidToken

from relayvault.crypto import DEFAULT_SALT, cipher_for, load_master, private_path
from relayvault.engine import IntegrityError, RelayVaultEngine, canonical
from relayvault.files import atomic_write, publish_directory, sync_directory


@contextmanager
def destination_directory(destination: Path):
    destination = destination.absolute()
    if destination.exists() or destination.is_symlink():
        raise ValueError("Destination must not exist; existing vaults are never overwritten")
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination = destination.parent.resolve(strict=True) / destination.name
    stage = Path(tempfile.mkdtemp(prefix=".relayvault-maintenance-", dir=destination.parent))
    published = False
    try:
        yield stage
        sync_directory(stage)
        publish_directory(stage, destination)
        published = True
        sync_directory(destination.parent)
    finally:
        if not published and stage.exists():
            shutil.rmtree(stage)


def _check_sidecars(db: Path) -> None:
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = db.with_name(db.name + suffix)
        try:
            info = sidecar.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode):
            raise IntegrityError("Unsafe SQLite sidecar")


def require_vault(home: Path, db: Path | None = None) -> None:
    """Maintenance must never turn missing data into a fresh vault."""
    db = db or home / "relayvault.db"
    try:
        private_path(home, directory=True)
        for path in (home / "master.key", home / "vault-config.json", db):
            private_path(path)
        if db.stat().st_size == 0:
            raise IntegrityError("Vault database is empty")
    except FileNotFoundError as exc:
        raise IntegrityError("Missing vault files; check the source path, key and configuration") from exc
    _check_sidecars(db)


def _snapshot(home: Path, db: Path, destination: Path) -> None:
    require_vault(home, db)
    atomic_write(destination / "master.key", load_master(home, create=False), mode=0o600)
    config = home / "vault-config.json"
    atomic_write(destination / config.name, config.read_bytes(), mode=0o600)
    target = destination / "relayvault.db"
    atomic_write(target, b"", mode=0o600)
    with closing(sqlite3.connect(db.absolute().as_uri() + "?mode=ro", uri=True, timeout=15)) as source:
        source.execute("PRAGMA trusted_schema=OFF")
        source.execute("BEGIN")
        # Never pass an uninitialized DB to the create-on-first-use engine.
        tables = {row[0] for row in source.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"vault_meta", "secret_vault", "branch_heads", "checkpoints"} <= tables:
            raise IntegrityError("Incomplete vault schema; migrate legacy vaults explicitly")
        if not source.execute("SELECT 1 FROM vault_meta WHERE name='keys-v2'").fetchone():
            raise IntegrityError("Missing authenticated vault metadata")
        with closing(sqlite3.connect(target)) as out:
            source.backup(out)
    mapping = home / "migration-map.json"
    if mapping.exists() or mapping.is_symlink():
        private_path(mapping)
        atomic_write(destination / mapping.name, mapping.read_bytes(), mode=0o600)


def snapshot(engine: RelayVaultEngine, destination: Path):
    _snapshot(engine.home, Path(engine.db_path), destination)


def backup_vault(engine: RelayVaultEngine, destination: Path):
    with destination_directory(destination) as stage:
        snapshot(engine, stage)
        RelayVaultEngine(home=stage).verify_all()


def restore_vault(source: Path, destination: Path):
    require_vault(source)
    with destination_directory(destination) as stage:
        _snapshot(source, source / "relayvault.db", stage)
        RelayVaultEngine(home=stage).verify_all()


def rotate_key(engine: RelayVaultEngine, destination: Path):
    with destination_directory(destination) as stage:
        snapshot(engine, stage)
        copy = RelayVaultEngine(home=stage)
        copy.verify_all()
        new_master = os.urandom(32)
        new_cipher = cipher_for(new_master, copy.vault_salt)
        # A separate read snapshot lets us stream records without updating
        # the table under a live SELECT on the same connection.
        with copy._connect() as reader, copy._connect() as conn:
            conn.execute("PRAGMA secure_delete=ON")
            conn.execute("BEGIN IMMEDIATE")
            rows = reader.execute("SELECT * FROM secret_vault")
            # Preserve record IDs and the independent token/integrity keys.
            for row in rows:
                plaintext = copy.cipher.decrypt(row["raw_value"].encode())
                conn.execute(
                    "UPDATE secret_vault SET raw_value=? WHERE token_id=?",
                    (new_cipher.encrypt(plaintext).decode(), row["token_id"]),
                )
            copy.cipher = new_cipher
            conn.execute("UPDATE vault_meta SET value=? WHERE name='keys-v2'", (copy._wrapped_keys(),))
        with copy._connect() as conn:
            conn.execute("VACUUM")
            if conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
                raise IntegrityError("Could not checkpoint rotated database")
        atomic_write(stage / "master.key", new_master, mode=0o600)
        RelayVaultEngine(home=stage).verify_all()


def _validate_legacy_layout(conn: sqlite3.Connection) -> None:
    required = {
        "secret_vault": {"token_id", "workspace_id", "secret_type", "raw_value", "created_at"},
        "checkpoints": {
            "commit_hash",
            "workspace_id",
            "branch",
            "parent_hash",
            "source_model",
            "objective",
            "locked_decisions_json",
            "failed_approaches_json",
            "artifacts_json",
            "next_steps_json",
            "redaction_count",
            "created_at",
        },
    }
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "vault_meta" in tables:
        raise ValueError("Vault is already migrated; use backup or rotate-key")
    for table, columns in required.items():
        if table not in tables or columns != {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}:
            raise IntegrityError("Unrecognized legacy vault layout")


def migrate_vault(source: Path, destination: Path):
    """Verify legacy records before wrapping identities and authenticating checkpoints.

    A valid legacy hash cannot establish who wrote the old database. Migration is
    a local trust decision; every migrated checkpoint requires local review.
    """
    private_path(source, directory=True)
    master = load_master(source, create=False)
    salt = os.environ.get("RELAYVAULT_SALT", DEFAULT_SALT.decode())
    legacy_cipher = cipher_for(master, salt.encode())
    db = source / "relayvault.db"
    if db.is_symlink() or not db.is_file():
        raise ValueError("Legacy database must be a regular file")
    _check_sidecars(db)
    conn = sqlite3.connect(db.absolute().as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA trusted_schema=OFF")
        # A read transaction gives a coherent snapshot including WAL content.
        conn.execute("BEGIN")
        _validate_legacy_layout(conn)
        if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise IntegrityError("Legacy database integrity check failed")
        secrets = conn.execute("SELECT * FROM secret_vault")
        checkpoints = conn.execute("SELECT * FROM checkpoints ORDER BY rowid")
        with destination_directory(destination) as stage:
            atomic_write(stage / "master.key", master, mode=0o600)
            target = RelayVaultEngine(home=stage, vault_salt=salt)
            target.policy = "review"
            with target._connect() as out:
                for row in secrets:
                    try:
                        value = legacy_cipher.decrypt(row["raw_value"].encode()).decode()
                    except (InvalidToken, UnicodeError) as exc:
                        raise IntegrityError("Legacy key/salt mismatch or ciphertext damage") from exc
                    digest = hashlib.sha256(
                        salt.encode() + row["workspace_id"].encode() + value.encode()
                    ).hexdigest()[:10]
                    expected = f"<RV_VAULT:{row['secret_type']}:{digest}>"
                    if expected != row["token_id"]:
                        raise IntegrityError("Legacy record identity mismatch")
                    target.detector.validate_identifier(row["workspace_id"], "workspace_id")
                    target.detector.validate_identifier(row["secret_type"], "secret_type")
                    out.execute(
                        "INSERT INTO secret_vault VALUES (?, ?, ?, ?, ?)",
                        (
                            row["token_id"],
                            row["workspace_id"],
                            row["secret_type"],
                            target._encrypt_record(
                                row["workspace_id"], row["secret_type"], row["token_id"], value
                            ),
                            row["created_at"],
                        ),
                    )
            mapping = {}
            # Legacy inserts required an existing parent. Defer no rows, as
            # reordering them could silently select a different branch head.
            for row in checkpoints:
                payload = target._checkpoint_payload(row)
                digest = hashlib.sha256(canonical(payload)).hexdigest()[:16]
                if digest != row["commit_hash"] or digest in mapping:
                    raise IntegrityError("Legacy checkpoint hash mismatch or duplicate")
                parent = row["parent_hash"]
                if parent is not None and parent not in mapping:
                    raise IntegrityError("Legacy lineage has a missing or out-of-order parent")
                payload.pop("created_at")
                payload["parent_hash"] = mapping.get(parent)
                result = target.commit_checkpoint(**payload)
                if result["parent_hash"] != payload["parent_hash"]:
                    raise IntegrityError("Legacy branch has multiple roots")
                mapping[row["commit_hash"]] = result["commit_hash"]
            atomic_write(stage / "migration-map.json", canonical(mapping), mode=0o600)
            target.verify_all()
    except (TypeError, AttributeError, RecursionError) as exc:
        raise IntegrityError("Malformed legacy vault record") from exc
    finally:
        conn.close()
