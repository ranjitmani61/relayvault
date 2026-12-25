"""Cross-version, concurrency and failure semantics of checkpoint handoffs."""

import json
import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from relayvault import engine
from relayvault.engine import IntegrityError, RelayVaultEngine, ReviewRequired

TASK = dict(
    workspace_id="test-workspace",
    source_model="producer",
    objective="Fix timeout",
    locked_decisions=[],
    failed_approaches=[],
    artifacts={},
    next_steps=["Test retries"],
)


def test_compare_and_append_concurrent(vault):
    head = vault.commit_checkpoint(**TASK, expected_head="absent")["commit_hash"]

    def append(number):
        try:
            return vault.commit_checkpoint(
                **TASK,
                expected_head=head,
                context={
                    "completed": [f"Test {number}"],
                    "checks": ["pytest failed"],
                    "risks": ["No deployment"],
                },
            )
        except engine.HeadConflict:
            return None

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(append, range(6)))
    (winner,) = [r for r in results if r]
    assert winner["parent_hash"] == head
    with pytest.raises(engine.HeadConflict):
        vault.commit_checkpoint(**TASK, expected_head="absent")
    fork = vault.commit_checkpoint(**TASK, branch="other", expected_head="absent", parent_hash=head)
    assert fork["parent_hash"] == head
    result = vault.checkout_handoff("test-workspace", compact=True)
    assert result["commit_hash"] == winner["commit_hash"]
    assert result["lineage_depth"] == 2 and "branch_lineage" not in result
    assert "synthesized_handoff_prompt" not in result and "UNTRUSTED" in result["notice"]
    assert result["context"]["checks"] == ["pytest failed"]
    vault.verify_all()


def test_reference_loss_and_schema_loss(vault):
    vault.commit_checkpoint(**(TASK | {"objective": "demo@example.org"}))
    with sqlite3.connect(vault.db_path) as c:
        c.execute("DELETE FROM secret_vault")
    for action in (vault.verify_all, lambda: vault.checkout_handoff("test-workspace")):
        with pytest.raises(IntegrityError):
            action()
    with sqlite3.connect(vault.db_path) as c:
        c.execute("DROP TABLE secret_vault")
    with pytest.raises(IntegrityError):
        RelayVaultEngine()


def test_bad_existing_head_cannot_be_overwritten(vault):
    h = vault.commit_checkpoint(**TASK)["commit_hash"]
    with vault._connect() as conn:
        conn.execute("UPDATE branch_heads SET integrity_mac='incorrect'")
    with pytest.raises(IntegrityError):
        vault.commit_checkpoint(**TASK, parent_hash=h)


def test_replayed_head_with_retained_descendants(vault):
    vault.commit_checkpoint(**TASK)
    with vault._connect() as conn:
        original = tuple(conn.execute("SELECT * FROM branch_heads").fetchone())
    vault.commit_checkpoint(**TASK)
    with vault._connect() as conn:
        conn.execute("INSERT OR REPLACE INTO branch_heads VALUES (?,?,?,?)", original)
    with pytest.raises(IntegrityError):
        vault.verify_all()


def test_commit_error_after_insert_rolls_back(vault, monkeypatch):
    def fail(_):
        raise ReviewRequired("Outbound scan")

    monkeypatch.setattr(vault, "_outbound", fail)
    with pytest.raises(ReviewRequired):
        vault.commit_checkpoint(**(TASK | {"objective": "demo@example.org"}))
    with vault._connect() as conn:
        for table in ("secret_vault", "checkpoints", "branch_heads"):
            assert not conn.execute(f"SELECT 1 FROM {table}").fetchall()


def test_stopped_process_preserves_last_good_checkpoint(vault):
    head = vault.commit_checkpoint(**TASK)
    code = """
import os
from relayvault.engine import RelayVaultEngine
v=RelayVaultEngine()
v._set_head=lambda *args: os._exit(79)
v.commit_checkpoint("test-workspace","other","a@example.org",[],[],{},[])
"""
    result = subprocess.run([sys.executable, "-c", code], env=os.environ.copy(), timeout=20)
    assert result.returncode == 79
    reopened = RelayVaultEngine()
    reopened.verify_all()
    assert reopened.checkout_handoff("test-workspace")["commit_hash"] == head["commit_hash"]
    with reopened._connect() as c:
        assert not c.execute("SELECT 1 FROM secret_vault").fetchall()


def test_malformed_and_expanding_content(vault):
    with pytest.raises(ValueError):
        vault.redact_text("test-workspace", "<RV_VAULT:broken>")
    token = vault.redact_text("test-workspace", "password=" + "a" * 2001)[0].split("=")[1]
    with pytest.raises(ValueError):
        vault.rehydrate_text("test-workspace", token * 1000)
    with pytest.raises(ValueError):
        vault.checkout_handoff("test-workspace", commit_hash="")


def test_context_and_artifact_credential(vault):
    context = {"evidence": ["owner: demo@example.org"], "constraints": ["No release"]}
    secret = "example-only-password"
    vault.commit_checkpoint(**(TASK | {"artifacts": {"password": secret}}), context=context)
    result = vault.checkout_handoff("test-workspace")
    assert result["context"]["constraints"] == context["constraints"]
    assert "demo@example.org" not in json.dumps(result) and secret not in json.dumps(result)
    assert vault.rehydrate_text("test-workspace", result["artifacts"]["password"])[0] == secret
    with vault._connect() as conn:
        assert secret not in conn.execute("SELECT artifacts_json FROM checkpoints").fetchone()[0]
    with pytest.raises(ValueError):
        vault.commit_checkpoint(**TASK, context={"unknown": ["test"]})


@pytest.mark.asyncio
async def test_rest_conflict_size_and_schema(vault, monkeypatch):
    from relayvault import rest_api

    monkeypatch.setattr(rest_api, "engine", vault)
    monkeypatch.setenv("RELAYVAULT_API_KEY", "local")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=rest_api.app),
        base_url="http://test",
        headers={"Authorization": "Bearer local"},
    ) as client:
        path = "/v1/checkpoints/commit"
        body = TASK | {"expected_head": "absent", "context": {"open_questions": ["retry count?"]}}
        assert (await client.post(path, json=body)).status_code == 200
        assert (await client.post(path, json=body)).status_code == 409
        r = await client.post(
            "/v1/checkpoints/checkout", json={"workspace_id": "test-workspace", "compact": True}
        )
        assert r.json()["context"] == body["context"]
        assert r.headers["cache-control"] == "no-store"

        async def chunks():
            for _ in range(3):
                yield b" " * 1_000_000

        assert (await client.post(path, content=chunks())).status_code == 413
        assert (await client.post(path, content=b" " * 3_000_000)).status_code == 413
        r = await client.post(path, json=body | {"context": {"extra": "never-echo"}})
        assert r.status_code == 422 and "never-echo" not in r.text


def cli(*args):
    return subprocess.run([sys.executable, "-m", "relayvault.cli", *args], capture_output=True, timeout=20)


def test_external_receipt_detects_old_snapshot_and_accepts_descendants(vault, tmp_path, monkeypatch):
    from relayvault.maintenance import backup_vault

    task = tmp_path / "handover.json"
    task.write_text(json.dumps(TASK))
    first = json.loads(cli("commit", "--file", task).stdout)
    older = tmp_path / "older"
    backup_vault(vault, older)
    second = json.loads(cli("commit", "--file", task).stdout)
    vault.commit_checkpoint(**TASK)
    verify = ["verify-vault", "--workspace", "test-workspace", "--contains", second["commit_hash"]]
    assert cli(*verify).returncode == 0
    assert cli(*verify, "--branch", "other").returncode == 1
    monkeypatch.setenv("RELAYVAULT_HOME", str(older))
    assert cli("verify-vault").returncode == 0
    assert cli(*verify).returncode == 1
    assert cli(*verify[:-1], first["commit_hash"]).returncode == 0


def test_template_guard_rejects_repositioned_valid_tokens(vault, tmp_path):
    import hashlib

    source = "A=ops@example.org\nB=qa@example.org\n"
    approved = vault.redact_text("test-workspace", source)[0].encode()
    file = tmp_path / "config"
    file.write_bytes(approved)
    flags = [
        "rehydrate-file",
        "--file",
        file,
        "--workspace",
        "test-workspace",
        "--expect-sha256",
        hashlib.sha256(approved).hexdigest(),
    ]
    assert cli(*flags).stdout == source.encode()
    changed = approved.replace(b"A=", b"C=")
    file.write_bytes(changed)
    output = tmp_path / "restored"
    result = cli(*flags, "--output", output)
    assert result.returncode == 1 and not result.stdout and file.read_bytes() == changed
    assert "trusted input" in result.stderr.decode() and not output.exists()


def test_mcp_strict_errors_do_not_echo_secret(tmp_path):
    import asyncio

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    secret = "synthetic-error-value"

    async def exercise():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "relayvault.mcp_server"],
            env={"RELAYVAULT_HOME": str(tmp_path / "mcp")},
        )
        with (tmp_path / "stderr").open("w") as log:
            async with stdio_client(params, errlog=log) as streams, ClientSession(*streams) as session:
                await session.initialize()
                for bad in ({"typo": secret}, {"objective": {"wrong": secret}}, {"context": {secret: []}}):
                    result = await session.call_tool("relayvault_commit_checkpoint", TASK | bad)
                    assert result.isError and secret not in str(result)
                data = TASK | {"expected_head": "absent", "context": {"checks": ["PASS"]}}
                assert not (await session.call_tool("relayvault_commit_checkpoint", data)).isError
                conflict = await session.call_tool("relayvault_commit_checkpoint", data)
                assert conflict.isError and "Branch changed" in str(conflict)
        assert secret not in (tmp_path / "stderr").read_text()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "grants", ['{"one":"readwrite"}', '{"one":["write"],"one":["read"]}', '{"*":["read"]}']
)
def test_ambiguous_permissions_fail_closed(grants, monkeypatch):
    from relayvault.access import configured_clients, environment_grants

    monkeypatch.setenv("RELAYVAULT_WORKSPACES", grants)
    monkeypatch.setenv("RELAYVAULT_API_KEY", "synthetic")
    for action in (environment_grants, configured_clients):
        with pytest.raises(ValueError):
            action()


@pytest.mark.parametrize("damage", ["blob", "metadata", "schema"])
def test_verify_rejects_live_storage_changes(vault, damage):
    vault.commit_checkpoint(**TASK)
    with vault._connect() as conn:
        conn.execute(
            {
                "blob": "UPDATE checkpoints SET objective=x'00'",
                "metadata": "DELETE FROM vault_meta",
                "schema": "CREATE TABLE unrelated(n INTEGER)",
            }[damage]
        )
    with pytest.raises(IntegrityError):
        vault.verify_all()


@pytest.mark.parametrize(
    "text", ["<rv_vault:EMAIL:1234567890>", "RV_VAULT:EMAIL:1234567890>", "<RV_VAULT EMAIL>"]
)
def test_damaged_reserved_marker_fails_before_output(vault, text):
    with pytest.raises(ValueError):
        vault.redact_text("test-workspace", text)
    with pytest.raises(ValueError):
        vault.rehydrate_text("test-workspace", text)


def test_verification_authenticates_reused_record_once_per_snapshot(vault, monkeypatch):
    for _ in range(10):
        vault.commit_checkpoint(**(TASK | {"objective": "test@example.org"}))
    calls = 0
    decrypt = vault._decrypt_record

    def counted(row):
        nonlocal calls
        calls += 1
        return decrypt(row)

    monkeypatch.setattr(vault, "_decrypt_record", counted)
    vault.verify_all()
    assert calls == 1
