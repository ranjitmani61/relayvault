"""Lineage, historical interpretation and snapshot regressions."""

import json
import os
import subprocess
import sys

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from relayvault.contracts import CONTEXT_ARTIFACT
from relayvault.engine import HeadConflict, IntegrityError

W = "test-workspace"
TASK = dict(
    workspace_id=W,
    source_model="producer",
    objective="Verify retry count",
    locked_decisions=[],
    failed_approaches=[],
    artifacts={},
    next_steps=[],
)


def commit(vault, **fields):
    return vault.commit_checkpoint(**(TASK | fields))["commit_hash"]


def test_parent_cannot_redirect_even_unguarded(vault):
    a = commit(vault)
    b = commit(vault, expected_head=a, parent_hash=a)
    for guard in (None, b):
        with pytest.raises(HeadConflict):
            commit(vault, parent_hash=a, expected_head=guard, objective="contact@example.org")
    with vault._connect() as conn:
        assert not conn.execute("SELECT 1 FROM secret_vault").fetchone()
    assert vault.checkout_handoff(W)["commit_hash"] == b
    c = commit(vault, branch="retry", parent_hash=a, expected_head="absent")
    vault.verify_all(workspace_id=W, branch="retry", contains=a)
    with pytest.raises(IntegrityError):
        vault.verify_all(workspace_id=W, branch="retry", contains=b)
    assert vault.checkout_handoff(W, branch="retry")["commit_hash"] == c


@pytest.mark.asyncio
async def test_real_clients_refuse_historical_parent(vault, tmp_path, monkeypatch):
    from relayvault import rest_api

    a, b = commit(vault), commit(vault)
    request = TASK | {"parent_hash": a, "expected_head": b}
    fork = request | {"expected_head": "absent", "branch": "cli"}
    path = tmp_path / "input.json"

    def cli(data):
        path.write_text(json.dumps(data))
        return subprocess.run(
            [sys.executable, "-m", "relayvault.cli", "commit", "--file", path],
            capture_output=True,
            timeout=30,
        )

    assert cli(request).returncode == 1
    assert json.loads(cli(fork).stdout)["parent_hash"] == a
    monkeypatch.setattr(rest_api, "engine", vault)
    monkeypatch.setenv("RELAYVAULT_API_KEY", "local")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=rest_api.app),
        base_url="http://test",
        headers={"Authorization": "Bearer local"},
    ) as client:
        endpoint = "/v1/checkpoints/commit"
        response = await client.post(endpoint, json=request)
        assert response.status_code == 409 and response.json()["code"] == "head_conflict"
        assert (await client.post(endpoint, json=fork | {"branch": "rest"})).json()["parent_hash"] == a

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "relayvault.mcp_server"],
        env={"RELAYVAULT_HOME": os.environ["RELAYVAULT_HOME"]},
    )
    async with stdio_client(params) as streams, ClientSession(*streams) as session:
        await session.initialize()
        tool = "relayvault_commit_checkpoint"
        assert (await session.call_tool(tool, request)).isError
        result = await session.call_tool(tool, fork | {"branch": "mcp"})
        assert not result.isError and json.loads(result.content[0].text)["parent_hash"] == a
    assert [row["commit_hash"] for row in vault.list_checkpoints(W, "main")] == [b, a]


def test_missing_ancestor_reference_blocks_even_limited_history(vault):
    commit(vault, context={"evidence": ["contact@example.org"]})
    head = commit(vault)
    with vault._connect() as conn:
        conn.execute("DELETE FROM secret_vault")
    for action in (
        lambda: vault.checkout_handoff(W),
        lambda: vault.checkout_handoff(W, commit_hash=head, compact=True),
        lambda: vault.list_checkpoints(W, limit=1),
        lambda: vault.approve_checkpoint(W, head),
        lambda: commit(vault, expected_head=head),
        vault.verify_all,
    ):
        with pytest.raises(IntegrityError, match="Referenced secret"):
            action()


@pytest.mark.parametrize("target", ["vault_meta", "master.key", "vault-config.json"])
def test_open_engine_refuses_changed_key_material(vault, target):
    head = commit(vault, objective="contact@example.org")
    token = vault.checkout_handoff(W)["objective"]
    if target == "vault_meta":
        with vault._connect() as conn:
            conn.execute("UPDATE vault_meta SET value='changed'")
    else:
        (vault.home / target).write_bytes(b"X" * 32)
    for action in (
        lambda: vault.checkout_handoff(W, commit_hash=head),
        lambda: vault.checkout_handoff(W),
        lambda: vault.list_checkpoints(W),
        lambda: vault.approve_checkpoint(W, head),
        lambda: vault.rehydrate_text(W, token),
        lambda: commit(vault),
        vault.verify_all,
    ):
        with pytest.raises(IntegrityError):
            action()


@pytest.mark.parametrize("table", ["branch_heads", "checkpoints"])
def test_history_checks_branch_head(vault, table):
    commit(vault)
    with vault._connect() as conn:
        conn.execute(f"DELETE FROM {table}")
    with pytest.raises(IntegrityError):
        vault.list_checkpoints(W)
    with pytest.raises(IntegrityError):
        vault.list_checkpoints(W, "main")


def test_same_named_artifact_and_context(vault):
    notes = {"checks": ["run tests"]}
    legacy = {CONTEXT_ARTIFACT: json.dumps({"format": "relayvault.context/1", "notes": notes})}
    commit(vault, artifacts=legacy)
    result = vault.checkout_handoff(W)
    assert "context" not in result and result["artifacts"] == legacy
    with pytest.raises(ValueError):
        commit(vault, artifacts=legacy, context=notes)
    commit(vault, context=notes)
    result = vault.checkout_handoff(W)
    assert result["context"] == notes and not result["artifacts"]
