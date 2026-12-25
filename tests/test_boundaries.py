"""Rejections must happen before any writes or reflection of private inputs."""

import asyncio
import json
import os
import subprocess
import sys
import threading

import httpx
import pytest

TASK = dict(
    workspace_id="test-workspace",
    source_model="tester",
    objective="task",
    locked_decisions=[],
    failed_approaches=[],
    artifacts={},
    next_steps=[],
    expected_head="absent",
)
BAD = b'{"expected_\\u0068ead":"never-echo",' + json.dumps(TASK).encode()[1:]
DEEP = b"[" * 65 + b'"never-echo"' + b"]" * 65


def test_json_framing_budget_skips_quoted_delimiters():
    from relayvault.strict_json import loads

    text = '["\\{},]' * 11000
    valid = "[" * 64 + json.dumps(text) + "]" * 64
    assert loads(valid)
    for rejected in (DEEP, "[" + "0," * 65536 + "0]"):
        with pytest.raises(ValueError) as error:
            loads(rejected)
        assert "never-echo" not in str(error.value)


@pytest.mark.asyncio
async def test_unique_request(vault, monkeypatch, tmp_path):
    from relayvault import rest_api

    monkeypatch.setattr(rest_api, "engine", vault)
    monkeypatch.setenv("RELAYVAULT_API_KEY", "synthetic")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=rest_api.app),
        base_url="http://test",
        headers={"Authorization": "Bearer synthetic", "Content-Type": "application/json"},
    ) as c:
        for body in (
            BAD,
            DEEP,
            BAD.replace(b"expected_\\u0068ead", b"objective"),
            json.dumps(TASK).replace("{}", '{"a":"never-echo","a":"x"}').encode(),
            BAD.decode().encode("utf-16"),
        ):
            r = await c.post("/v1/checkpoints/commit", content=body)
            assert r.status_code == 422 and "never-echo" not in r.text
    f = tmp_path / "task.json"
    f.write_bytes(BAD)
    run = subprocess.run(
        [sys.executable, "-m", "relayvault.cli", "commit", "--file", str(f)], capture_output=True, timeout=10
    )
    assert run.returncode and b"never-echo" not in run.stdout + run.stderr
    assert not vault.list_checkpoints("test-workspace")


@pytest.mark.parametrize("invalid", [BAD, DEEP])
def test_raw_stdio_rejection(vault, invalid):
    invoke = (
        b'{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"relayvault_commit_checkpoint","arguments":'
        + invalid
        + b"}}\n"
    )
    result = subprocess.run(
        [sys.executable, "-m", "relayvault.mcp_server"],
        input=invoke,
        capture_output=True,
        timeout=12,
        env={"RELAYVAULT_HOME": os.environ["RELAYVAULT_HOME"]},
    )
    assert b"never-echo" not in result.stderr + result.stdout
    assert json.loads(result.stdout)["error"]["code"] == -32700
    assert not vault.list_checkpoints("test-workspace")


@pytest.mark.asyncio
async def test_cancel_active_writer_reconcile(vault, monkeypatch):
    from relayvault import mcp_server

    monkeypatch.setattr(mcp_server, "engine", vault)
    entered, release, done = (threading.Event() for _ in range(3))
    write = vault.commit_checkpoint

    def pause(**kw):
        entered.set()
        try:
            assert release.wait(5)
            return write(**kw)
        finally:
            done.set()

    monkeypatch.setattr(vault, "commit_checkpoint", pause)
    task = asyncio.create_task(mcp_server.relayvault_commit_checkpoint(**TASK))
    try:
        assert await asyncio.to_thread(entered.wait, 3)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        release.set()
    assert await asyncio.to_thread(done.wait, 4)
    state = vault.checkout_handoff("test-workspace", compact=True)
    assert state["objective"] == "task" and state["lineage_depth"] == 1
    from relayvault.engine import HeadConflict

    with pytest.raises(HeadConflict):
        write(**TASK)
    assert len(vault.list_checkpoints("test-workspace")) == 1


@pytest.mark.asyncio
async def test_http_mcp_refuses_duplicate_before_dispatch(vault, monkeypatch):
    from relayvault import mcp_server

    monkeypatch.setattr(mcp_server, "engine", vault)
    monkeypatch.setenv("RELAYVAULT_API_KEY", "synthetic")
    for app, path in [
        (mcp_server.mcp.sse_app(), "/messages/"),
        (mcp_server.mcp.streamable_http_app(), "/mcp"),
    ]:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://localhost",
            headers={"Authorization": "Bearer synthetic", "Content-Type": "application/json"},
        ) as client:
            response = await client.post(
                path,
                content=b'{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"relayvault_commit_checkpoint","arguments":'
                + BAD
                + b"}}",
            )
            assert response.status_code == 422 and "never-echo" not in response.text
    assert not vault.list_checkpoints("test-workspace")


def test_sqlite_full_leaves_no_partial_checkpoint(vault, monkeypatch):
    import sqlite3
    from contextlib import contextmanager

    connect = vault._connect

    @contextmanager
    def limited():
        with connect() as db:
            pages = db.execute("PRAGMA page_count").fetchone()[0]
            db.execute(f"PRAGMA max_page_count={pages}")
            yield db

    with monkeypatch.context() as patch:
        patch.setattr(vault, "_connect", limited)
        with pytest.raises(sqlite3.OperationalError) as failure:
            vault.commit_checkpoint(
                **(TASK | {"objective": "test@example.org", "artifacts": {"notes": "ok " * 50000}})
            )
        assert failure.value.sqlite_errorcode == sqlite3.SQLITE_FULL
    with connect() as db:
        assert db.execute("SELECT COUNT(*) FROM secret_vault").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM branch_heads").fetchone()[0] == 0
    assert not vault.list_checkpoints("test-workspace")
    vault.commit_checkpoint(**TASK)
    vault.verify_all()


def test_unapproved_ancestor_only_exposes_revision(vault):
    vault.policy = "review"
    first = vault.commit_checkpoint(**(TASK | {"source_model": "private-producer"}))["commit_hash"]
    second = vault.commit_checkpoint(**(TASK | {"expected_head": first}))["commit_hash"]
    vault.approve_checkpoint("test-workspace", second)
    state = vault.checkout_handoff("test-workspace")
    assert state["branch_lineage"][0] == {"commit_hash": first}
    assert "private-producer" not in json.dumps(state)
