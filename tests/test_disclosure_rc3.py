"""Disclosure is scored on the wire, separately from recovery. All data is synthetic."""

import asyncio
import hashlib
import json
import os
import socket
import subprocess
import sys
from contextlib import asynccontextmanager

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import McpError

from relayvault.engine import RelayVaultEngine, ReviewRequired
from relayvault.redaction import TOKEN_RE

PYTHON = [sys.executable, *(["-I"] if sys.flags.isolated else [])]
SCOPE = {"workspace_id": "test-workspace"}
TASK = dict(
    **SCOPE,
    source_model="sender",
    objective="Track configuration",
    locked_decisions=[],
    failed_approaches=[],
    artifacts={},
    next_steps=[],
    expected_head="absent",
)
CLI_SCOPE = ["--workspace", SCOPE["workspace_id"]]
COMMIT = "/v1/checkpoints/commit"
CHECKOUT = "/v1/checkpoints/checkout"
RECOVER = "/v1/vault/rehydrate"


def environment(tmp_path):
    return {
        "HOME": str(tmp_path),
        "PATH": os.defpath,
        "RELAYVAULT_HOME": str(tmp_path / "home"),
        "RELAYVAULT_REDACTION_POLICY": "review",
        "RELAYVAULT_WORKSPACES": '{"test-workspace":["read","write"]}',
    }


def cli(tmp_path, *args, refused=False):
    result = subprocess.run(
        [*PYTHON, "-m", "relayvault.cli", *args],
        env=environment(tmp_path),
        capture_output=True,
        timeout=20,
    )
    assert result.returncode == int(refused), result.stderr
    if refused:
        assert not result.stdout
        assert b"Traceback" not in result.stderr
        return result.stderr
    return result.stdout


@asynccontextmanager
async def transports(tmp_path):
    """Use a real loopback service, independent MCP stdio server and shared disposable vault."""
    env = environment(tmp_path)
    params = StdioServerParameters(
        command=PYTHON[0], args=[*PYTHON[1:], "-m", "relayvault.mcp_server"], env=env
    )
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with (tmp_path / "diagnostics").open("w") as log:
        process = subprocess.Popen(
            [*PYTHON, "-m", "relayvault.cli", "serve-api", "--port", str(port)],
            env=env | {"RELAYVAULT_API_KEY": "synthetic", "RELAYVAULT_REHYDRATE_KEY": "operator-only"},
            stdout=log,
            stderr=log,
        )
        try:
            async with httpx.AsyncClient(
                base_url=f"http://127.0.0.1:{port}",
                headers={"Authorization": "Bearer synthetic"},
                timeout=10,
                trust_env=False,
            ) as client:
                for _ in range(150):
                    assert process.poll() is None
                    try:
                        (await client.get("/health")).raise_for_status()
                        break
                    except httpx.ConnectError:
                        await asyncio.sleep(0.1)
                else:
                    pytest.fail("REST startup timed out")
                async with stdio_client(params, errlog=log) as streams, ClientSession(*streams) as session:
                    await session.initialize()
                    yield client, session
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


@pytest.mark.asyncio
async def test_local_preprocessing_then_reviewed_scoped_wire_export(tmp_path):
    original = (
        "password: saffron\r\n  hawthorn\r\nport: 42\r\n"
        'PASSWORD="crimson" + "orchard"\r\n'
        "كلمة المرور: زعفران\r\n"
    ).encode()
    forbidden = ["saffron", "hawthorn", "crimson", "orchard", "زعفران"]

    def check_wire(data):
        assert all(secret not in data for secret in forbidden)

    source = tmp_path / "original"
    source.write_bytes(original)
    args = [*CLI_SCOPE, "--file", source]
    preview = json.loads(cli(tmp_path, "preview-file", *args))
    check_wire(preview["preview"])
    assert "prose" in preview["notice"]
    check_wire(cli(tmp_path, "dehydrate-file", *args, refused=True).decode())
    masked = cli(
        tmp_path,
        "dehydrate-file",
        *args,
        "--reviewed",
        "--expect-sha256",
        hashlib.sha256(original).hexdigest(),
    ).decode()
    check_wire(masked)
    assert "port: 42\r\n" in masked and TOKEN_RE.search(masked)
    # First client sees only the approved masked file. Check its actual input.
    request = TASK | {"artifacts": {"fixture": masked}}
    check_wire(json.dumps(request, ensure_ascii=False))
    async with transports(tmp_path) as (client, session):
        write = await session.call_tool("relayvault_commit_checkpoint", request)
        assert not write.isError
        receipt = json.loads(write.content[0].text)
        assert receipt["review_required"] and receipt["redactions_applied"] == 0
        assert (await client.post(COMMIT, json=request)).status_code == 409
        withheld = await client.post(CHECKOUT, json=SCOPE)
        assert withheld.status_code == 400 and "fixture" not in withheld.text
        assert (await session.call_tool("relayvault_checkout_handoff", SCOPE)).isError
        assert (await session.call_tool("relayvault_list_history", SCOPE)).isError
        approval = [*CLI_SCOPE, "--commit", receipt["commit_hash"]]
        inspected = json.loads(cli(tmp_path, "inspect-checkpoint", *approval))
        assert inspected["artifacts"] == request["artifacts"]
        cli(tmp_path, "approve-checkpoint", *approval, "--reviewed")
        wrong = {"workspace_id": "other"}
        assert (await client.post(CHECKOUT, json=wrong)).status_code == 403
        assert (await session.call_tool("relayvault_checkout_handoff", wrong)).isError
        response = await client.post(CHECKOUT, json=SCOPE | {"compact": True})
        rest = response.raise_for_status().json()
        read = await session.call_tool("relayvault_checkout_handoff", SCOPE)
        assert not read.isError
        for state in (rest, json.loads(read.content[0].text)):
            check_wire(json.dumps(state, ensure_ascii=False))
            assert state["commit_hash"] == receipt["commit_hash"]
            assert state["reviewed"] and state["artifacts"] == request["artifacts"]
        recovery = SCOPE | {"text_with_vault_tokens": rest["artifacts"]["fixture"]}
        assert (await session.call_tool("relayvault_rehydrate_output", recovery)).isError
        assert (await client.post(RECOVER, json=recovery)).status_code == 403
        headers = {"X-RelayVault-Local-Intent": "rehydrate", "X-RelayVault-Rehydrate-Key": "operator-only"}
        recovered = await client.post(RECOVER, json=recovery, headers=headers)
        assert recovered.raise_for_status().json()["rehydrated_text"].encode() == original
    check_wire((tmp_path / "diagnostics").read_text())


@pytest.mark.asyncio
async def test_ambiguous_embedded_config_rejected_without_state_or_echo(vault, tmp_path):
    ambiguous = r'{"password":"never-echo-a","pass\u0077ord":"never-echo-b"}'
    request = TASK | {"objective": "first@example.org", "artifacts": {"fixture": ambiguous}}
    source = tmp_path / "request.json"
    source.write_text(json.dumps(request))
    errors = [cli(tmp_path, "commit", "--file", source, refused=True).decode()]
    async with transports(tmp_path) as (client, session):
        response = await client.post(COMMIT, json=request)
        assert response.status_code == 400
        attempt = await session.call_tool("relayvault_commit_checkpoint", request)
        assert attempt.isError
        errors.extend([response.text, str(attempt)])
    errors.append((tmp_path / "diagnostics").read_text())
    assert all("never-echo" not in data and "first@example.org" not in data for data in errors)
    with vault._connect() as conn:
        for table in ("secret_vault", "branch_heads", "checkpoints"):
            assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0


@pytest.mark.asyncio
async def test_previously_approved_partial_record_is_local_only(vault, tmp_path, monkeypatch):
    # Recreate an authenticated v2 record from a detector which only saw the first line.
    first, _ = vault.redact_text("test-workspace", "password: saffron")
    historical = first + "\n  hawthorn"
    with monkeypatch.context() as old:
        old.setattr(vault.detector, "scan", lambda _: [])
        receipt = vault.commit_checkpoint(**(TASK | {"objective": historical}))["commit_hash"]
        vault.approve_checkpoint("test-workspace", receipt)
    args = [*CLI_SCOPE, "--commit", receipt]
    state = json.loads(cli(tmp_path, "inspect-checkpoint", *args))
    assert state["reviewed"] and state["objective"] == historical
    assert "hawthorn" not in cli(tmp_path, "checkout", *args, refused=True).decode()
    assert "hawthorn" not in cli(tmp_path, "approve-checkpoint", *args, "--reviewed", refused=True).decode()
    async with transports(tmp_path) as (client, session):
        for result in (
            await client.post(CHECKOUT, json=SCOPE | {"compact": True}),
            await client.get("/v1/checkpoints/test-workspace"),
        ):
            assert result.status_code == 400 and "hawthorn" not in result.text
        for tool in ("relayvault_checkout_handoff", "relayvault_list_history"):
            denied = await session.call_tool(tool, SCOPE)
            assert denied.isError and "hawthorn" not in str(denied)
        with pytest.raises(McpError) as failure:
            await session.read_resource("rv://test-workspace/main/head")
        assert "hawthorn" not in str(failure.value)
    assert "hawthorn" not in (tmp_path / "diagnostics").read_text()
    vault.verify_all(workspace_id="test-workspace", contains=receipt)
    assert vault.rehydrate_text("test-workspace", historical)[0] == "password: saffron\n  hawthorn"


def test_review_reader_withholds_legacy_auto_prose(vault, monkeypatch):
    prose = "The phrase for the drill is stone fence."
    receipt = vault.commit_checkpoint(**(TASK | {"objective": prose}))
    assert not receipt["review_required"]
    monkeypatch.setenv("RELAYVAULT_REDACTION_POLICY", "review")
    reader = RelayVaultEngine()
    for operation in (reader.checkout_handoff, reader.list_checkpoints):
        with pytest.raises(ReviewRequired):
            operation("test-workspace")
    assert reader.checkout_handoff("test-workspace", _local_review=True)["objective"] == prose
    # Deliberately omit unsupported text in the replacement.
    clean = reader.commit_checkpoint(**(TASK | {"expected_head": receipt["commit_hash"]}))
    reader.approve_checkpoint("test-workspace", clean["commit_hash"])
    assert "stone fence" not in json.dumps(reader.checkout_handoff("test-workspace"))
