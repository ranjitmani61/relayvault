"""Offline acceptance demo. Three scripted roles, no provider access or model-generated execution."""

import asyncio
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from relayvault.redaction import TOKEN_RE

WORKSPACE = "retry-demo"
PYTHON = [sys.executable, "-B"]
WORKER = """def fetch(read):
    try:
        return read()
    except Exception:
        return read()
"""
TESTS = """import unittest
from unittest.mock import Mock
from worker import fetch

class FetchTests(unittest.TestCase):
    def test_timeout(self):
        self.assertEqual(fetch(Mock(side_effect=[TimeoutError(), 42])), 42)

    def test_bad_request(self):
        read = Mock(side_effect=ValueError())
        self.assertRaises(ValueError, fetch, read)
        self.assertEqual(read.call_count, 1)

    def test_exhaustion(self):
        read = Mock(side_effect=TimeoutError())
        self.assertRaises(TimeoutError, fetch, read)
        self.assertEqual(read.call_count, 2)
"""
DECISION = "Retry a timeout once. Invalid input cannot improve on retry."
CHECK = "python -B -m unittest -v test_worker"


def cli(*args):
    return subprocess.run(
        [*PYTHON, "-I", "-m", "relayvault.cli", *args], check=True, stdout=subprocess.PIPE, timeout=20
    ).stdout


def run_tests(project, *, repaired):
    run = subprocess.run(
        [*PYTHON, "-m", "unittest", "-v", "test_worker"],
        cwd=project,
        capture_output=True,
        timeout=20,
        env={"HOME": str(project), "PATH": os.defpath},
    )
    assert b"Ran 3 tests" in run.stderr
    if repaired:
        assert run.returncode == 0
    else:
        assert run.returncode == 1 and b"FAIL: test_bad_request" in run.stderr
        assert b"FAILED (failures=1)" in run.stderr


def git(project, *args):
    return subprocess.check_output(
        [
            "git",
            "-c",
            "user.name=Demo",
            "-c",
            "user.email=demo@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            *args,
        ],
        cwd=project,
        text=True,
        timeout=10,
    ).strip()


def snapshot(project, message):
    git(project, "add", "worker.py", "test_worker.py")
    git(project, "commit", "-qm", message)
    assert not git(project, "status", "--porcelain")
    return git(project, "rev-parse", "HEAD")


def approve(commit, masked, revision, checks):
    scope = ["--workspace", WORKSPACE]
    withheld = subprocess.run(
        [*PYTHON, "-I", "-m", "relayvault.cli", "checkout", *scope], capture_output=True, timeout=10
    )
    assert withheld.returncode == 1 and not withheld.stdout and b"review" in withheld.stderr.lower()
    args = [*scope, "--commit", commit]
    pending = json.loads(cli("inspect-checkpoint", *args))
    assert pending["artifacts"] == {"client.env": masked}
    assert pending["context"]["evidence"] == ["git:" + revision]
    assert pending["context"]["checks"] == [checks]
    assert pending["locked_decisions"] == [DECISION]
    assert "synthetic-local-value" not in json.dumps(pending)
    cli("approve-checkpoint", *args, "--reviewed")


async def investigate(masked, revision):
    params = StdioServerParameters(
        command=sys.executable, args=["-B", "-I", "-m", "relayvault.mcp_server"], env=dict(os.environ)
    )
    async with stdio_client(params) as streams, ClientSession(*streams) as session:
        await session.initialize()
        tools = {tool.name: tool.inputSchema for tool in (await session.list_tools()).tools}
        fields = tools["relayvault_commit_checkpoint"]["properties"]
        if not {"context", "expected_head"} <= fields.keys():
            raise RuntimeError("Install the candidate before running this demo")
        result = await session.call_tool(
            "relayvault_commit_checkpoint",
            arguments={
                "workspace_id": WORKSPACE,
                "source_model": "investigator",
                "expected_head": "absent",
                "objective": "Stop retrying invalid requests in worker.py",
                "locked_decisions": [DECISION],
                "failed_approaches": ["Catching Exception retries invalid input."],
                "artifacts": {"client.env": masked},
                "context": {
                    "constraints": ["Keep fetch(read) unchanged."],
                    "evidence": ["git:" + revision],
                    "open_questions": ["Will exhaustion still propagate after the change?"],
                    "checks": [f"{CHECK} failed test_bad_request"],
                },
                "next_steps": ["Narrow the exception handler and rerun tests."],
            },
        )
        assert not result.isError
        return json.loads(result.content[0].text)["commit_hash"]


async def repair(project, first, masked):
    from relayvault.rest_api import app

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
        headers={"Authorization": "Bearer " + os.environ["RELAYVAULT_API_KEY"]},
        trust_env=False,
    ) as client:
        response = await client.post(
            "/v1/checkpoints/checkout",
            json={"workspace_id": WORKSPACE, "target_model": "repairer", "compact": True},
        )
        state = response.raise_for_status().json()
        assert "synthetic-local-value" not in response.text
        assert state["commit_hash"] == first and state["artifacts"]["client.env"] == masked
        assert state["locked_decisions"] == [DECISION] and "UNTRUSTED" in state["notice"]
        assert state["context"]["checks"] == [f"{CHECK} failed test_bad_request"]
        assert state["context"]["evidence"] == ["git:" + git(project, "rev-parse", "HEAD")]
        assert not git(project, "status", "--porcelain")
        print(
            f"Shared    | {len(response.content)} compact bytes, reviewed task and masked client.env. Original stays local."
        )
        # Apply only a fixed, locally defined patch. Never run commands or code from a handoff.
        (project / "worker.py").write_text(WORKER.replace("except Exception:", "except TimeoutError:"))
        run_tests(project, repaired=True)
        revision = snapshot(project, "Narrow retries")
        body = {
            k: state[k]
            for k in ("workspace_id", "objective", "locked_decisions", "artifacts", "failed_approaches")
        }
        body.update(
            source_model="repairer",
            expected_head=state["commit_hash"],
            context=state["context"]
            | {
                "evidence": ["git:" + revision],
                "open_questions": [],
                "completed": ["Narrowed handler in worker.py"],
                "checks": [f"{CHECK} passed 3/3"],
            },
            next_steps=["Verify from a fresh process."],
        )
        response = await client.post("/v1/checkpoints/commit", json=body)
        second = response.raise_for_status().json()["commit_hash"]
        assert (await client.post("/v1/checkpoints/commit", json=body)).status_code == 409
        return second, revision


async def demo(project):
    original = b"API_KEY=synthetic-local-value\r\n"
    if not shutil.which("git"):
        raise SystemExit("Install Git for this demo")
    project.mkdir(mode=0o700)
    git(project, "init", "-q")
    config = project.parent / "client.env"
    config.write_bytes(original)
    scope = ["--workspace", WORKSPACE]
    template = config.with_name("masked")
    cli(
        "dehydrate-file",
        *scope,
        "--file",
        str(config),
        "--reviewed",
        "--output",
        str(template),
        "--expect-sha256",
        hashlib.sha256(original).hexdigest(),
    )
    masked = template.read_bytes().decode()
    approved = hashlib.sha256(masked.encode()).hexdigest()
    assert TOKEN_RE.fullmatch(masked.removeprefix("API_KEY=").strip())
    assert masked.startswith("API_KEY=") and "synthetic-local-value" not in masked
    print("Operator  | CLI masked the fixture before handoff.")
    (project / "worker.py").write_text(WORKER)
    (project / "test_worker.py").write_text(TESTS)
    run_tests(project, repaired=False)
    baseline = snapshot(project, "Reproduce invalid retry")
    first = await investigate(masked, baseline)
    approve(first, masked, baseline, f"{CHECK} failed test_bad_request")
    print("Session 1 | MCP saved the failing test and retry decision. Producer stopped.")
    with patch.dict(os.environ, RELAYVAULT_API_KEY=secrets.token_urlsafe(32)):
        second, revision = await repair(project, first, masked)
    approve(second, masked, revision, f"{CHECK} passed 3/3")
    print("Session 2 | REST resumed, repaired and passed 3/3. Stale resubmission refused.")
    for flag, old in [("--expect-head", first), ("--expect-repo", baseline)]:
        stale = subprocess.run(
            [*PYTHON, "-I", "-m", "relayvault.cli", "checkout", *scope, flag, old],
            capture_output=True,
            timeout=10,
        )
        assert stale.returncode == 1 and not stale.stdout
    state = json.loads(
        cli(
            "checkout",
            *scope,
            "--compact",
            "--expect-head",
            second,
            "--expect-repo",
            git(project, "rev-parse", "HEAD"),
        )
    )
    print(f"Revision  | git {revision} checkpoint {second}. Both stale inputs rejected.")
    assert "synthetic-local-value" not in json.dumps(state)
    assert state["commit_hash"] == second and state["parent_hash"] == first and state["lineage_depth"] == 2
    assert state["context"]["checks"] == [f"{CHECK} passed 3/3"] and state["locked_decisions"] == [DECISION]
    assert state["context"]["constraints"] == ["Keep fetch(read) unchanged."]
    run_tests(project, repaired=True)
    history = json.loads(cli("log", *scope))
    assert [row["commit_hash"] for row in history] == [second, first]
    print(f"Session 3 | CLI verified 3/3 again. History {first[:12]} -> {second[:12]}")
    assert state["artifacts"]["client.env"] == masked
    returned = config.with_name("returned")
    returned.write_bytes(state["artifacts"]["client.env"].encode())
    recovered = config.with_name("recovered")
    cli(
        "rehydrate-file",
        *scope,
        "--file",
        str(returned),
        "--expect-sha256",
        approved,
        "--output",
        str(recovered),
    )
    assert recovered.read_bytes() == original
    cli("verify-vault")
    print("Operator  | Restored the exact bytes locally and verified vault integrity.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable all demo checks")
    with tempfile.TemporaryDirectory(prefix="rv-demo-") as root:
        environment = {
            "HOME": root,
            "PATH": os.defpath,
            "GIT_CONFIG_NOSYSTEM": "1",
            "RELAYVAULT_REDACTION_POLICY": "review",
            "RELAYVAULT_HOME": str(Path(root) / "vault"),
            "RELAYVAULT_WORKSPACES": json.dumps({WORKSPACE: ["read", "write"]}),
        }
        with patch.dict(os.environ, environment, clear=True):
            asyncio.run(demo(Path(root) / "project"))
