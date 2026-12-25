"""Exercise both historical storage formats with disposable homes and no network."""

import argparse
import asyncio
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEGACY_COMMIT = "eefda54fc12d4dfa598ec471b98d749e7d279263"  # v0.1.0
PUBLISHED_SHA256 = "172ed31ace06384361872f3e2b56889f67f7236a411ed0010584eba46c9e847c"
COLLISION = {
    "relayvault-context.v1.json": '{"format": "relayvault.context/1", "notes": {"checks": ["old file"]}}'
}

CREATE = """
import json
import os
import relayvault
from relayvault.engine import RelayVaultEngine

assert relayvault.__version__ == os.environ["FIXTURE_VERSION"]
vault = RelayVaultEngine()
first = vault.commit_checkpoint("fixture", "producer", "contact@example.org", ["unit tests"], [],
                                json.loads(os.environ["COLLISION"]), [])
vault.commit_checkpoint("fixture", "second", "complete", [], [], {}, [], branch="sub",
                        parent_hash=first["commit_hash"])
vault.commit_checkpoint("fixture", "third", "verify", [], [], {}, [])
print(first["commit_hash"])
"""

# Historical readers can verify and relay the exact artifact. They cannot
# author typed notes or enforce a new guard.
DOWNGRADE = """
import asyncio
import httpx
import json
import os
import relayvault
from relayvault.rest_api import app, engine

assert relayvault.__version__ == "0.2.0"
head = engine.checkout_handoff("fixture")
assert head["commit_hash"] == os.environ["HEAD"]
assert json.loads(head["artifacts"]["relayvault-context.v1.json"])["notes"]["checks"] == ["candidate"]
engine.commit_checkpoint("fixture", "older", "forward", [], [], head["artifacts"], [])
engine.verify_all()

async def check():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/v1/checkpoints/commit", headers={"Authorization": "Bearer synthetic"},
            json=dict(workspace_id="fixture", source_model="new", objective="guard", expected_head="absent"))
        assert response.status_code == 422

asyncio.run(check())
print(json.dumps(head["artifacts"]))
"""


async def check_old_server(directory, env):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(
        command=sys.executable, args=["-m", "relayvault.mcp_server"], cwd=directory, env=env
    )
    async with stdio_client(params) as streams, ClientSession(*streams) as session:
        await session.initialize()
        tool = "relayvault_commit_checkpoint"
        schema = next(t.inputSchema for t in (await session.list_tools()).tools if t.name == tool)
        assert "expected_head" not in schema["properties"]
        request = dict(
            workspace_id="fixture",
            branch="mixed",
            source_model="new",
            objective="guard",
            locked_decisions=[],
            failed_approaches=[],
            artifacts={},
            next_steps=[],
            expected_head="absent",
            context={"checks": ["ignored"]},
        )
        for _ in range(2):
            assert not (await session.call_tool(tool, request)).isError


def exercise(directory: Path, version: str, package: Path) -> None:
    from relayvault.engine import RelayVaultEngine, ReviewRequired

    source = directory / "source"
    env = {
        "PATH": os.environ["PATH"],
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONPATH": str(package),
        "RELAYVAULT_HOME": str(source),
        "RELAYVAULT_SALT": "synthetic-custom-salt",
        "FIXTURE_VERSION": version,
        "COLLISION": json.dumps(COLLISION),
    }

    def run(*args):
        return subprocess.check_output(
            [sys.executable, *args], env=env, cwd=directory, text=True, timeout=30
        ).strip()

    original = run("-c", CREATE)
    if sys.flags.isolated:
        del env["PYTHONPATH"]
    else:
        env["PYTHONPATH"] = str(ROOT)
    target = directory / "target"

    def cli(*args):
        if sys.flags.isolated:
            return run("-I", "-B", "-m", "relayvault.cli", *args)
        return run("-m", "relayvault.cli", *args)

    if version == "0.1.0":
        cli("migrate-vault", "--destination", target)
    else:
        cli("restore", "--source", source, "--destination", target)
    del env["RELAYVAULT_SALT"]
    env["RELAYVAULT_HOME"] = str(target)
    backup, rotated, restored = (directory / name for name in ("backup", "rotated", "restored"))
    cli("backup", "--destination", backup)
    cli("rotate-key", "--destination", rotated)
    cli("restore", "--source", backup, "--destination", restored)
    for home in (target, rotated, restored):
        env["RELAYVAULT_HOME"] = str(home)
        cli("verify-vault")
        vault = RelayVaultEngine(home=home)
        first = original
        if version == "0.1.0":
            mapping = json.loads((home / "migration-map.json").read_text())
            assert len(mapping) == 3
            first = mapping[original]
            for commit in mapping.values():
                try:
                    vault.checkout_handoff("fixture", commit_hash=commit)
                except ReviewRequired:
                    cli("approve-checkpoint", "--workspace", "fixture", "--commit", commit, "--reviewed")
                else:
                    raise AssertionError("Expected local review gate for migrated data")
        for branch in ("main", "sub"):
            assert vault.checkout_handoff("fixture", branch=branch)["parent_hash"] == first
        historical = vault.checkout_handoff("fixture", commit_hash=first)
        assert historical["artifacts"] == COLLISION and "context" not in historical
        token = historical["objective"]
        assert vault.rehydrate_text("fixture", token) == ("contact@example.org", 1)
        vault.verify_all()
    print(
        f"{version} passed upgrade, backup, rotation, restore, verification, lineage, collision and recovery"
    )
    if version == "0.2.0":
        head = vault.commit_checkpoint(
            "fixture", "candidate", "carry", [], [], {}, [], context={"checks": ["candidate"]}
        )
        env.update(
            PYTHONPATH=str(package),
            HEAD=head["commit_hash"],
            RELAYVAULT_API_KEY="synthetic",
            RELAYVAULT_WORKSPACES=json.dumps({"fixture": ["read", "write"]}),
        )
        copied = json.loads(run("-c", DOWNGRADE))
        latest = vault.checkout_handoff("fixture")
        assert latest["artifacts"] == copied and "context" not in latest
        assert latest["parent_hash"] == head["commit_hash"]
        asyncio.run(check_old_server(directory, env))
        assert len(vault.list_checkpoints("fixture", "mixed")) == 2
        assert "context" not in vault.checkout_handoff("fixture", "mixed")
        vault.verify_all()
        print(
            "0.2.0 carried the candidate artifact intact. REST rejected the guard. MCP silently ignored it."
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path, help="Published RelayVault 0.2.0 wheel")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run without Python optimization to keep acceptance assertions enabled")
    if hashlib.sha256(args.wheel.read_bytes()).hexdigest() != PUBLISHED_SHA256:
        parser.error("Expected the published PyPI 0.2.0 wheel digest")
    if sys.flags.isolated:
        import relayvault

        if ROOT / "relayvault" == Path(relayvault.__file__).resolve().parent:
            parser.error("Use python -I with a clean, non-editable installation")
        print(f"Installed candidate {relayvault.__version__} from {relayvault.__file__}")
    else:
        sys.path.insert(0, str(ROOT))
    # Do not let personal detector paths, salts or vault settings affect the checks.
    for name in tuple(os.environ):
        if name.startswith("RELAYVAULT_"):
            del os.environ[name]
    with tempfile.TemporaryDirectory() as work:
        legacy = Path(work) / "legacy"
        (legacy / "relayvault").mkdir(parents=True)
        for file in ("__init__.py", "engine.py", "crypto.py"):
            content = subprocess.check_output(
                ["git", "show", f"{LEGACY_COMMIT}:relayvault/{file}"], cwd=ROOT, timeout=15
            )
            (legacy / "relayvault" / file).write_bytes(content)
        for version, path in (("0.1.0", legacy), ("0.2.0", args.wheel.resolve())):
            directory = Path(work) / version
            directory.mkdir()
            exercise(directory, version, path)


if __name__ == "__main__":
    main()
