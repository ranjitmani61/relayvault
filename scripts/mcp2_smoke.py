"""Optional independent client test. Run in an isolated mcp==2.4.1 client environment."""

import asyncio
import json
import sys
import tempfile
from pathlib import Path

from mcp import Client, StdioServerParameters


async def exercise(binary):
    with tempfile.TemporaryDirectory() as home:
        params = StdioServerParameters(command=str(Path(binary).absolute()), env={"RELAYVAULT_HOME": home})
        async with Client(params, read_timeout_seconds=15) as session:
            assert len((await session.list_tools()).tools) == 3
            task = dict(
                workspace_id="sample",
                source_model="sdk",
                objective="ops@example.org",
                artifacts={},
                next_steps=[],
                locked_decisions=[],
                failed_approaches=[],
                expected_head="absent",
            )
            commit = await session.call_tool("relayvault_commit_checkpoint", task)
            receipt = json.loads(commit.content[0].text)
            assert receipt["redactions_applied"] == 1
            state = await session.call_tool(
                "relayvault_checkout_handoff", {"workspace_id": "sample", "compact": True}
            )
            assert json.loads(state.content[0].text)["commit_hash"] == receipt["commit_hash"]
            assert "ops@example.org" not in str(state)
            print("SDK 2 client auto mode: stdio discovery, commit and checkout passed")


if __name__ == "__main__":
    asyncio.run(exercise(sys.argv[1]))
