"""Deterministic synthetic handoff; opt-in live provider function-call contract.

Default: actual MCP stdio producer -> actual REST consumer -> local restoration.
Live: additionally sends tool schemas to a selected provider, dispatches its
checkout call, returns the tool result and checks every expected token.
"""

import asyncio
import json
import os
import re
import secrets
import sys
import tempfile

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from relayvault.providers import run_contract
from relayvault.redaction import TOKEN_RE


async def main(live=None):
    from relayvault.rest_api import app, engine, get_universal_tool_schemas

    workspace = "demo-workspace"
    api_key = secrets.token_urlsafe(32)
    rehydrate_key = secrets.token_urlsafe(32)
    os.environ["RELAYVAULT_API_KEY"] = api_key
    os.environ["RELAYVAULT_REHYDRATE_KEY"] = rehydrate_key
    os.environ["RELAYVAULT_WORKSPACES"] = json.dumps({workspace: ["read"]})
    os.environ.pop("RELAYVAULT_AUTH_FILE", None)
    samples = [
        "sk_" + "live_" + "9876543210abcdefghij123456",
        "sk-proj-99887766554433221100aabbccddeeff",
        "demo@example.org",
        "10.42.19.88",
    ]
    original = (
        "\n".join(
            f"{name} = '{value}'"
            for name, value in zip(["STRIPE_API_KEY", "OPENAI_API_KEY", "CONTACT", "HOST"], samples)
        )
        + "\n"
    )
    # Local operator boundary. Verify every byte of this known synthetic template
    # before either client sees it. A token count alone cannot catch a partial match.
    masked, count = engine.redact_text(workspace, original)
    expected = set(TOKEN_RE.findall(masked))
    if (
        count != 4
        or len(expected) != 4
        or TOKEN_RE.sub("MASK", masked)
        != "".join(f"{key} = 'MASK'\n" for key in ("STRIPE_API_KEY", "OPENAI_API_KEY", "CONTACT", "HOST"))
        or engine.rehydrate_text(workspace, masked)[0] != original
    ):
        raise RuntimeError("Local disclosure review failed")
    params = StdioServerParameters(
        command=sys.executable,
        args=[*(["-I"] if sys.flags.isolated else []), "-m", "relayvault.mcp_server"],
        env={
            "RELAYVAULT_HOME": os.environ["RELAYVAULT_HOME"],
            "RELAYVAULT_WORKSPACES": json.dumps({workspace: ["write"]}),
            "RELAYVAULT_REDACTION_POLICY": "review",
        },
    )
    task = {
        "workspace_id": workspace,
        "source_model": "synthetic-model-a",
        "objective": "Implement retries",
        "locked_decisions": [],
        "failed_approaches": [],
        "artifacts": {"config.py": masked},
        "next_steps": [],
    }
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            names = {tool.name for tool in (await session.list_tools()).tools}
            assert names == {
                "relayvault_commit_checkpoint",
                "relayvault_checkout_handoff",
                "relayvault_list_history",
            }
            result = await session.call_tool(
                "relayvault_commit_checkpoint",
                arguments={**task, "expected_head": "absent"},
            )
            assert not result.isError
            commit = json.loads(result.content[0].text)
            assert commit["redactions_applied"] == 0 and commit["review_required"]
    reviewed = engine.checkout_handoff(workspace, compact=True, _local_review=True)
    if reviewed["commit_hash"] != commit["commit_hash"] or any(
        reviewed[name] != value for name, value in task.items()
    ):
        raise RuntimeError("Checkpoint does not match the reviewed synthetic task")
    engine.approve_checkpoint(workspace, commit["commit_hash"])
    print("[VERIFIED] MCP stdio producer committed only pre-reviewed synthetic placeholders.")
    headers = {"Authorization": f"Bearer {api_key}"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as local:

        async def dispatch(arguments):
            response = await local.post(
                "/v1/checkpoints/checkout", headers=headers, json={**arguments, "compact": True}
            )
            response.raise_for_status()
            state = response.json()
            if state != {**reviewed, "reviewed": True, "target_model": arguments.get("target_model")} or any(
                v in response.text for v in samples
            ):
                raise RuntimeError("Unexpected disclosure or moved head")
            return state

        handoff = await dispatch({"workspace_id": workspace, "target_model": "synthetic-model-b"})
        assert all(value not in json.dumps(handoff) for value in samples)
        output = handoff["artifacts"]["config.py"]
        assert len(expected) == 4
        print("[VERIFIED] REST consumer received tokens; none of the 4 synthetic values leaked.")
        if live:
            response_models = []
            output = await run_contract(
                *live,
                workspace,
                get_universal_tool_schemas(),
                dispatch,
                expected,
                response_models=response_models,
            )
            for name in response_models:
                if isinstance(name, str) and re.fullmatch(
                    r"(?:gpt-|claude-|deepseek-)[A-Za-z0-9._-]{1,64}", name
                ):
                    print("Provider response model", name)
        else:
            print("[LOCAL ONLY] No external model called; provider contract was not exercised.")
        response = await local.post(
            "/v1/vault/rehydrate",
            headers={
                **headers,
                "X-RelayVault-Local-Intent": "rehydrate",
                "X-RelayVault-Rehydrate-Key": rehydrate_key,
            },
            json={"workspace_id": workspace, "text_with_vault_tokens": output},
        )
        if response.is_error:
            raise RuntimeError(f"Rehydrate failed ({response.status_code})")
        restored = response.json()
        assert restored["tokens_rehydrated"] == 4
        assert all(value in restored["rehydrated_text"] for value in samples)
        if restored["rehydrated_text"] != original:
            raise RuntimeError("Recovery mismatch")
        engine.verify_all()
        if live:
            print("[VERIFIED] Live provider issued a checkout call and preserved the exact artifact.")
        print(
            "[VERIFIED] Separate-key local rehydration restored all 4 synthetic values; vault integrity passed."
        )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="relayvault-demo-") as directory:
        os.environ["RELAYVAULT_HOME"] = directory
        os.environ["RELAYVAULT_REDACTION_POLICY"] = "review"
        # Demo isolation: never inherit access or detector policy from a personal server.
        for name in (
            "RELAYVAULT_ALLOW_AGENT_REHYDRATE",
            "RELAYVAULT_DETECTORS_FILE",
            "RELAYVAULT_SALT",
        ):
            os.environ.pop(name, None)
        if not __debug__:
            raise SystemExit("Run without -O to enable verification")
        live = None
        if os.environ.get("RELAYVAULT_DEMO_LIVE") == "1":
            required = ("RELAYVAULT_LIVE_PROVIDER", "RELAYVAULT_LIVE_MODEL", "RELAYVAULT_LIVE_API_KEY")
            if any(not os.environ.get(name) for name in required):
                raise SystemExit("Missing live provider configuration")
            live = tuple(os.environ.pop(name) for name in required)
        try:
            asyncio.run(main(live))
        except httpx.HTTPStatusError as exc:
            raise SystemExit(f"Contract failed with HTTP {exc.response.status_code}") from None
        except Exception as exc:
            # SDK validation errors and server responses can contain private text.
            if os.environ.get("RELAYVAULT_DEMO_LIVE") == "1":
                raise SystemExit(f"Live contract failed ({type(exc).__name__})") from None
            raise
