"""Local wire-contract tests are protocol simulations, never live-model evidence."""

import json
import os
import runpy
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import httpx
import pytest

from relayvault.providers import ENDPOINTS, TOOL, ArtifactContentError, ArtifactFramingError, run_contract
from relayvault.redaction import TOKEN_RE


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "provider,behavior",
    [
        (provider, behavior)
        for provider in ENDPOINTS
        for behavior in ("valid", "wrong-workspace", "lost-token", "duplicate", "swapped", "missing-newline")
    ]
    + [
        ("deepseek", "invalid-json"),
        ("deepseek", "duplicate-json-key"),
        ("openai", "unreviewed"),
        ("anthropic", "wrong-branch"),
        ("openai", "extra-call"),
        ("anthropic", "truncated"),
        ("openai", "wrong-head"),
    ],
)
async def test_provider_wire_contract(vault, monkeypatch, provider, behavior):
    from relayvault import rest_api

    monkeypatch.setattr(rest_api, "engine", vault)
    monkeypatch.setenv("RELAYVAULT_API_KEY", "local-key-never-send")
    original = "CONTACT = 'demo@example.org'\nHOST = '10.10.3.8'\n"
    commit = vault.commit_checkpoint("test-workspace", "source", "Task", [], [], {"config.py": original}, [])
    vault.approve_checkpoint("test-workspace", commit["commit_hash"])
    handoff = vault.checkout_handoff("test-workspace")
    artifact = handoff["artifacts"]["config.py"]
    expected = set(TOKEN_RE.findall(artifact))
    requests = []
    arguments = {"workspace_id": "denied" if behavior == "wrong-workspace" else "test-workspace"}
    arguments["compact"] = True
    if behavior == "wrong-branch":
        arguments["branch"] = "denied"
    if behavior == "wrong-head":
        arguments["commit_hash"] = "a" * 64
    swapped = iter(reversed(TOKEN_RE.findall(artifact)))
    output = {
        "lost-token": "token disappeared",
        "missing-newline": artifact.removesuffix("\n"),
        "duplicate": artifact + artifact,
        "swapped": TOKEN_RE.sub(lambda _: next(swapped), artifact),
    }.get(behavior, artifact)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((dict(self.headers), body))
            first = len(requests) == 1
            if provider == "anthropic":
                result = {
                    "content": [{"type": "tool_use", "id": "call1", "name": TOOL, "input": arguments}]
                    if first
                    else [{"type": "text", "text": json.dumps({"artifact": output})}]
                }
                if not first and behavior == "truncated":
                    result["stop_reason"] = "max_tokens"
            elif provider == "gemini":
                result = {
                    "candidates": [
                        {
                            "content": {
                                "role": "model",
                                "parts": [
                                    {
                                        "functionCall": {"name": TOOL, "args": arguments, "id": "call1"},
                                        "thoughtSignature": "preserve-me",
                                    }
                                ]
                                if first
                                else [{"text": output}],
                            }
                        }
                    ]
                }
            else:
                message = (
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call1",
                                "type": "function",
                                "function": {"name": TOOL, "arguments": json.dumps(arguments)},
                            }
                        ],
                        "reasoning_content": "preserve reasoning",
                    }
                    if first
                    else {"role": "assistant", "content": output}
                )
                if provider in ("deepseek", "openai") and not first:
                    message["content"] = {
                        "invalid-json": "not JSON",
                        "duplicate-json-key": '{"artifact":"other","artifact":' + json.dumps(artifact) + "}",
                    }.get(behavior, json.dumps({"artifact": output}))
                if first and behavior == "extra-call":
                    message["tool_calls"] *= 2
                result = {"choices": [{"message": message}]}
            data = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setitem(ENDPOINTS, provider, f"http://127.0.0.1:{server.server_port}/provider")
    dispatched = []
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=rest_api.app), base_url="http://test"
        ) as local:

            async def dispatch(args):
                dispatched.append(args)
                response = await local.post(
                    "/v1/checkpoints/checkout",
                    headers={"Authorization": "Bearer local-key-never-send"},
                    json=args,
                )
                response.raise_for_status()
                state = response.json()
                if behavior == "unreviewed":
                    state["reviewed"] = False
                return state

            if behavior == "valid":
                actual = await run_contract(
                    provider,
                    "selected-model",
                    "synthetic-provider-key",
                    "test-workspace",
                    rest_api.get_universal_tool_schemas(),
                    dispatch,
                    expected,
                )
                assert actual == artifact
                assert vault.rehydrate_text("test-workspace", actual)[0] == original
                assert len(requests) == 2 and len(dispatched) == 1
                assert artifact.split("'")[1] in json.dumps(requests[1][1])
            else:
                with pytest.raises(ValueError):
                    await run_contract(
                        provider,
                        "selected-model",
                        "synthetic-provider-key",
                        "test-workspace",
                        rest_api.get_universal_tool_schemas(),
                        dispatch,
                        expected,
                    )
                if behavior == "unreviewed":
                    assert len(requests) == 1
                if behavior in ("wrong-workspace", "wrong-branch", "wrong-head", "extra-call"):
                    assert dispatched == [] and len(requests) == 1
            assert requests[0][1]["tools"]
            if provider == "deepseek":
                assert all(request_body["thinking"] == {"type": "disabled"} for _, request_body in requests)
                assert "response_format" not in requests[0][1]
                if len(requests) == 2:
                    assert requests[1][1]["response_format"] == {"type": "json_object"}
                    assert requests[1][1]["tool_choice"] == "none"
            else:
                assert all("thinking" not in request_body for _, request_body in requests)
            assert "relayvault_rehydrate_output" not in json.dumps(requests)
            assert "local-key-never-send" not in json.dumps(requests)
            assert "demo@example.org" not in json.dumps(requests)
            assert "10.10.3.8" not in json.dumps(requests)
            assert "synthetic-provider-key" not in json.dumps([body for _, body in requests])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@pytest.mark.live
def test_live_provider_contract():
    if os.environ.get("RELAYVAULT_LIVE_TESTS") != "1":
        pytest.skip("Live provider contract requires explicit opt-in and provider credentials")
    required = ("RELAYVAULT_LIVE_PROVIDER", "RELAYVAULT_LIVE_MODEL", "RELAYVAULT_LIVE_API_KEY")
    assert all(os.environ.get(name) for name in required), "Live provider configuration is incomplete"
    env = dict(os.environ, RELAYVAULT_DEMO_LIVE="1")
    result = subprocess.run(
        [sys.executable, "demo_multi_model.py"], env=env, capture_output=True, text=True, timeout=240
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "[VERIFIED] Live provider issued a checkout call" in result.stdout


def test_mcp_child_does_not_inherit_credentials(tmp_path):
    root = Path(__file__).resolve().parents[1]
    # Intercept the SDK's final spawn, after merging inherited variables.
    probe = """
import mcp.client.stdio as stdio
import os, runpy, sys
spawn = stdio._create_platform_compatible_process
async def inspect(*args, **kwargs):
    env = kwargs["env"]
    assert not any(name.endswith(("_KEY", "_TOKEN")) for name in env)
    assert "private-canary" not in env.values()
    print("Child environment verified")
    return await spawn(*args, **kwargs)
stdio._create_platform_compatible_process = inspect
runpy.run_path(sys.argv[1], run_name="__main__")
"""
    env = dict(PATH=os.defpath, HOME=str(tmp_path))
    for name in ("OPENAI_API_KEY", "DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY", "RELAYVAULT_LIVE_API_KEY"):
        env[name] = "private-canary"
    result = subprocess.run(
        [sys.executable, "-c", probe, str(root / "demo_multi_model.py")],
        env=env,
        cwd=root,
        capture_output=True,
        timeout=60,
        text=True,
    )
    assert result.returncode == 0
    assert "Child environment verified" in result.stdout
    assert "private-canary" not in result.stdout + result.stderr


def test_claude_code_event_review_and_framing():
    script = Path(__file__).resolve().parents[1] / "scripts" / "provider_smoke.py"
    verify = runpy.run_path(str(script))["verify_claude_events"]
    approved = {"workspace_id": "test", "reviewed": True, "artifacts": {"config.py": "masked\r\n"}}
    args = {"workspace_id": "test", "compact": True}
    call = {"type": "tool_use", "name": TOOL, "id": "a", "input": args}
    result = {"type": "tool_result", "tool_use_id": "a", "content": json.dumps(approved)}
    final = {"type": "result", "subtype": "success", "result": json.dumps({"artifact": "masked\r\n"})}
    events = [
        {"type": "assistant", "message": {"content": [call]}},
        {"type": "user", "message": {"content": [result]}},
        final,
    ]
    verify(events, TOOL, approved)
    final["result"] = json.dumps({"artifact": "masked\n"})
    with pytest.raises(ArtifactContentError):
        verify(events, TOOL, approved)
    final["result"] = '{"artifact":"a","artifact":"b"}'
    with pytest.raises(ArtifactFramingError):
        verify(events, TOOL, approved)
    result["content"] = json.dumps({**approved, "reviewed": False})
    with pytest.raises(SystemExit, match="differs"):
        verify(events, TOOL, approved)
    args["workspace_id"] = "denied"
    with pytest.raises(SystemExit, match="Unexpected checkout"):
        verify(events, TOOL, approved)
