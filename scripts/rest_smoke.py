"""Loopback HTTP release gate using the installed CLI in a disposable home."""

import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

from relayvault import __version__
from relayvault.contracts import HTTP_BYTES


def check(client, key):
    for _ in range(120):
        try:
            assert client.get("/health").raise_for_status().json()["version"] == __version__
            break
        except httpx.ConnectError:
            time.sleep(0.1)
    else:
        raise RuntimeError("Server did not start")
    commit = "/v1/checkpoints/commit"
    checkout = "/v1/checkpoints/checkout"
    body = dict(
        workspace_id="test", objective="fixture@example.org", source_model="sample", expected_head="absent"
    )
    assert client.post(commit, json=body).status_code in (401, 403)
    client.headers.update({"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    duplicate = b'{"expected_head":"never-echo",' + json.dumps(body).encode()[1:]
    bad = client.post(commit, content=duplicate)
    assert bad.status_code == 422 and "never-echo" not in bad.text
    assert client.post(commit, content=iter([b" " * HTTP_BYTES, b" "])).status_code == 413
    state = {"workspace_id": "test", "compact": True}
    assert client.post(checkout, json=state).status_code == 404
    first = client.post(commit, json=body).raise_for_status().json()["commit_hash"]
    assert client.post(commit, json=body).status_code == 409
    received = client.post(checkout, json=state).raise_for_status()
    assert received.json()["commit_hash"] == first and "fixture@example.org" not in received.text
    assert client.post(checkout, json={"workspace_id": "denied"}).status_code == 403
    print(
        f"REST {__version__} loopback, auth, invalid input, chunked limit, scoped checkout and conflict passed"
    )


def main():
    key = secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory() as home:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = {
            "PATH": os.defpath,
            "HOME": home,
            "RELAYVAULT_HOME": home,
            "RELAYVAULT_API_KEY": key,
            "RELAYVAULT_WORKSPACES": json.dumps({"test": ["read", "write"]}),
        }
        server = subprocess.Popen(
            [Path(sys.executable).parent / "relayvault", "serve-api", "--port", str(port)], cwd=home, env=env
        )
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=10, trust_env=False) as client:
                check(client, key)
        finally:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O")
    main()
