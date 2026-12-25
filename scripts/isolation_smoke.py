"""Ephemeral Linux identity and backup drill. No host files or real credentials."""

import secrets
import subprocess
import sys
import time

# Only a read capability is sent to the worker. The service owns the active key,
# the operator receives a protected backup via the trusted Docker administrator.
WORKER = """
import httpx, os, sys
assert os.geteuid()==10002
for path in ('/data/master.key','/data/relayvault.db','/data/clients.json',
             '/tmp/snapshot/master.key','/tmp/operator/master.key','/proc/1/environ'):
    try:
        open(path,'rb').close()
    except PermissionError:
        pass
    else:
        raise AssertionError('unexpected worker access')
with httpx.Client(base_url='http://127.0.0.1:8000',headers={'Authorization':'Bearer '+sys.stdin.read()},trust_env=False) as c:
    path='/v1/checkpoints/'
    body={'workspace_id':'fixture'}
    response=c.post(path+'checkout',json=body)
    if sys.argv[1]=='revoked':
        assert response.status_code==401
    else:
        state=response.raise_for_status().json()
        assert 'fixture@example.org' not in response.text and '<RV_VAULT:' in state['objective']
        assert c.post(path+'checkout',json={'workspace_id':'other'}).status_code==403
        assert c.post(path+'commit',json={**body,'source_model':'worker','objective':'test'}).status_code==403
        assert c.post('/v1/vault/rehydrate',headers={'X-RelayVault-Local-Intent':'rehydrate'},
                      json={**body,'text_with_vault_tokens':state['objective']}).status_code==403
"""
CONFIG = """
import sys,os,json
os.umask(0o077)
with open('/data/next.json','w') as f:
    json.dump({'worker':{'key':sys.stdin.read(),'workspaces':{'fixture':['read']}}},f)
os.replace('/data/next.json','/data/clients.json')
"""
CREATE = """
from relayvault.engine import RelayVaultEngine
print(RelayVaultEngine().commit_checkpoint("fixture","operator","fixture@example.org",[],[],{},[],expected_head="absent")["commit_hash"])
"""
VERIFY = """
from relayvault.engine import RelayVaultEngine
import sys
v=RelayVaultEngine()
v.verify_all(workspace_id="fixture",branch="main",contains=sys.argv[1])
s=v.checkout_handoff("fixture")
assert s["commit_hash"]==sys.argv[1] and v.rehydrate_text('fixture',s['objective'])==('fixture@example.org',1)
"""


def main(image):
    server = subprocess.check_output(
        [
            "docker",
            "run",
            "--rm",
            "-d",
            "--network",
            "none",
            "-e",
            "RELAYVAULT_AUTH_FILE=/data/clients.json",
            image,
            "sh",
            "-c",
            "until test -f /data/clients.json; do sleep 0.1; done; exec relayvault serve-api",
        ],
        text=True,
    ).strip()

    def run(*cmd, uid=10001, stdin=""):
        return subprocess.check_output(
            ["docker", "exec", "-i", "--user", f"{uid}:{uid}", server, *cmd],
            input=stdin,
            text=True,
            timeout=25,
        ).strip()

    try:
        key = secrets.token_urlsafe(32)
        run("python", "-c", CONFIG, stdin=key)
        print(run("relayvault", "runtime-check", "--require-concurrent-wal"))
        for _ in range(50):
            if (
                run("python", "-c", "import socket;print(socket.socket().connect_ex(('127.0.0.1',8000)))")
                == "0"
            ):
                break
            time.sleep(0.1)
        head = run("python", "-c", CREATE)
        run("relayvault", "backup", "--destination", "/tmp/snapshot")
        run("sh", "-ec", "cp -R /tmp/snapshot /tmp/operator && chown -R 10003:10003 /tmp/operator", uid=0)
        run("python", "-c", WORKER, "active", uid=10002, stdin=key)
        run("python", "-c", CONFIG, stdin=secrets.token_urlsafe(32))
        run("python", "-c", WORKER, "revoked", uid=10002, stdin=key)
        run("sh", "-ec", "test ! -r /tmp/operator/master.key")
        run(
            "relayvault", "restore", "--source", "/tmp/operator", "--destination", "/tmp/recovered", uid=10003
        )
        run(
            "env",
            "RELAYVAULT_HOME=/tmp/recovered",
            "relayvault",
            "rotate-key",
            "--destination",
            "/tmp/rotated",
            uid=10003,
        )
        run("env", "RELAYVAULT_HOME=/tmp/rotated", "python", "-c", VERIFY, head, uid=10003)
        print(
            "Service 10001, worker 10002, operator 10003. Scoped read, denial, revocation, recovery and rotation passed."
        )
    finally:
        subprocess.run(["docker", "stop", "--time", "4", server], check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "relayvault-ci")
