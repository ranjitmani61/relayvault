"""Small synthetic regressions for configuration handling and pre-model review."""

import hashlib
import json
import subprocess
import sys

import pytest

from relayvault.engine import ReviewRequired
from relayvault.redaction import TOKEN_RE


@pytest.mark.parametrize(
    "prefix,secret,suffix",
    [
        ("DB_PASSWORD=", "first secret phrase", "  \r\nHOST=public"),
        ("DB_PASSWORD=", "first,last;tail", "\n"),
        ("passphrase: ", "red fox phrase", "\nport: 42"),
        ("password: |-\n  ", "red fox phrase", "\nname: visible"),
        ("  dbPassword: >2+ # comment\r\n    ", "plum\r\n\r\n    pie", "\r\n  host: public"),
        ("- api_key: |\n    ", "spice\n    cake", "\n  port: 80"),
        ('"password": >-\n  ', "spotted cat", "\n"),
        ('- "password": !!str |\n   ', "spicy stew", "\n  port: 80"),
        ("password: !!binary |-\n  ", "bWludF90ZWE=", "\n"),
        ("Cookie: sessionid=", "mint-chocolate", "; "),
        ('Set-Cookie: JSESSIONID="', "quoted/session==", '"; Path=/; Secure; HttpOnly'),
        ("Set-Cookie: __Host-id=", "plum123", "; Path=/; Max-Age=30"),
        ('{"sessionId":"', "mint-chocolate", '"}'),
        (r'{"pass\u0077ord":"', r"red\"fox", '"}'),
        (r'{"\u0061piKey" : "', "mango snow", '"}'),
        ("contraseña: ", "naranja", "\n"),
        ("पासवर्ड = ", "लाललोमड़ी", "\n"),
        ("密码: ", "西瓜", ""),
        ("mot de passe: ", "chocolat noir", ""),
        ("data:\n  dbPassword: ", "ZHVtbXktcGFzcw==", "\n"),
        ("kind: Secret\ndata:\n  config.yaml: ", "bWludF90ZWE=", "\n"),
        ("kind: Secret\nstringData:\n  host: ", "private room", "\n"),
    ],
)
def test_configuration_preprocessing(vault, prefix, secret, suffix):
    text = prefix + secret + suffix
    assert secret not in vault.preview_text(text)["preview"]
    masked, count = vault.redact_text("example", text)
    assert count == 1
    assert TOKEN_RE.sub("", masked) == prefix + suffix
    assert vault.redact_text("example", masked) == (masked, 0)
    vault.commit_checkpoint("example", "source", "repair", [], [], {"fixture": text}, [])
    handoff = vault.checkout_handoff("example")
    assert handoff["artifacts"]["fixture"] == masked
    assert vault.rehydrate_text("example", masked) == (text, 1)


def test_multiple_session_cookies_and_headers(vault):
    text = "Cookie: sid=short; sessionid=another=; PHPSESSID=end\r\nAccept: text/plain"
    masked, count = vault.redact_text("example", text)
    assert count == 3
    assert TOKEN_RE.sub("", masked) == "Cookie: sid=; sessionid=; PHPSESSID=\r\nAccept: text/plain"
    assert vault.rehydrate_text("example", masked)[0] == text


@pytest.mark.parametrize(
    "text",
    [
        "description: |-\n  visible text\n",
        "Cookie policy: sessions are optional",
        "Set-Cookie: expired=; Max-Age=0",
        r'{"pass\u0077ord_hint":"read the manual"}',
        "contraseñas: disponibles",
        "密码提示: 颜色",
        "kind: ConfigMap\ndata:\n  port: 8080",
    ],
)
def test_benign_configuration(vault, text):
    assert vault.redact_text("example", text) == (text, 0)


def test_unknown_format_needs_local_review(vault):
    vault.policy = "review"
    artifact = "opaque-system: bWludF90ZWE="
    receipt = vault.commit_checkpoint("example", "source", "repair", [], [], {"fixture": artifact}, [])
    assert receipt["review_required"]
    with pytest.raises(ReviewRequired):
        vault.checkout_handoff("example")
    with pytest.raises(ReviewRequired):
        vault.list_checkpoints("example")
    local = vault.checkout_handoff("example", _local_review=True)
    assert local["artifacts"] == {"fixture": artifact}
    # Withhold the unsupported artifact, then approve only the replacement.
    clean = vault.commit_checkpoint("example", "source", "repair", [], [], {}, [])
    vault.approve_checkpoint("example", clean["commit_hash"])
    assert "opaque-system" not in json.dumps(vault.checkout_handoff("example"))


def test_cli_preprocess_before_either_agent(tmp_path, monkeypatch):
    monkeypatch.setenv("RELAYVAULT_REDACTION_POLICY", "review")
    text = (
        "password: |-\r\n  red fox\r\n  pale moon\r\n"
        "Cookie: sid=happy; uid=value\r\n"
        '{"pass\\u0077ord":"blue lake"}\n'
        "पासवर्ड = लाललोमड़ी\ndata:\n  dbPassword: ZHVtbXktcGFzcw==\n"
    )
    secrets = ["red fox", "pale moon", "happy", "value", "blue lake", "लाललोमड़ी", "ZHVtbXktcGFzcw=="]

    def cli(*args, expected=0):
        result = subprocess.run([sys.executable, "-m", "relayvault.cli", *args], capture_output=True)
        assert result.returncode == expected
        assert all(v.encode() not in result.stderr for v in secrets)
        return result.stdout

    source = tmp_path / "source"
    source.write_bytes(text.encode())
    workspace = ["--workspace", "example"]
    flags = [*workspace, "--file", source]
    preview = json.loads(cli("preview-file", *flags))["preview"]
    assert all(v not in preview for v in secrets)
    assert cli("dehydrate-file", *flags, expected=1) == b""
    approved = hashlib.sha256(text.encode()).hexdigest()
    masked = cli("dehydrate-file", *flags, "--reviewed", "--expect-sha256", approved)
    assert all(v.encode() not in masked for v in secrets)
    assert len(TOKEN_RE.findall(masked.decode())) == 6
    ticket = tmp_path / "ticket.json"
    request = {
        "workspace_id": "example",
        "source_model": "sender",
        "objective": "repair",
        "artifacts": {"config": masked.decode()},
    }
    ticket.write_text(json.dumps(request))
    receipt = json.loads(cli("commit", "--file", ticket))
    assert cli("checkout", *workspace, "--compact", expected=1) == b""
    approval = ["--commit", receipt["commit_hash"], *workspace]
    inspected = json.loads(cli("inspect-checkpoint", *approval))
    assert inspected["artifacts"]["config"].encode() == masked
    cli("approve-checkpoint", *approval, "--reviewed")
    read = json.loads(cli("checkout", *workspace, "--compact"))
    returned = tmp_path / "returned"
    returned.write_bytes(read["artifacts"]["config"].encode())
    digest = hashlib.sha256(masked).hexdigest()
    assert cli("rehydrate-file", *workspace, "--file", returned, "--expect-sha256", digest) == text.encode()
