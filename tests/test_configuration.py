"""Synthetic source-span regressions. Only local operators see unmasked fixtures."""

import pytest

from relayvault.engine import ReviewRequired
from relayvault.redaction import TOKEN_RE, Detector


@pytest.mark.parametrize(
    "marked",
    [
        "password: §summer road\r\n  red gate\r\n\r\n  blue door§\r\nport: 42",
        "password:\n  §river\n  birch§\nvisible: yes",
        "  - secret: §sun\n      rain§\n    port: 43",
        'PASSWORD="§winter" + "garden§"',
        "TOKEN=§violet\\\norchid§\nURL=public",
        "const clientSecret = '§red' + 'rose§';",
        'PASSWORD=§"snow" +\n  "drop"§\nPORT=8',
        "كلمة المرور: §مفتاح§",
        "كلمة السر=§مفتاح§",
        "CREDENTIAL_B64=§Z3JlZW4tZmllbGQ=§",
        "APP_TOKEN_BASE64=§??:!§",
        "kind: Secret\nstringData:\n  stuff: |\n    §birch\n    fir§\nmetadata: public",
        "Cookie: user_session = §moss§; empty=\r\nAccept: */*",
        "Authorization: §Digest id=x, response=yellow§",
        "X-API-Key: §daisy flower§",
        "Set-Cookie: id=§snow§; Path=/",
        r'{"users":[{"pass\u0077ord":§{"a":"cran","b":["berry"]}§}],"safe":4}',
        r'{"api\u005fkey":§-5.01e+7§}',
        r'{"credentials":§["one", "two"]§}',
        '{"password":"§$REFERENCE§"}',
    ],
)
def test_config_span(vault, marked):
    prefix, secret, suffix = marked.split("§")
    original = prefix + secret + suffix
    masked, count = vault.redact_text("demo", original)
    assert count == 1
    assert TOKEN_RE.sub("", masked) == prefix + suffix
    assert vault.redact_text("demo", masked) == (masked, 0)
    assert vault.rehydrate_text("demo", masked) == (original, 1)
    vault.commit_checkpoint("demo", "sender", "fix", [], [], {"config": original}, [])
    assert vault.checkout_handoff("demo")["artifacts"]["config"] == masked


@pytest.mark.parametrize(
    "text",
    [
        "alias: &vault canary\npassword: *vault",
        "secret: &label |\n  canary\nname: visible",
        "password: *canary",
        r'{"nested":{"password":"x","pass\u0077ord":"canary"}}',
        r'{"pass\u0077ord": "canary"',
        r'{"password": "canary" + "tail"}',
        r'{"pass\u00xxord":"canary"}',
        "[" * 100 + '{"password":"canary"}' + "]" * 100,
        "Cookie: broken-canary",
    ],
)
def test_ambiguous_format_aborts_whole_checkpoint(vault, text):
    with pytest.raises(ValueError) as err:
        vault.commit_checkpoint("demo", "sender", "a@example.org", [], [], {"file": text}, [])
    assert "canary" not in str(err.value)
    with vault._connect() as conn:
        for table in ("secret_vault", "checkpoints"):
            assert not conn.execute(f"SELECT 1 FROM {table}").fetchone()


def test_bounded_scan():
    with pytest.raises(ValueError):
        Detector().scan("雪" * 700_000)


@pytest.mark.parametrize(
    "text",
    [
        "كلمة المرور الجديدة: hint",
        "credential_count: 7",
        '{"password_reset": {"status":"ok"}}',
        "X-API-Version: 5",
        "base64_examples=enabled",
    ],
)
def test_clear_config(vault, text):
    assert vault.redact_text("demo", text) == (text, 0)


@pytest.mark.parametrize(
    "text,secret",
    [
        ("\ufeffpassword: |\n plum\ncolor: green", "plum"),
        ("\ufeffkind: Secret\nstringData:\n  info: plum\n", "plum"),
        ("kind: Secret\rstringData:\r  info: plum\r", "plum"),
        ('{"password":"  "}', "  "),
        ("password: '   '", "   "),
        ("password: None", "None"),
        ("CONFIG_BASE64=dW5rbm93bg==", "dW5rbm93bg=="),
        ('{"kind":"Secret","data":{"foo":"plum"}}', "plum"),
        ('{"stringData":{"example":"plum"},"kind":"Secr\\u0065t"}', "plum"),
        ("k = 'sk-' + 'abcdefg'", "abcdefg"),
        ("X-Auth-Token: summer rain", "summer rain"),
    ],
)
def test_additional_source_shapes(vault, text, secret):
    masked, n = vault.redact_text("demo", text)
    assert n and secret not in masked
    assert vault.redact_text("demo", masked) == (masked, 0)
    assert vault.rehydrate_text("demo", masked)[0] == text


@pytest.mark.parametrize(
    "text",
    [
        "PASSWORD = (\n  'plum' +\n  'berry'\n)",
        "password:\n- plum\n- berry",
        '{"password" "plum"}',
        '"pass\\x77ord": plum',
        "kind: Secret\ndata: {a: plum}",
    ],
)
def test_unsupported_field_syntax(vault, text):
    with pytest.raises(ValueError):
        vault.redact_text("demo", text)


def test_rc2_regression_panel(vault):
    import runpy
    from pathlib import Path

    panel = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts" / "heldout.py"))
    results = panel["evaluate"](vault)
    for name, marked in panel["CORPUS"].items():
        status, recovery = results[name]
        assert recovery == "restored"
        if name == "free_text":
            vault.policy = "review"
            vault.commit_checkpoint("private", "owner", marked.replace("§", ""), [], [], {}, [])
            with pytest.raises(ReviewRequired):
                vault.checkout_handoff("private")
        elif name.startswith("benign"):
            assert status == ("alarm" if name == "benign_2" else "clear")
        elif name in ("fold", "clip"):
            text = marked.replace("§", "")
            (span,) = vault.detector.scan(text)
            assert not text[marked.index("§") : span.start].strip()
            assert span.end == marked.rindex("§") - 1
        else:
            assert status == "exact"
