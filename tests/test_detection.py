"""Regression cases for contextual detection and bounded matching."""

import json
import random

import pytest
from detection_cases import cases

from relayvault.redaction import TOKEN_RE, Detector

UNSUPPORTED = {
    "name",
    "street",
    "internal",
    "sensitive-clause",
    "loose-secret",
}
FALSE_ALARMS = {"reference", "variable", "basic-prose"}


@pytest.mark.parametrize(
    "label,text,span",
    [row for row in cases() if row[0] not in UNSUPPORTED | FALSE_ALARMS],
    ids=[row[0] for row in cases() if row[0] not in UNSUPPORTED | FALSE_ALARMS],
)
def test_supported_spans_and_handoff(vault, label, text, span):
    findings = [(f.start, f.end) for f in vault.detector.scan(text)]
    if not span:
        assert not findings
        return
    assert findings == [span]
    start, end = span
    secret = text[start:end]
    assert secret not in vault.preview_text(text)["preview"]
    vault.commit_checkpoint("example", "source", text, [], [], {}, [])
    handoff = vault.checkout_handoff("example")
    assert secret not in handoff["objective"]
    assert TOKEN_RE.sub("", handoff["objective"]) == text[:start] + text[end:]
    assert vault.redact_text("example", handoff["objective"]) == (handoff["objective"], 0)
    assert vault.rehydrate_text("example", handoff["objective"]) == (text, 1)


def test_partial_overlap_never_discards_secret_prefix(tmp_path, monkeypatch, vault):
    path = tmp_path / "policy.json"
    monkeypatch.setenv("RELAYVAULT_DETECTORS_FILE", str(path))
    original = "prefix-USER@example"
    # Both custom matches cross, so the union must be vaulted.
    path.write_text(
        json.dumps(
            [
                {"name": "ID_A", "pattern": "prefix-USER"},
                {"name": "ID_B", "pattern": "USER@example"},
            ]
        )
    )
    vault.detector = Detector()
    masked, count = vault.redact_text("example", original)
    assert count == 1
    assert TOKEN_RE.fullmatch(masked)
    assert vault.rehydrate_text("example", masked) == ("prefix-USER@example", 1)


@pytest.mark.parametrize("pattern", ["(?=word)", "(?P<value>)word"])
def test_empty_custom_spans_fail_closed(tmp_path, monkeypatch, pattern):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps([{"name": "INTERNAL", "pattern": pattern}]))
    monkeypatch.setenv("RELAYVAULT_DETECTORS_FILE", str(path))
    with pytest.raises(ValueError, match="empty"):
        Detector().scan("word")


def test_random_escaped_password_round_trip(vault):
    rng = random.Random(2315)
    corpus = []
    for _ in range(120):
        value = "".join(rng.choices('abcde2345! #"\\❄', k=23))
        corpus.append(json.dumps({"password": value}, ensure_ascii=False))
    text = "\n".join(corpus)
    masked, count = vault.redact_text("example", text)
    assert count == len(corpus)
    for line in masked.splitlines():
        assert TOKEN_RE.fullmatch(json.loads(line)["password"])
    assert vault.rehydrate_text("example", masked)[0] == text


def test_custom_configuration_limits(tmp_path, monkeypatch):
    path = tmp_path / "policy.json"
    monkeypatch.setenv("RELAYVAULT_DETECTORS_FILE", str(path))
    for content in (
        {},
        [None],
        [{"name": "EMAIL", "pattern": "email"}],
        [{"name": "ID_A", "pattern": "x"}] * 65,
        [{"name": "ID_B", "pattern": "("}],
        [{"name": "ID_C", "pattern": "a" * 2049}],
        [{"name": "ID_D", "pattern": "ℝ" * 65536}],
    ):
        path.write_text(json.dumps(content))
        with pytest.raises(ValueError):
            Detector()


def test_detector_file_must_be_regular(tmp_path, monkeypatch):
    path = tmp_path / "policy.json"
    path.write_text("[]")
    link = tmp_path / "policy-link"
    link.symlink_to(path)
    monkeypatch.setenv("RELAYVAULT_DETECTORS_FILE", str(link))
    with pytest.raises(ValueError, match="symlink"):
        Detector()


def test_large_dense_input_rejected_before_writes(vault):
    with pytest.raises(ValueError, match="Too many"):
        vault.redact_text("example", "reader@example.test " * 16385)
    with vault._connect() as conn:
        assert not conn.execute("SELECT 1 FROM secret_vault").fetchone()


def test_url_context_is_stable(vault):
    dsn = "postgres://operator:demo@db.example.org:5432/main"
    redacted, count = vault.redact_text("example", dsn)
    token = TOKEN_RE.search(redacted).group()
    assert count == 1 and redacted == dsn.replace("demo", token)
    text = token + "password=a" + token + "b"
    protected, count = vault.redact_text("example", text)
    assert count == 2 and protected.count(token) == 2
    assert vault.rehydrate_text("example", protected)[0] == "demopassword=ademob"


@pytest.mark.parametrize(
    "original",
    [
        "Authorization: Token fake",
        "Authorization: ApiKey fake",
        "PASSWORD=${USER}fake",
        "PASSWORD='true'",
        'password="line one\nline two"',
    ],
)
def test_contextual_patterns(vault, original):
    masked, count = vault.redact_text("example", original)
    assert count == 1
    assert masked.replace(TOKEN_RE.search(masked).group(), "").strip() in {
        "Authorization: Token",
        "Authorization: ApiKey",
        "PASSWORD=",
        "PASSWORD=''",
        'password=""',
    }
    assert vault.rehydrate_text("example", masked)[0] == original


def test_repeated_escape_and_delimiter_runs():
    detector = Detector()
    original = 'password="' + "\\" * 80_000
    (item,) = detector.scan(original)
    assert item.end == len(original)
    assert not detector.scan("app-" * 20_000)
    assert not detector.uncertain("+" * 80_000 + "語")


def test_authorization_with_existing_placeholder_does_not_hide_suffix(vault):
    token = vault.redact_text("example", "demo@example.org")[0]
    text = "Bearer prefix" + token + "suffix"
    masked, count = vault.redact_text("example", text)
    assert count == 2 and token in masked
    assert "prefix" not in masked and "suffix" not in masked
    assert vault.rehydrate_text("example", masked)[0] == "Bearer prefixdemo@example.orgsuffix"


@pytest.mark.parametrize(
    "original",
    [
        '{"password":\n  "sample-value"}',
        '{"api_key"\n : "sample-value"}',
        'password:\n  "sample-value"',
        "Authorization: Bearer\r\n sample-value",
        "Authorization:\r\n Token sample-value",
    ],
)
def test_multiline_config_and_headers(vault, original):
    masked, count = vault.redact_text("example", original)
    assert count == 1
    assert TOKEN_RE.sub("", masked) == original.replace("sample-value", "")
    assert vault.rehydrate_text("example", masked)[0] == original


def test_empty_dotenv_value_preserves_following_line(vault):
    text = "PASSWORD=\r\nHOST=example.org\nAPI_KEY= \n\nPORT=8080"
    assert vault.redact_text("example", text) == (text, 0)
