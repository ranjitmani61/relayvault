"""Frozen synthetic release challenge. Always use a new set after tuning.

Run with an installed distribution and isolated Python. No network or provider inputs.
A § pair marks one sensitive source span. Only whitespace in the marked multiline
spans is formatting. Separate pairs mark distinct fragments so losing even one
fragment fails the gate. "ambiguous" may be fully masked or blocked. "operator"
requires withholding the unapproved checkpoint, even if the scanner finds nothing.
"""

import argparse
import hashlib
import json
import math
import os
import statistics
import tempfile
import time
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from relayvault.engine import RelayVaultEngine, ReviewRequired
from relayvault.redaction import TOKEN_RE

CASES = {
    "supported": {
        "plain": "password: §harbor\n  crocus\n  iris§\nregion: north\n",
        "nested_plain": "app:\r\n  client_secret: §peat moss\r\n    damson§\r\n  zone: east\r\n",
        "plain_gap": "api_key: §gannet\n\n  grebe§\nservice: api",
        "literal": "pwd: |-\n§  sunset\n  bough§\nnext: ready",
        "folded": "app:\n  password: >+\n§    gull\n\n    islet§\n  public: label",
        "indent": "client_secret: |2- # multiline\r\n§  blue oak\r\n  dusk§\r\n",
        "escaped": r'{"\u0070ass\u0077ord":"§sun\"swept\\pier§","build":4}',
        "escaped_array": r'[{"label":"green"},{"jobs":[{"api\u005fkey":"§lake\u0020trout§"}]}]',
        "deep_numeric": '{"outer":{"inner":[[{"password":§412793§}]]}}',
        "composite": '{"password":["§ogre§",{"raw":"§spruce§"}],"version":"v2"}',
        "two_fields": '{"secret":"§hushaby§","refreshToken":"§comet§","count":1}',
        "session": "Cookie: route_id=§squash§; sessionid=§cornflower§\r\n",
        "set_cookie": "Set-Cookie: SID=§dawn.fox==§; Path=/; Secure; SameSite=Strict",
        "cookie_case": "cOoKiE: JSESSIONID=§maple186§",
        "bearer": "Authorization: Bearer §horizon-ivy§\r\n",
        "basic": "Authorization: Basic §Y2hpcDpjb3Zl§",
        "api_header": "X-API-Key: §ashgrove§",
        "proxy": "Proxy-Authorization: Basic §a2l0Om9yY2hhcmQ=§",
        "quoted_join": """password = '§lilypad§' + '§mulberry§'""",
        "shell_continuation": "API_KEY=§mossland§\\\n§ocean§\nPORT=8",
        "split_line": "PASSWORD=\n  §cinnamon§\nMODE=local",
        "arabic": "كلمة المرور: §بحيرة صغيرة§",
        "mandarin": "密碼: §珊瑚海§",
        "hindi": "पासवर्ड=§केसर§",
        "french": "mot de passe: §île dorée§",
        "spanish": "contraseña=§añil§",
        "german": "Passwort: §Flügel§",
        "russian": "пароль: §осина§",
        "encoded_password": "PASSWORD_BASE64=§c2FuZC1kdW5l§",
        "encoded_credential": "CREDENTIAL_B64=§bm9ydGg=§",
        "secret_map": "apiVersion: v1\nkind: Secret\ndata:\n  mail.cfg: §c2hvcGU=§\ntype: Opaque\n",
        "string_map": "kind: Secret\nstringData:\n  sample: §hawthorn ridge§\n",
        "url": "postgres://demo:§shell%40bay§@db.example.org:5432/books",
    },
    "ambiguous": {
        "anchor_backward": "shared: &shared §tidepool§\npassword: *shared",
        "anchor_block": "password: &value |-\n§  lilac\n  birch§\ncopy: *value",
        "anchor_map": "base: &base\n  api_key: §sandalwood§\nsite:\n  <<: *base",
        "duplicate": r'{"password":"§violet§","\u0070assword":"§hyacinth§"}',
        "truncated": r'{"db":[{"api\u005fkey":"§sunfish§',
        "invalid_escape": r'{"password":"§seaglass\qmarsh§"}',
        "unknown_encoding": "API_KEY_B64=§daisy?reed!§",
        "dangling_join": 'PASSWORD="§sweetgum§" +\n  "§tamarack§"',
    },
    "operator": {
        "private_term": "The unannounced partner for this round is §Blue Ferry§.",
        "code_phrase": "Use §prairie wind§ to enter the rehearsal.",
        "regional": "Sandi masuk kami ialah §kamboja§.",
        "opaque": "manual setup reference §b3NhZ2U=§",
        "separate": "part_one=§elmwood§\npart_two=§sunbird§",
        "interpolation": 'A=§oakleaf§\nB=§heather§\npassword="$A$B"',
        "offsite": "The team meets at §7 Maple Place§ on Fridays.",
    },
    "benign": {
        "yaml_notes": "notes: >-\n  update the\n  installation steps",
        "yaml_alias": "region: &west west\ndefault: *west",
        "kube_public": "kind: ConfigMap\ndata:\n  greeting: bonjour",
        "json_hint": r'{"pass\u0077ord_hint":"check your browser"}',
        "json_public": '{"database":[{"password_required":false}]}',
        "json_sentence": '{"label":"Change password regularly"}',
        "nested": '{"user":{"role":"maintainer","enabled":true}}',
        "cookie": "Cookie: view=grid",
        "accept": "Accept: application/json",
        "content": "Content-Type: text/plain",
        "shell": "PASSWORD_HINT=read the handbook",
        "code": "if password == expected:\n    return True",
        "arabic": "تعليمات كلمة المرور متاحة",
        "spanish": "contraseñas: obligatorias",
        "chinese": "密码提示: 颜色",
        "test_name": "test_reject_empty_password",
        "prose": "Fetch one more page and stop at an empty response.",
        "encoding": "ENCODING=base64",
    },
}

RESERVE = {
    "supported": {
        "nested_plain": "app:\n  auth:\n    password: §haze\n       ginger\n       trellis§\n  mode: demo\n",
        "plain_multiline": "password: §daisy farm\r\n  and pasture§\r\n\r\nzone: west",
        "fold_clip": "client_secret: >\r\n§  monsoon\r\n  kelp§\r\n\r\nabi: four\r\n",
        "literal_keep": "secret: |+\n\n§  grain\n    bakery\n  farm§\n\n",
        "explicit_indent": "password: >-2\n§  stinging\n  nettle§\n",
        "mapping": "tools:\n  password: §distant echo§\n  retries: 5\n",
        "api_settings": "kind: Secret\nmetadata:\n  name: demo\ndata:\n  pool: §eWVsbG93§\n  profile: §ZG91Z2g=§\n",
        "unevaluated": "kind: Secret\nstringData:\n  setup.ini: §indigo sunrise§\n",
        "json_brace": r'{"password":"§}] } \"city\" { cafe§","ok":"yes"}',
        "json_key": r'{"paths":[{"api_\u006bey":"§mang\u006f§"}]}',
        "json_composite": '{"secret":{"parts":["§topaz§","§goldenrod§"]},"session":false}',
        "json_nested": '{"user":{"prefs":{},"password":"§starlight§"},"meta":{"api_key":"§bouquet§"}}',
        "numbers": '[{"password":§5867301§}, {"confirmed":true}]',
        "password_value": "PASSWORD='§pistachio plum§'\r\nCOLOR=orange\r\n",
        "two_parts": 'password = "§ironweed§" + "§ferns§"\n',
        "three_parts": "CLIENT_SECRET = '§porch§' + '§lantern§' + '§morning§'",
        "continued": "PASSWORD=§cloud§\\\r\n§river§\r\nPORT=8800",
        "double_line": "API_KEY=\r\n  §drizzle§\r\n",
        "session": "Cookie: route=§ribbon§; SID=§meadowgreen§; key=§oats§",
        "session_id": "Set-Cookie: sessionid=§bunker-98§; HttpOnly; Secure; Path=/admin",
        "basic": "authorization: Basic §ZmVsbDpmdW5naQ==§\n",
        "api_key": "X-Api-Key: §duskvale§\r\nContent-Length: 12\r\n",
        "auth_token": "Authorization: Token §mint-light§",
        "proxy": "Proxy-Authorization: Bearer §walnutpie§",
        "fr": "mot de passe = §éclair§",
        "pt": "senha: §cabeça§",
        "ar": "كلمة المرور = §مطار§",
        "jp": "パスワード: §青空§",
        "es": "contraseña: §montaña§",
        "zh": "密码: §雾天§",
        "encoded_credential": 'CREDENTIAL_BASE64="§c2FsdA==§"',
        "encoded_password": "PASSWORD_B64=§Z3JvdmU=§",
        "url": "mysql://local:§cider%23toast§@localhost:3306/dev",
    },
    "ambiguous": {
        "indirect": "primary: &pass §basilica§\napp:\n  password: *pass\n",
        "shared_block": "root: &key >-\n§  pepper\n  jelly§\nclient_secret: *key",
        "invalid_json": r'{"users":[{"\u0070assword":"§cranberry§",}]}',
        "escaped_duplicate": r'{"api\u005fkey":"§citron§","api_key":"§hazel§"}',
        "unfinished": '{"password":["§smokeleaf§","§birchwood§"',
        "undecodable": "PASSWORD_BASE64=§rust%rock§",
        "missing_alias": "password: *absent\nclient_secret: §fleabane§",
        "wrapped": 'password = "§cloudberry§" +\n "§gooseberry§"',
    },
    "operator": {
        "clause": "The undisclosed discount is §nineteen percent§.",
        "passcode": "For a change of plans tell them §drum roll§.",
        "label": "Kata sandi: §kucing§",
        "encoding": "config_ref: §cm9hZA==§",
        "cross_field": "start=§fire§\nend=§willow§",
        "unknown_template": 'name=§eventide§\npassword="$name"',
        "person": "The new director is §Mina Saffron§.",
    },
    "benign": {
        "global_value": "color: cyan\n  or turquoise\n",
        "narrative": "description: |\n  Write a test\n  for the login page\n",
        "alias": "build: &release\n  type: debug\nset: *release",
        "kubernetes": "kind: Service\nmetadata:\n  name: checkout",
        "escaped": r'{"api\u005fkey_hint":"see portal"}',
        "visibility": '{"password_visible":false}',
        "guest": '{"users":[{"enabled":true,"id":2}]}',
        "header": "Cookie: site=mobile",
        "allow": "Allow: POST, GET",
        "language": "Accept-Language: it",
        "shell": "PASSWORD_REQUIRED=true",
        "comparison": "if password != previous: continue",
        "language_hint": "パスワードのヒント: 町",
        "description": "Lösenord krävs",
        "deployment": "release: rc\nmode: test",
        "example": "Please review the new password requirements.",
        "test": "test_default_token_limit",
        "encoding": "compression: gzip",
    },
}

# Compare against the installed rc2 wheel with the same evaluator.
try:
    from relayvault.configuration import UnsafeConfiguration
except ModuleNotFoundError as exc:
    if exc.name != "relayvault.configuration":
        raise
    UnsafeConfiguration = ReviewRequired

REJECTIONS = (ReviewRequired, UnsafeConfiguration)
FROZEN = "186b11d4a9583cb66e7c0b1309aaec3b9bce78750d5b45de8e0f30c89292c27b"
EXPOSURES = {"full_exposure", "partial_meaningful"}


def labels(marked):
    chunks = marked.split("§")
    assert len(chunks) % 2 == 1
    spans = []
    position = 0
    for i, chunk in enumerate(chunks):
        if i % 2:
            assert chunk.strip()
            spans.append((position, position + len(chunk)))
        position += len(chunk)
    return "".join(chunks), spans


def classify(text, expected, actual):
    """Score positions, including any number of separate replacements per golden span."""
    masked = {i for start, end in actual for i in range(start, end)}
    results = []
    for span in expected:
        meaningful = {i for i in range(*span) if not text[i].isspace()}
        if not meaningful & masked:
            status = "full_exposure"
        elif meaningful - masked:
            status = "partial_meaningful"
        elif set(range(*span)) - masked:
            status = "formatting_only"
        elif span in actual:
            status = "exact"
        elif any(a < span[1] and b > span[0] and (a < span[0] or b > span[1]) for a, b in actual):
            status = "covered_extra"
        else:
            status = "covered_pieces"
        results.append(status)
    return results


def actual_spans(engine, text, masked):
    """Map only emitted tokens back to source offsets, independent of scanner predictions."""
    spans = []
    src = out = 0
    for match in TOKEN_RE.finditer(masked):
        clear = masked[out : match.start()]
        assert text.startswith(clear, src)
        src += len(clear)
        original, count = engine.rehydrate_text("evaluation", match.group())
        assert count == 1 and original and text.startswith(original, src)
        end = src + len(original)
        spans.append((src, end))
        src, out = end, match.end()
    assert masked[out:] == text[src:]
    return spans


def check_review(engine, workspace, text):
    try:
        receipt = engine.commit_checkpoint(workspace, "source", "repair", [], [], {"fixture": text}, [])
    except REJECTIONS:
        return "refused"
    assert receipt["review_required"]
    for export in engine.checkout_handoff, engine.list_checkpoints:
        try:
            export(workspace)
        except ReviewRequired:
            continue
        raise AssertionError(f"unapproved export for {workspace}")
    return "withheld"


def score(engine, review, group, corpus):
    scans, releases, gates = Counter(), Counter(), Counter()
    spans = accepted = recovered = 0
    blocked, alarms, failures = [], [], []
    details = {}
    for name, marked in corpus.items():
        text, expected = labels(marked)
        spans += len(expected)
        row = details[name] = {}
        try:
            hits = [(f.start, f.end) for f in engine.detector.scan(text)]
        except REJECTIONS:
            row["scan"] = ["refused"] * len(expected)
        else:
            row["scan"] = classify(text, expected, hits)
            if not expected and hits:
                alarms.append(name)
        scans.update(row["scan"])
        if group == "operator":
            gates[check_review(review, f"sample-{len(details)}", text)] += 1
        try:
            masked, _ = engine.redact_text("evaluation", text)
        except REJECTIONS:
            row["default"] = "blocked"
            blocked.append(name)
            continue
        accepted += 1
        if engine.rehydrate_text("evaluation", masked)[0].encode() != text.encode():
            failures.append(name)
            continue
        recovered += 1
        positions = actual_spans(engine, text, masked)
        row["default"] = classify(text, expected, positions)
        releases.update(row["default"])
        if not expected and positions and name not in alarms:
            alarms.append(name)
        if group != "operator" and EXPOSURES.intersection(row["default"]):
            failures.append(name)
    return {
        "documents": len(corpus),
        "sensitive_spans": spans,
        "raw_scan_by_span": scans,
        "default_accepted_documents": accepted,
        "default_accepted_spans": releases.total(),
        "default_accepted_by_span": releases,
        "default_blocked_documents": blocked,
        "benign_alarms": alarms,
        "exact_recovery_documents": recovered,
        "operator_unapproved_checkpoints": gates,
        "failures": failures,
        "details": details,
    }


def timings(engine, corpus):
    """Warm, in-process latency. Include masking and vault I/O, exclude restoration."""
    sample = corpus["supported"]["nested_plain"].replace("§", "")
    runs = 11
    results = {}
    for text in (sample, "notes: confirm the selected region\n" * 15000 + sample):
        elapsed = []
        engine.redact_text("timing", text)
        for _ in range(runs):
            start = time.perf_counter_ns()
            engine.redact_text("timing", text)
            elapsed.append((time.perf_counter_ns() - start) / 1e6)
        results[len(text.encode())] = {
            "runs": runs,
            "median_ms": round(statistics.median(elapsed), 3),
            "p95_ms": round(sorted(elapsed)[math.ceil(0.95 * runs) - 1], 3),
        }
    return results


def main():
    if not __debug__:
        raise SystemExit("Run without -O")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reserve", action="store_true", help="Run the second frozen panel")
    reserve = parser.parse_args().reserve
    corpus = RESERVE if reserve else CASES
    expected = "8b2a11b987b589ccd9e5ce7415ce374e893795c32d41ba752e5e20f58b4ed5f1" if reserve else FROZEN
    digest = hashlib.sha256(json.dumps(corpus, sort_keys=True).encode()).hexdigest()
    if digest != expected:
        raise SystemExit("Synthetic holdout changed")
    with tempfile.TemporaryDirectory() as home, patch.dict(os.environ, {"HOME": home}, clear=True):
        engine = RelayVaultEngine(home=Path(home) / "default")
        os.environ["RELAYVAULT_REDACTION_POLICY"] = "review"
        review = RelayVaultEngine(home=Path(home) / "review")
        del os.environ["RELAYVAULT_REDACTION_POLICY"]
        groups = {name: score(engine, review, name, cases) for name, cases in corpus.items()}
        passed = not groups["supported"]["default_blocked_documents"] and not any(
            result["failures"] for result in groups.values()
        )
        print(
            json.dumps(
                {
                    "corpus_sha256": digest,
                    "default_policy": engine.policy,
                    "groups": groups,
                    "redact_text_latency_by_input_bytes": timings(engine, corpus),
                    "gate": "pass" if passed else "fail",
                },
                indent=2,
            )
        )
        return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
