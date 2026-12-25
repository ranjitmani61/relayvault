"""Frozen synthetic challenge. One marked span per positive. No tuning on this set."""

import json
import os
import tempfile
from pathlib import Path

from relayvault.engine import RelayVaultEngine, ReviewRequired

CORPUS = {
    "clip": "client_secret: |\n§  tulip\n  hawthorn§\nnext: safe",
    "fold": "password: >- # fixture\r\n§    cold sky\r\n    blue§\r\n",
    "cookie": "Cookie: theme=dark; SID=§ember-red§; mode=1",
    "cookie_header": "Set-Cookie: sessionid=§october31§; Secure; HttpOnly",
    "cookie_opaque": "Cookie: auth_session=§unicorn_12§",
    "escape": r'{"pass\u0077ord":"§rose\u0020petal§"}',
    "nested": r'{"db":[{"api\u005fkey":"§short7§"}]}',
    "spanish": "contraseña: §bosque98§",
    "portuguese": "senha=§brisa55§",
    "chinese": "密码: §月光石§",
    "arabic": "كلمة المرور: §مفتاح§",
    "encoded": "kind: Secret\ndata:\n  config.ini: §c2FtcGxlPXR1bGlw§\n",
    "encoded_env": "CREDENTIAL_B64=§Z3JlZW4tZmllbGQ=§",
    "free_text": "The phrase for the drill is §stone fence§.",
    "dsn": "postgresql://operator:§sea%23shell§@localhost:5432/sandbox",
    "split": 'PASSWORD="§winter" + "garden§"',
    "benign_1": "theme: |\n  sky\n  sea",
    "benign_2": "Cookie: theme=light",
    "benign_3": "password_hint = use the team manager",
    "benign_4": '{"password_required": true}',
    "benign_5": "public_url=https://example.org",
    "benign_6": "data:\n  label: short",
}


def evaluate(engine):
    results = {}
    for key, raw in CORPUS.items():
        text = raw.replace("§", "")
        hits = [(f.start, f.end) for f in engine.detector.scan(text)]
        if "§" in raw:
            a, b = raw.index("§"), raw.rindex("§") - 1
            overlap = sum(any(i <= n < j for i, j in hits) for n in range(a, b))
            kind = (
                "exact"
                if (a, b) in hits
                else "covered"
                if overlap == b - a
                else "partial"
                if overlap
                else "exposed"
            )
        else:
            kind = "alarm" if hits else "clear"
        try:
            masked, _ = engine.redact_text("blind", text)
            outcome = "restored" if engine.rehydrate_text("blind", masked)[0] == text else "lost"
        except ReviewRequired:
            outcome = "blocked"
        results[key] = [kind, outcome]
    return results


if __name__ == "__main__":
    for key in list(os.environ):
        if key.startswith("RELAYVAULT_"):
            del os.environ[key]
    with tempfile.TemporaryDirectory() as home:
        print(json.dumps(evaluate(RelayVaultEngine(home=Path(home))), indent=2))
