"""Labeled synthetic scanner cases independent of the original regression set.

Brackets delimit the one expected secret span in each positive. Unsupported
categories deliberately stay in the denominator to expose blind spots.
"""

SENSITIVE = {
    "dsn-async": "DATABASE_URL=postgresql+asyncpg://app:⟦s%40mpl3!⟧@db.example.org:5432/main",
    "dsn-mongo": "mongodb+srv://robot:⟦mango-pear⟧@cluster.invalid/test",
    "dsn-empty-user": "redis://:⟦peach⟧@cache:6379/0",
    "dsn-unicode": "jdbc:mysql://guest:⟦東京猫⟧@host/db",
    "dsn-odbc": "Server=db;UID=alice;PWD=⟦te4pot⟧;Encrypt=yes",
    "azure-storage": "AccountName=archive;AccountKey=⟦YmFzZTY0c2FtcGxl==⟧;EndpointSuffix=example",
    "refresh-json": '{"refreshToken":"⟦rff-987⟧","ttl":60}',
    "access-js": "const accessToken = '⟦jasmine⟧';",
    "passphrase-yaml": "passphrase: ⟦雨の後⟧",
    "refresh-form": "grant_type=refresh_token&refresh_token=⟦rff-432⟧&client_id=mobile",
    "provider-camel": 'const clientSecret = "⟦vélo vert⟧";',
    "auth-cookie-label": "authToken: ⟦123xyz⟧",
    "env-aws": "AWS_SECRET_ACCESS_KEY=⟦our-local-example-not-a-valid-key⟧",
    "quoted-unicode": 'db_password="⟦雪 ❄️⟧"',
    "escaped-quote": r'PASSWORD="⟦demo\"remark⟧"',
    "dotenv-path": r"PASSWORD=⟦m\z!2026⟧",
    "shell-fallback": "token=⟦${TOKEN:-sample}⟧",
    "angle-value": 'password="⟦<warm_milk>⟧"',
    "dotenv-crlf": "PASSWORD=⟦夜空⟧\r\n",
    "broken-quote": 'PASSWORD="⟦unclosed⟧',
    "header-bearer": "Authorization: bearer ⟦demo~ab/12+==⟧",
    "header-basic": "proxy-authorization: Basic ⟦ZXhhbXBsZTpkZW1v⟧",
    "jwt-short": "cookie: jwt=⟦eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.abcdefgh_0123456789-⟧",
    "stripe": "charge via ⟦" + "rk_" + "test_" + "x2" * 15 + "⟧.",
    "provider-suffix": "read ⟦sk-proj-" + "x2" * 15 + "-⟧ now",
    "pem-private": "⟦-----BEGIN EC PRIVATE KEY-----\r\nZmFrZQ==\r\n-----END EC PRIVATE KEY-----⟧\r\n",
    "pem-interrupted": "⟦-----BEGIN OPENSSH PRIVATE KEY-----\nZHVtbXk=⟧",
    "phone-international": "Bitte wählen Sie ⟦+49 30 1234 5678⟧.",
    "phone-compact": "SMS ⟦+12025550129⟧",
    "phone-domestic": "Call ⟦(202) 555-0129⟧",
    "phone-japan": "電話 ⟦+81-3-1234-5678⟧",
    "email-localized": "收件人 ⟦用户@例子.测试⟧。",
    "email-latin": "c/o ⟦élève+équipe@école.example⟧",
    "email-file": "⟦dev-team+test@project.invalid⟧",
    "private-ip": "connect  ⟦172.16.42.2⟧:443",
    "card-hyphen": "card ⟦4111-1111-1111-1111⟧",
    "contextual-ssn": "SSN: ⟦000-12-3456⟧",
    "name": "Reviewer ⟦Hana Example⟧",
    "street": "Ship to ⟦9 Fictional Lane⟧",
    "internal": "Incident ⟦LAB-09183⟧ opened",
    "sensitive-clause": "⟦This acquisition is confidential⟧.",
    "local-language-key": "contraseña: ⟦naranja⟧",
    "fragmented": "k = ⟦'sk-' + 'abcdefg'⟧",
    "loose-secret": "here is ⟦pass123⟧",
}
BENIGN = {
    "env": 'api_key = "${ENV_KEY}"',
    "shell": "PASSWORD=$ENV_PASSWORD",
    "template": "token=${VARIABLE}",
    "json": '{"clientSecret": null}',
    "reference": "password = os.getenv('PASSWORD')",
    "variable": "const accessToken = session.token;",
    "empty": 'password=""',
    "key-name": "Do not forget to rotate the API key.",
    "expression": "if password == expected:",
    "basic-prose": "Read the basic guide.",
    "date": "2026-07-14 08:02:11",
    "sum": "delta = +12345",
    "semver": "v10.11.12",
    "public-ip": "172.15.254.1",
    "ipv6": "2001:db8::1",
    "url": "postgresql://db.example.org:5432/archive",
    "ssh": "git@localhost:repo",
    "id": "EMP-012345",
    "digest": "0123456789abcdef" * 4,
    "credit": "4111111111111112",
    "ticket": "fix-000-12-3456",
    "phone-fragment": "+49-30",
    "quote": "He said, “記録を確認してください。”",
    "prose": "Ceci est une note de maintenance.",
    "code": "def issue_token(user_id: int) -> str:",
    "copyright": "2025–2026",
    "language": "Мне нужно проверить журнал.",
    "markdown": "[documentation](https://example.invalid/docs#password)",
}


def cases():
    for label, marked in SENSITIVE.items():
        before, tail = marked.split("⟦")
        secret, after = tail.split("⟧")
        yield label, before + secret + after, (len(before), len(before) + len(secret))
    for label, text in BENIGN.items():
        yield label, text, None
