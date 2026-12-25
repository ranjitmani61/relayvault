# Local detection and restoration

## What crosses the boundary

To keep plaintext out of an external model, run the file operations on a trusted host **before** providing any file or task data to an assistant. Do this outside the assistant's shell, transcript and watched workspace. Restrict its file and tool permissions. A checkpoint cannot take back data already seen by a provider. RelayVault does no streaming interception. A value split across calls or fields may escape detection.

1. Work with a protected, disposable UTF-8 copy. Use `preview-file` in a private terminal. The preview can contain missed secrets. Preview markers are non-reversible and preview does not validate token ownership.
2. Run `dehydrate-file` on that copy. For `RELAYVAULT_REDACTION_POLICY=review`, inspect locally first and confirm with `--reviewed`. Supply `--expect-sha256` with the digest of the privately approved input to detect a changed copy. Review the actual resulting bytes before sharing. Retain the approved masked digest separately for recovery.
3. Use a single workspace across clients. Keep tokens intact. Repeated matches of the same kind and exact value in a workspace share an ID. Different classifications or boundaries can yield different IDs. This leaks equality and category.
4. Review the returned content and token placement against a trusted template before local restoration. A legitimate token copied to the wrong field by a model can still resolve. Rehydrate only in an isolated location. Never execute restored model output without independent code review.

The [offline handover demonstration](DEMO.md) uses actual CLI, MCP and REST interfaces. The [security guide](SECURITY.md) explains the separate checkpoint approval and access controls.

For sensitive work, enable `RELAYVAULT_REDACTION_POLICY=review` on all producing and serving processes **before the first write**. Inspect the exact checkpoint locally. If a format, encoding, proposed instruction or remaining value is unclear, withhold approval. Remove that content and inspect a replacement revision. Recheck the intended recipient's permissions. Unknown plaintext can persist in an unapproved checkpoint and in backups. Keep unsupported inputs out of the vault in the first place. Review gates on checkout cannot protect against clients with direct file or process access.

## Scope of recognition

- Credentials include recognizable provider key shapes, selected JWTs, PEM private key blocks, header values after Bearer or Basic, and Token, ApiKey or Bot in Authorization headers. An incomplete private key block consumes the remaining text.
- Contextual assignment rules cover common environment, source, JSON and YAML forms. Examples include `refreshToken`, `AWS_SECRET_ACCESS_KEY`, `AccountKey`, `PWD` and `passphrase`. Escaped quotes, quoted multiline values and common shell references receive special handling. Unquoted booleans and null markers are skipped. A recognized sensitive key in a structured checkpoint artifact map causes its nonempty string value to be vaulted as a whole unless already represented by a single valid token.
- Connection strings with `scheme://user:password@host` mask the password. Usernames, database names, hostnames, query parameters and other details can still be sensitive. These rules do not parse every connection string dialect or handle arbitrary unescaped delimiters reliably.
- Personal data rules include selected Unicode emails, international phone numbers beginning with a plus sign, some parenthesized North American numbers, explicitly labeled US SSNs, Luhn-valid card candidates and validated RFC1918 IPv4 addresses. These patterns do no real-world identity validation.
- Overlapping findings cover the union of their spans. The longest match determines the type, with detector priority breaking ties. Existing tokens are preserved while surrounding matching text is redacted. A scan rejects more than 16,384 candidate spans before merging. The engine's byte limits still apply.
- The uncertainty heuristic runs on the remaining text. Under the default policy it blocks some opaque strings and may also block benign paths. Use workspace-relative paths. Review mode protects those candidates with tokens and gates checkpoint export on local approval.

A scanner cannot deduce a document's business sensitivity. Omit confidential clauses and unnecessary context. Watch for regional identifiers, combining characters, fragmented credentials, unusual quoting, percent encoding, localization, shell expansions and prose. Redacted text can cease to be valid source code, JSON or a usable URI, particularly for originally unquoted values. Verify syntax on a trusted restored fixture. Never use an automated count of zero as permission to disclose.

## RC3 disclosure contract

Use a single UTF-8 document per artifact with ordinary spaces for indentation. Keep the approved original and the exact masked template outside the model environment. These are the tested source forms for a supervised operator. Run [configuration regressions](../tests/test_configuration.py), the [transport drill](../tests/test_disclosure_rc3.py) and the [frozen gate](../scripts/release_holdout.py) with the actual installed package.

| Form | Processing and boundary |
| --- | --- |
| YAML block mappings | At a recognized assignment, cover the plain line and deeper lines, including internal blank lines. Literal and folded indicators keep their syntax and initial indentation. Simple sequence mappings account for the dash. Common anchor and alias syntax is refused even for benign mappings. Never resolve references. Withhold flow collections, complex keys, directives, merges, tags other than the tested block markers, multiline quoted scalars and mixed documents. |
| JSON objects and arrays | Scan the original spelling, decode keys once and retain original escapes and offsets in the encrypted value. Sensitive string contents, numbers and whole composites are masked. Boolean and null literals are structural. Reject duplicate decoded keys, invalid escapes, incomplete recognized documents and excessive structure. Nested documents serialized inside strings, embedded code and nonstandard JSON require manual removal. Masked numbers and containers can leave invalid JSON. |
| Line assignments | See [the label grammar](../relayvault/configuration.py). Include Arabic كلمة المرور and كلمة السر alongside the existing labels below. Cover a complete one-line expression, simple quoted concatenation, trailing backslash or plus continuations and an indented value after an empty assignment. Recognized references and boolean/null markers in environment files can remain. Do not rely on arbitrary source expressions, comments, interpolation, indirect values, alternate Unicode normalization or fragments across fields. |
| Headers | Mask request Cookie pair values, even preferences, and the first pair of Set-Cookie. Preserve ordinary attributes. Refuse ambiguous request pairs and indented cookie continuations. Cover Authorization and Proxy-Authorization, retaining common scheme names, and recognized headers such as X-API-Key and X-Auth-Token. Withhold additional sensitive attributes and nonstandard framing. |
| Encodings | For labeled credentials including CREDENTIAL_B64, PASSWORD_BASE64 and API_KEY_B64 mask the whole value regardless of alphabet or padding. Also cover simple indented data and stringData entries in a single kind: Secret manifest. No base64 expansion, decompression or execution. Remove unlabelled blobs, alternate containers, unknown encodings and arbitrary files before use. |

A document can be rejected conservatively. Correct the source on an operator-only copy and repeat review. Never bypass refusal by removing a label. A configuration scan is limited to 2 MB, 65,536 nonblank rows or JSON values, and 64 JSON nesting levels. A scan can mask adjacent syntax or harmless expressions. It does not retrieve URLs or load YAML objects. Retain the original for comparison. Sensitive prose, personal names, addresses, indirect references and arbitrary encoded values remain operator decisions. Reject them before storage and before either assistant sees the task. Recheck even previously approved historical entries under current policy in an isolated copy.

### Historical configuration coverage in 0.3.0rc2

These are source-text rules with [synthetic regression examples](../tests/test_formats.py). They neither load configuration nor evaluate its contents.

| Input | Treatment | Withhold for additional review |
| --- | --- | --- |
| Simple dotenv and YAML assignments | A recognized key at line start can cover the entire unquoted line value, including spaces, commas and semicolons. | Comments and adjacent expressions can be masked too. Inline or continued expressions can be missed. |
| YAML literal and folded blocks | For a recognized key followed by a block indicator such as `|-` or `>2+`, mask from the first indented text through the last nonblank content line. Keep raw line endings for restoration. | Anchors, aliases, flow mappings, alternate tags and plain multiline scalars. |
| Kubernetes-style YAML | In text with a top-level `kind: Secret`, mask simple indented settings under `data` and `stringData`. Recognized labels such as `dbPassword` also work in snippets. No decoding needed. | Arbitrary encoded blobs, inline objects and mixed documents. The Secret hint can overmatch unrelated maps. |
| JSON | Recognize common sensitive keys with Unicode escapes and scalar string or numeric values. Preserve the original value escapes. | Composite values, unusual key syntax or very long keys. |
| HTTP headers | Mask each nonempty pair value on standard single-line `Cookie` headers, including benign preferences. For `Set-Cookie`, mask the first pair and retain attributes. | Folded headers, nonstandard syntax and sensitive attributes. |
| Labels | Includes `sessionid`, `JSESSIONID`, `PHPSESSID`, `sid`, `contraseña`, `mot de passe`, `Passwort`, `senha`, `пароль`, `पासवर्ड`, `密码`, `密碼` and `パスワード`. | Other terms, regional variants and differences in Unicode normalization. A recognized session name can trigger a false alarm in code. |

### Local organization-specific policy

Set `RELAYVAULT_DETECTORS_FILE` to an administrator-controlled UTF-8 JSON file, e.g.

```json
[
  {"name": "LAB_CASE", "pattern": "LAB-[0-9]{5}"}
]
```

All processes should use the same policy. Restart each one after changes. Use unique, non-sensitive uppercase names starting with a letter, followed by up to 39 uppercase letters, digits or underscores. Built-in names are reserved. A named `value` group selects a subspan. Without special capture names the entire match is used. Use a regular file, no symlink, up to 64 KiB with at most 64 definitions and 2,048 characters per expression. Empty matches or empty selected spans are errors. Changes can cause older checkpoints to be blocked at export. Keep the original encrypted vault and review affected content locally.

Treat custom Python patterns as **trusted administrator code**. Size and count limits cannot guarantee bounded match time. The built-ins use disjoint escape alternatives, [possessive repetition from Python 3.11](https://docs.python.org/3/library/re.html#regular-expression-syntax) and bounded fields to avoid specific backtracking and repeated-scan problems. There is no per-expression timeout. Keep arbitrary expressions out of agent-controlled configuration. Test policy changes in isolated processes with time and memory limits before deployment.

No remote classification service, new model files or runtime dependencies are introduced. A local entity recognizer may help names and addresses, but requires language-specific evaluation, model provenance review, memory and cold-start measurements and offline deployment testing. A future trial should compare it against these rules on separately labeled, consented examples, reporting additional protected spans and benign text lost per language.

## Measured synthetic challenge

The [72-case set](../tests/detection_cases.py) was labeled separately from the original regression corpus before implementing these changes. It targets known weaknesses and guided development. It is neither a blind holdout nor a population sample. Each positive contains one expected secret span. A prediction must match both boundaries exactly. A partial or overlong match counts as a missed span and an extra prediction. The false-positive rate here is the fraction of negative documents with any detection.

| Measurement | Original checkout `16ba671` | `0.3.0rc1` |
| --- | ---: | ---: |
| Exact precision | 12 / 19 (63.16%) | 37 / 40 (92.50%) |
| Exact recall | 12 / 44 (27.27%) | 37 / 44 (84.09%) |
| Benign documents flagged | 3 / 28 (10.71%) | 3 / 28 (10.71%) |
| Default policy blocks | 2 | 0 |
| Byte-exact round trips among accepted cases | 70 / 70 | 72 / 72 |
| Median scan time, all 72 documents | 0.577 ms | 0.763 ms |
| p95 scan time, all 72 documents | 0.589 ms | 0.798 ms |

The broader rules cost time on these short examples. Timing used 31 in-process passes on Apple M1, macOS 15.7.5 arm64, CPython 3.12.16 with the default detectors. The timer covered `Detector.scan` only. It excluded policy, storage, encryption and process startup. A successful round trip includes unchanged text, even when the detector missed a secret. The [regression tests](../tests/test_detection.py) separately exercise exact replacement, preview, export, stable token reuse, restoration, overlapping matches and 120 seeded JSON values with escaping.

**Historical failures.** The seven rc1 misses were a name, street, internal lab ID, confidential clause, Spanish password label, fragmented key and an unlabeled weak password. Both versions flagged an environment lookup and “basic guide”. The original also flagged a Python comparison. The candidate instead flags an access-token variable reference. Baseline boundary mistakes affected a MongoDB URL, a refresh form, a backslash-containing dotenv value and a key ending in a hyphen. The original uncertainty policy blocked the Azure storage and short-JWT examples. The candidate recognized both. The older 26-positive, 17-negative [regression corpus](../tests/redaction_corpus.py) separately recorded zero misses and zero benign alarms under its less strict containment scoring.

**0.3.0rc2 development checks.** The same set gave 38/41 exact precision and 38/44 exact recall. The Spanish example now passed. Six values remained fully exposed, none partially exposed, three of 28 benign documents triggered alarms and all 72 documents round-tripped. A separate replay of the 24 positive examples from the rc1 audit gave 22 exact, one fully covered with extra text (whole private-key block), zero partial and one fully exposed (unstructured name). All 24 recovered exactly after compact checkout. These examples informed the changes and count as regression evidence only.

The evaluator records exact boundaries separately from accepted exposure. It compares labeled source positions with the union of detected spans and also checks for the entire labeled value in the transformed text. Partial coverage leaves at least one original character unmasked. A full literal occurrence elsewhere can also trigger a full-exposure result. A policy block produces no shareable output and counts separately. Evaluate new workloads on a separate frozen set before claiming protection.

### Reproduce

From the checkout with development dependencies installed, run the commands below. The evaluator clears RelayVault-specific environment settings, uses temporary vaults and prints counts, timing and all failure labels. For baseline comparison, use the same script and corpus against the original package source.

```bash
PYTHONPATH="$PWD" python scripts/detection_eval.py
python scripts/redaction_report.py
python -m pytest -q tests/test_detection.py tests/test_formats.py
```

```python
import os
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory() as old:
    archive = subprocess.check_output(["git", "archive", "16ba671", "relayvault"])
    subprocess.run(["tar", "-xf", "-", "-C", old], input=archive, check=True)
    for root in (old, os.getcwd()):
        subprocess.run(
            [sys.executable, "scripts/detection_eval.py"], env=dict(os.environ, PYTHONPATH=root), check=True
        )
```

See [baseline counts and failure labels](evidence/base-detection.json) and [rc1 outcomes](evidence/candidate-detection.json) for the historical run.

### Historical RC2 synthetic challenge

The [22-document set](../scripts/heldout.py) was withheld from the detector implementer until the rules were frozen. Run `python -I scripts/heldout.py` after installation. Of 16 marked spans, ten matched exactly and three only partially. Two partials left only leading YAML indentation. A split expression exposed part of its value. Three spans had no coverage. Default policy blocked one of these, an encoded environment value, while the Arabic label and prose remained visible. One of six benign documents triggered a finding, a cookie preference. All 21 accepted inputs restored exactly. This is a targeted sample from the development team, with no independent population estimate. Future tuning requires a new holdout. Plain multiline YAML and anchored blocks can reveal continuation lines. Omit these from sensitive handoffs.
