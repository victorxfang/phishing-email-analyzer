# Phishing Email Analyzer

[![CI](https://github.com/victorxfang/phishing-email-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/victorxfang/phishing-email-analyzer/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

Triage a local `.eml` file with Python 3.11+ and only the standard library. The report shows why the message scored as it did and provides defanged addresses and URLs plus attachment SHA-256 hashes for investigation.

## Install

```powershell
python -m pip install git+https://github.com/victorxfang/phishing-email-analyzer
phishing-analyzer message.eml --format markdown
```

CI runs the test suite on Ubuntu and Windows with Python 3.11, 3.12 and 3.13, then installs the package and runs the `phishing-analyzer` command.

## Run from a clone

Run these PowerShell commands from the repository root with Python 3.12 on PATH.

```powershell
python --version
python analyzer.py examples/benign.eml
python analyzer.py examples/suspicious.eml --trusted-authserv mx.example.net
python analyzer.py examples/suspicious.eml --format markdown | Set-Content -Encoding ascii report.md
python analyzer.py examples/suspicious.eml --format json | Set-Content -Encoding ascii report.json
Get-Content report.md -TotalCount 4
Get-Content report.json -Raw | ConvertFrom-Json | Select-Object score, verdict
python -m unittest -v
```

The console commands produced the following excerpts with Python 3.12.6.

```text
Verdict: low risk (score 0)
Verdict: high risk (score 26)
+3 link_host_mismatch: hxxps://example[.]com/login vs hxxps://192[.]0[.]2[.]10/login
invoice[.]pdf[.]exe (6 bytes) SHA256 5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
```

The Markdown preview shows `Verdict: high risk (score 19)`, and the JSON query returns `19 high risk`. Both exports use the default trust setting. The test suite reports `Ran 8 tests` and `OK`. It covers both fixtures, authentication provenance, malformed input, the byte limit, output escaping, and CLI JSON parsing.

## Method and scoring

The analyzer parses MIME, compares sender identities and link hosts, searches decoded subject and message text for common prompts, and hashes attachment payloads after transfer decoding. The suspicious fixture contains reserved example domains, the documentation IP `192.0.2.10`, and a six-byte `hello` payload with a newline.

| Signal | Points |
| --- | ---: |
| Reply-To domain differs from From | 2 |
| Return-Path domain differs from From | 1 |
| From display name contains a different email address | 2 |
| Trusted SPF or DKIM failure | 2 each |
| Trusted DMARC failure | 3 |
| Displayed URL or domain differs from its HTML link target | 3 |
| URL uses an IP address or a punycode label | 2 each |
| URL uses a known shortener | 1 |
| Urgency language or credential language | 1 each |
| Risky attachment extension | 3 |
| Second extension before a risky attachment extension | 2 |

Each rule contributes points once per message. The verdict is low risk at 0–2, suspicious at 3–6, and high risk at 7 or more. Defanging changes HTTP schemes to `hxxp` or `hxxps`, dots to `[.]`, and at signs to `[@]`. Reports escape control and non-ASCII characters, and Markdown puts email-derived output inside a fenced code block. The tool performs no network calls. Attachment payloads are decoded in memory for hashing and never written, opened, or executed.

## Trusted Authentication-Results

SPF, DKIM, and DMARC values are claims carried in the email. Their default weight is zero. Supply `--trusted-authserv` only for an export whose receiving gateway removed incoming headers that claim its service ID and wrote its own results. A matching ID alone provides no proof of origin. The option matches the receiving service ID case-insensitively. It scores `fail`, `softfail`, and `permerror`. The synthetic example explicitly opts in to show how these points affect the verdict.

## Troubleshooting

- **Score 19 instead of 26 for the suspicious fixture.** The CLI showed `spf=fail`, `dkim=fail`, and `dmarc=fail` as untrusted without the optional flag. Those three claims account for the seven-point difference.
- **Unsupported charset or malformed MIME warning.** The unknown-charset test confirms a UTF-8 fallback with replacement characters. The malformed MIME test confirms a warning. Treat a warning as a sign that some evidence may be missing.
- **Message exceeds 2097152 bytes.** The size-limit test confirms the analyzer rejects an oversized message. The CLI exits with code 2 for an unreadable or oversized input.

## Limitations and final thoughts

The report reflects heuristic evidence. Mailing lists and legitimate senders can use separate reply or bounce domains. The analyzer compares literal hosts and does not calculate organizational domains, render CSS, follow redirects, resolve DNS, verify signatures, or inspect archived files or images. It checks common authentication header syntax and a small shortener list. It caps MIME inspection at 100 parts and shows up to 100 entries per indicator type. Multipart attachments lack a decoded byte hash.

Use the findings as a triage starting point. The strongest clue in the suspicious fixture is the visible account link pointing to a different host. The attachment hash identifies the bytes for comparison, while the filename contributes to the risk score.
