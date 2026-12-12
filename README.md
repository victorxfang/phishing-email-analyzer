# Phishing Email Analyzer

[![CI](https://github.com/victorxfang/phishing-email-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/victorxfang/phishing-email-analyzer/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![MITRE ATT&CK T1566](https://img.shields.io/badge/MITRE%20ATT%26CK-T1566-red)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

A command-line triage tool for reported phishing emails. Give it a `.eml` file and it explains, rule by rule, why the message looks suspicious. It produces a scored verdict and extracts defanged indicators of compromise (IOCs) and attachment hashes, ready to paste into a ticket or a threat-intel lookup.

## Overview

Users report suspicious emails every day, and a Tier 1 analyst has to decide quickly whether each one is a real threat. That means reading raw headers, comparing sender identities, hovering over links and hashing attachments by hand. This tool automates those first checks, so the analyst starts from evidence instead of a raw `.eml` file.

## Goals and scope

**Goals**

- Score a single email with transparent, explainable rules; every point comes with the evidence that triggered it.
- Extract IOCs (URLs, email addresses, SHA-256 attachment hashes) in a safe, defanged form.
- Treat the email as hostile input: no network calls, no attachment execution, no unescaped output.
- Output text for the console, Markdown for tickets, and JSON for automation.

**Out of scope**

- DNS lookups to re-verify SPF/DKIM/DMARC, or cryptographic DKIM signature checks.
- URL detonation, sandboxing or reputation lookups. The extracted IOCs are meant to be fed into those tools.
- Mailbox integration. The input is an exported `.eml` file.

## How it works

```mermaid
flowchart LR
    eml[".eml file<br/>(max 2 MB)"] --> parse["MIME parser<br/>(email.policy.default)"]
    parse --> hdr["Header checks<br/>From / Reply-To / Return-Path<br/>Authentication-Results"]
    parse --> body["Body checks<br/>HTML link text vs href,<br/>IP / punycode / shortener URLs,<br/>urgency + credential wording"]
    parse --> att["Attachment checks<br/>SHA-256 in memory,<br/>risky + double extensions"]
    hdr & body & att --> score["Rule scoring<br/>(each rule counts once)"]
    score --> out["Verdict + evidence<br/>defanged IOCs<br/>text / Markdown / JSON"]
```

## Technologies

Python 3.11+ standard library only (`email`, `html.parser`, `hashlib`, `ipaddress`, `urllib.parse`, `argparse`), `unittest`, and GitHub Actions CI on Ubuntu and Windows across Python 3.11 to 3.13.

## Install

```powershell
python -m pip install git+https://github.com/victorxfang/phishing-email-analyzer
phishing-analyzer message.eml --format markdown
```

## Usage

```powershell
phishing-analyzer examples/suspicious.eml                                 # console report
phishing-analyzer examples/suspicious.eml --format json > report.json     # for automation
phishing-analyzer examples/suspicious.eml --format markdown > report.md   # for a ticket
phishing-analyzer examples/suspicious.eml --trusted-authserv mx.example.net
```

From a clone you can run `python analyzer.py ...` with the same arguments.

## Sample output

Real output for the bundled synthetic sample, using reserved example domains and a documentation IP. The receiving gateway is marked as trusted:

```text
Verdict: high risk (score 26)

Findings
+2 misleading_display_name: team[@]example[.]com vs sender[@]example[.]org
+2 reply_to_domain_mismatch: sender[@]example[.]org vs help[@]example[.]net
+1 return_path_domain_mismatch: sender[@]example[.]org vs bounce[@]example[.]com
+2 spf_failure: fail
+2 dkim_failure: fail
+3 dmarc_failure: fail
+2 ip_address_url: hxxps://192[.]0[.]2[.]10/login
+3 link_host_mismatch: hxxps://example[.]com/login vs hxxps://192[.]0[.]2[.]10/login
+2 punycode_url: hxxps://xn--bcher-kva[.]example[.]net/
+1 urgency_language: immediately
+1 credential_language: password
+3 risky_attachment_extension: invoice[.]pdf[.]exe
+2 double_attachment_extension: invoice[.]pdf[.]exe

Attachments
invoice[.]pdf[.]exe (6 bytes) SHA256 5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
```

Without `--trusted-authserv` the same message scores 19: the SPF/DKIM/DMARC claims are shown but not scored (see below). The benign sample scores 0.

## Detection rules and scoring

| Signal | Points | MITRE ATT&CK |
| --- | ---: | --- |
| Reply-To domain differs from From | 2 | T1566 Phishing |
| Return-Path domain differs from From | 1 | T1566 Phishing |
| From display name contains a different email address | 2 | T1656 Impersonation |
| Trusted SPF or DKIM failure | 2 each | T1566 Phishing |
| Trusted DMARC failure | 3 | T1566 Phishing |
| Displayed URL or domain differs from its HTML link target | 3 | T1566.002 Spearphishing Link |
| URL uses an IP address or a punycode label | 2 each | T1566.002 Spearphishing Link |
| URL uses a known shortener | 1 | T1566.002 Spearphishing Link |
| Urgency language or credential language | 1 each | T1598 Phishing for Information |
| Risky attachment extension | 3 | T1566.001 Spearphishing Attachment |
| Second extension before a risky attachment extension | 2 | T1036.007 Double File Extension |

Each rule contributes points once per message. The verdict is **low risk** at 0–2, **suspicious** at 3–6 and **high risk** at 7 or more.

## Trusting Authentication-Results

SPF, DKIM and DMARC results are just headers, and an attacker can write their own. By default they are reported but given zero weight. Pass `--trusted-authserv <id>` only when your own receiving gateway strips incoming headers that claim its ID and writes its own results. The tool then scores `fail`, `softfail` and `permerror` from that service alone, matching the ID case-insensitively. Results from any other service stay unscored, as the tests verify.

## Security considerations

The email is treated as attacker-controlled input:

- **No network access.** Nothing is fetched or resolved.
- **Attachments are hashed in memory**, never written to disk, opened or executed.
- **Bounded work.** Input is capped at 2 MB, with at most 100 MIME parts, 100 IOCs per type and 100 authentication results.
- **Safe output.** IOCs are defanged (`hxxps`, `[.]`, `[@]`). Control and non-ASCII characters are escaped, so a malicious filename cannot inject terminal escape codes or Markdown/HTML into a ticket. The tests cover this with a hostile filename.
- **Malformed input** produces warnings instead of crashes, so a partial result is never mistaken for a clean one.

## Testing

```powershell
python -m unittest -v
```

The 8 tests cover the benign and suspicious samples, trusted versus untrusted authentication results (including nested comments and other services' headers), shortener detection, hostile output escaping in all three formats, malformed MIME, unknown charsets, the size limit, and the CLI's JSON output. CI runs them on Ubuntu and Windows with Python 3.11, 3.12 and 3.13, then installs the package and runs the `phishing-analyzer` command.

## Troubleshooting

- **Score 19 instead of 26 for the suspicious sample.** Without `--trusted-authserv`, the three authentication failures (7 points) are shown but not scored.
- **"Unsupported charset" or "malformed MIME" warning.** The text falls back to UTF-8 with replacement characters. Treat the warning as a sign that some evidence may be missing.
- **"message exceeds 2097152 bytes".** The CLI rejects oversized input and exits with code 2, the same as for an unreadable file.

## Limitations and future work

- Domain comparison is exact, so `mail.example.com` and `example.com` count as different. Next step: compare registrable domains using the Public Suffix List.
- No lookalike-domain detection yet, such as `examp1e.com` or homoglyphs beyond punycode.
- Language rules are English keyword lists. They give a weak signal on purpose (1 point each).
- One message per run. A batch mode over a folder of exports is planned.

## Lessons learned

- **Header results are claims, not facts.** Scoring SPF/DKIM/DMARC only from a trusted receiving gateway was the most important design decision. Without it, an attacker could make a phish look clean by adding `spf=pass`.
- **Output is an attack surface too.** A filename like ``evil\x1b[31m```<img>.exe`` can corrupt a terminal or a Markdown ticket, so every email-derived string is escaped before it is printed.

## License

MIT
