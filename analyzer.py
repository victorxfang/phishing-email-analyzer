"""Offline triage for one RFC 5322 message."""
import argparse
from email import policy
from email.parser import BytesParser
import hashlib
from html.parser import HTMLParser
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import urlsplit


MAX_BYTES = 2 * 1024 * 1024
MAX_PARTS = 100
URL = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)
ADDRESS = re.compile(r"(?<![\w.%+-])[\w.%+-]{1,64}@[\w.-]{1,253}\.[a-z]{2,63}(?![\w.-])", re.I)
METHOD = re.compile(r"^\s*(spf|dkim|dmarc)(?:/\d+)?\s*=\s*([a-z]+)\b", re.I)
FAILED = {"fail", "softfail", "permerror"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly"}
RISKY = {"exe", "scr", "bat", "cmd", "com", "js", "vbs", "ps1", "msi",
         "lnk", "hta", "iso", "docm", "xlsm", "zip"}
URGENCY = re.compile(r"\b(?:urgent|immediately|act now|final notice|within \d+ hours?)\b", re.I)
CREDENTIALS = re.compile(r"\b(?:password|credentials|verify (?:your )?account|sign in|otp)\b", re.I)


def safe(value):
    """Produce printable ASCII with no raw Markdown delimiters or active URLs."""
    value = re.sub(r"(?i)https(?=://)", lambda m: "hxxps" if len(m[0]) == 5 else "hxxp", value)
    value = value.replace(".", "[.]").replace("@", "[@]")
    return "".join(
        char if 32 <= ord(char) < 127 and char not in "<>" + chr(96)
        else f"\\u{ord(char):04x}" if ord(char) <= 0xffff
        else f"\\U{ord(char):08x}" for char in value
    )


def host(url):
    try:
        parsed = urlsplit(url if url.startswith("//") or "://" in url else "//" + url)
        name = parsed.hostname
        return name.lower().rstrip(".") if name else ""
    except ValueError:
        return ""


class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.body = []
        self.links = []
        self.label = None
        self.href = ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.handle_endtag("a")
            self.href = dict(attrs).get("href") or ""
            self.label = []

    def handle_endtag(self, tag):
        if tag == "a" and self.label is not None:
            self.links.append((self.href, "".join(self.label)))
            self.label = None

    def handle_data(self, data):
        self.body.append(data)
        if self.label is not None:
            self.label.append(data)


def analyze(data, trusted_authserv=None):
    if len(data) > MAX_BYTES:
        raise ValueError(f"message exceeds {MAX_BYTES} bytes")

    findings = {}
    indicators = {"addresses": set(), "urls": set()}
    authentication = []
    attachments = []
    warnings = set()

    def add(code, points, evidence):
        findings.setdefault(code, {
            "rule": code, "points": points, "evidence": safe(evidence[:240]),
        })

    def inspect_url(url):
        name = host(url)
        if not name:
            return
        if len(indicators["urls"]) < 100:
            indicators["urls"].add(safe(url[:512]))
        try:
            ipaddress.ip_address(name)
        except ValueError:
            pass
        else:
            add("ip_address_url", 2, url)
        if any(label.startswith("xn--") for label in name.split(".")):
            add("punycode_url", 2, url)
        if name in SHORTENERS:
            add("shortened_url", 1, url)

    try:
        message = BytesParser(policy=policy.default).parsebytes(data)
        addresses = {}
        for header in ("From", "Reply-To", "Return-Path"):
            try:
                items = message.get_all(header, [])
                for item in items:
                    if getattr(item, "defects", ()):
                        warnings.add("Some address headers are malformed.")
                    for match in ADDRESS.finditer(str(item)):
                        if len(indicators["addresses"]) >= 100:
                            break
                        mailbox = match[0]
                        indicators["addresses"].add(safe(mailbox[:254]))
                    if header not in addresses:
                        if header == "Return-Path":
                            match = re.fullmatch(r"\s*<([^<>]+)>\s*", str(item))
                            if match and ADDRESS.fullmatch(match[1]):
                                addresses[header] = match[1]
                        else:
                            for mailbox in item.addresses:
                                if not mailbox.username or not mailbox.domain:
                                    continue
                                addresses.setdefault(header, mailbox.addr_spec)
                                if header == "From":
                                    for claimed in ADDRESS.findall(mailbox.display_name):
                                        if claimed.casefold() != mailbox.addr_spec.casefold():
                                            add("misleading_display_name", 2, f"{claimed} vs {mailbox.addr_spec}")
            except (ValueError, IndexError, AttributeError, AssertionError, RecursionError):
                warnings.add("Some address headers could not be parsed.")

        sender = addresses.get("From", "")
        for header, rule, points in (
            ("Reply-To", "reply_to_domain_mismatch", 2),
            ("Return-Path", "return_path_domain_mismatch", 1),
        ):
            other = addresses.get(header, "")
            if sender and other and sender.rsplit("@", 1)[-1].casefold() != other.rsplit("@", 1)[-1].casefold():
                add(rule, points, f"{sender} vs {other}")

        for key, value in message.raw_items():
            if key.lower() != "authentication-results":
                continue
            # shortcut: common authserv-id and result syntax, upgrade for RFC extensions.
            fields = re.finditer(r'\\.|["();]|[^\\"();]+', value)
            segments = [[]]
            depth = 0
            quoted = False
            for token in fields:
                chunk = token[0]
                if depth:
                    depth += (chunk == "(") - (chunk == ")")
                elif chunk == '"':
                    quoted = not quoted
                    if quoted:
                        segments[-1].append(" ")
                elif not quoted:
                    if chunk == "(":
                        depth = 1
                        segments[-1].append(" ")
                    elif chunk == ";":
                        segments.append([])
                    else:
                        segments[-1].append(chunk)
            service, *results = ("".join(segment) for segment in segments)
            service = service.strip()
            trusted = bool(trusted_authserv and service.casefold() == trusted_authserv.casefold())
            for field in results:
                match = METHOD.match(field)
                if match:
                    method, result = (part.lower() for part in match.groups())
                    if len(authentication) < 100:
                        authentication.append({
                            "authserv_id": safe(service[:200]), "method": method,
                            "result": safe(result[:40]), "trusted": trusted,
                        })
                    if trusted and result in FAILED:
                        add(f"{method}_failure", 3 if method == "dmarc" else 2, result)

        subject = str(message.get("Subject", ""))
        for index, part in enumerate(message.walk()):
            if index == MAX_PARTS:
                warnings.add("MIME inspection stopped at 100 parts.")
                break
            if part.defects:
                warnings.add("The message contains malformed MIME or headers.")
            try:
                filename = part.get_filename()
                if part.is_multipart():
                    if filename or part.get_content_disposition() == "attachment":
                        warnings.add("A multipart attachment has no decoded byte hash.")
                    continue
                payload = part.get_payload(decode=True) or b""
                if part.defects:
                    warnings.add("The message contains malformed MIME or headers.")
                if filename or part.get_content_disposition() == "attachment":
                    name = filename or "(unnamed)"
                    attachments.append({"name": safe(name[:240]), "bytes": len(payload),
                                        "sha256": hashlib.sha256(payload).hexdigest()})
                    extensions = name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].rstrip(". ").lower().split(".")
                    if len(extensions) > 1 and extensions[-1] in RISKY:
                        add("risky_attachment_extension", 3, name)
                        if len(extensions) > 2 and extensions[-2]:
                            add("double_attachment_extension", 2, name)
                    continue
                if part.get_content_type() not in {"text/plain", "text/html"}:
                    continue
                charset = part.get_content_charset() or "utf-8"
                try:
                    body = payload.decode(charset, errors="replace")
                except (LookupError, UnicodeError):
                    body = payload.decode("utf-8", errors="replace")
                    warnings.add("A text part used an unsupported charset.")
                if part.get_content_type() == "text/html":
                    parser = Links()
                    parser.feed(body)
                    parser.close()
                    parser.handle_endtag("a")
                    body = " ".join(parser.body)
                    for href, label in parser.links:
                        if re.match(r"(?i)^(https?://|//)", href.strip()):
                            inspect_url(href.strip())
                            visible = label.strip()
                            match = URL.match(visible)
                            if not match:
                                match = re.fullmatch(r"[\w-]+(?:\.[\w-]+)+(?::\d+)?(?:/\S*)?", visible)
                            if match and host(match[0]) and host(href.strip()) and host(match[0]) != host(href.strip()):
                                add("link_host_mismatch", 3, f"{match[0]} vs {href.strip()}")
                for match in URL.finditer(body):
                    inspect_url(match[0].rstrip(".,;!)"))
                for match in ADDRESS.finditer(body):
                    if len(indicators["addresses"]) >= 100:
                        break
                    indicators["addresses"].add(safe(match[0][:254]))
                for pattern, rule in ((URGENCY, "urgency_language"), (CREDENTIALS, "credential_language")):
                    if match := pattern.search(body):
                        add(rule, 1, match[0])
            except (ValueError, LookupError, IndexError, AttributeError, AssertionError, RecursionError):
                warnings.add("A malformed MIME part could not be inspected.")
        for pattern, rule in ((URGENCY, "urgency_language"), (CREDENTIALS, "credential_language")):
            if match := pattern.search(subject):
                add(rule, 1, match[0])
    except (ValueError, LookupError, IndexError, AttributeError, AssertionError, RecursionError):
        warnings.add("Message parsing failed. Results are incomplete.")

    score = sum(item["points"] for item in findings.values())
    verdict = "high risk" if score >= 7 else "suspicious" if score >= 3 else "low risk"
    return {
        "score": score, "verdict": verdict, "findings": list(findings.values()),
        "authentication": authentication, "attachments": attachments,
        "indicators": {key: sorted(values)[:100] for key, values in indicators.items()},
        "warnings": sorted(warnings),
    }


def render(report, output_format):
    if output_format == "json":
        return json.dumps(report, ensure_ascii=True, indent=2)

    lines = [f"Verdict: {report['verdict']} (score {report['score']})", "", "Findings"]
    lines.extend(f"+{item['points']} {item['rule']}: {item['evidence']}" for item in report["findings"])
    if not report["findings"]:
        lines.append("None")
    lines.extend(["", "Authentication"])
    for item in report["authentication"]:
        trust = "trusted" if item["trusted"] else "untrusted"
        lines.append(f"{item['method']}={item['result']} ({trust}: {item['authserv_id']})")
    if not report["authentication"]:
        lines.append("None")
    lines.extend(["", "Attachments"])
    for item in report["attachments"]:
        lines.append(f"{item['name']} ({item['bytes']} bytes) SHA256 {item['sha256']}")
    if not report["attachments"]:
        lines.append("None")
    for label in ("addresses", "urls"):
        lines.extend(["", f"Indicators ({label})", *(report["indicators"][label] or ["None"])])
    if report["warnings"]:
        lines.extend(["", "Warnings", *report["warnings"]])
    body = "\n".join(lines)
    if output_format == "markdown":
        fence = chr(96) * 3
        return f"# Email analysis\n\n{fence}text\n{body}\n{fence}"
    return body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("message", type=Path, help="local .eml file")
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    parser.add_argument("--trusted-authserv", metavar="ID",
                        help="score results from this authenticated receiving service")
    args = parser.parse_args()
    try:
        with args.message.open("rb") as source:
            data = source.read(MAX_BYTES + 1)
        report = analyze(data, args.trusted_authserv)
    except OSError:
        parser.exit(2, "error: could not read the input file\n")
    except ValueError as error:
        parser.exit(2, f"error: {error}\n")
    print(render(report, args.format))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
