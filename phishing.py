
# AI-assisted code: JRBA Task 3
# Phishing email analysis and IOC extraction

import os
import re
import csv
import glob
import email
import hashlib

from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

import sec_utils

TRUSTED = "sembaruthi.example"
BRAND = "sembaruthi"

URL_PATTERN = re.compile(r"""https?://[^\s"'<>]+""", re.I)

SUSPICIOUS_EXTENSIONS = {
    ".html", ".htm", ".exe", ".js", ".zip",
    ".iso", ".scr", ".vbs"
}

URGENT_WORDS = [
    "urgent", "suspend", "overdue", "immediately",
    "verify", "won", "winner", "prize", "gift",
    "today", "confidential"
]

MONEY_WORDS = [
    "bank transfer", "wire transfer", "gift card", "upi"
]


def load_email(path):
    with open(path, "rb") as file:
        return BytesParser(policy=policy.default).parse(file)


def auth_results(msg):
    result = {"spf": "none", "dkim": "none", "dmarc": "none"}

    for header in msg.get_all("Authentication-Results", []):
        text = str(header).lower()

        for key in result:
            match = re.search(
                rf"\b{key}\s*=\s*([a-z0-9_-]+)", text
            )
            if match:
                result[key] = match.group(1)

    return result


def get_domain(header):
    if not header:
        return None

    address = parseaddr(str(header))[1]
    if "@" not in address:
        return None

    return address.rsplit("@", 1)[1].lower().strip(".")


def sender_domains(msg):
    return {
        "from": get_domain(msg.get("From")),
        "return_path": get_domain(msg.get("Return-Path")),
        "reply_to": get_domain(msg.get("Reply-To"))
    }


def body_texts(msg):
    results = []

    parts = msg.walk() if msg.is_multipart() else [msg]

    for part in parts:
        if part.get_content_disposition() == "attachment":
            continue

        if part.get_filename():
            continue

        content_type = part.get_content_type()

        if content_type not in ("text/plain", "text/html"):
            continue

        try:
            content = part.get_content()
            if isinstance(content, bytes):
                content = content.decode(
                    part.get_content_charset() or "utf-8",
                    errors="replace"
                )
            results.append((content_type, content))
        except Exception:
            payload = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            results.append((
                content_type,
                payload.decode(charset, errors="replace")
            ))

    return results


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.current_href = None
        self.current_text = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self.current_href = dict(attrs).get("href")
            self.current_text = []

    def handle_data(self, data):
        if self.current_href is not None:
            self.current_text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self.current_href is not None:
            visible = "".join(self.current_text).strip()
            self.links.append((visible, self.current_href))
            self.current_href = None
            self.current_text = []


def extract_urls(msg):
    urls = set()

    for content_type, text in body_texts(msg):
        for match in URL_PATTERN.findall(text):
            url = match.rstrip(".,)")
            if url:
                urls.add(url)

    return sorted(urls)


def link_mismatches(msg):
    results = []

    for content_type, text in body_texts(msg):
        if content_type != "text/html":
            continue

        parser = LinkParser()
        parser.feed(text)

        for visible, href in parser.links:
            if not visible.lower().startswith("http"):
                continue

            visible_domain = sec_utils.url_domain(visible)
            actual_domain = sec_utils.url_domain(href)

            if visible_domain != actual_domain:
                results.append((visible, href))

    return results


def attachments(msg):
    results = []

    for part in msg.walk():
        filename = part.get_filename()

        if not filename:
            continue

        data = part.get_payload(decode=True) or b""

        results.append({
            "filename": filename,
            "size": len(data),
            "sha256": sec_utils.sha256_hex(data)
        })

    return results


def originating_ip(msg):
    received = msg.get_all("Received", [])

    if not received:
        return None

    # The bottom-most Received header is the first receiving server.
    bottom_received = str(received[-1])

    matches = re.findall(
        r"\[((?:\d{1,3}\.){3}\d{1,3})\]",
        bottom_received
    )

    return matches[-1] if matches else None


def is_lookalike(domain):
    if not domain:
        return False

    domain = domain.lower().strip(".")

    labels = domain.split(".")
    if len(labels) < 2:
        return False

    registered = ".".join(labels[-2:])

    if registered == TRUSTED:
        return False

    first_label = labels[-2]

    for part in first_label.split("-"):
        if sec_utils.levenshtein(part, BRAND) <= 2:
            return True

    return False


def score_email(msg):
    score = 0
    reasons = []

    auth = auth_results(msg)
    domains = sender_domains(msg)
    urls = extract_urls(msg)
    mismatches = link_mismatches(msg)
    files = attachments(msg)

    def add(points, reason):
        nonlocal score
        score += points
        reasons.append(reason)

    if auth["spf"] != "pass":
        add(2, "SPF did not pass")

    if auth["dkim"] != "pass":
        add(1, "DKIM did not pass")

    if auth["dmarc"] == "fail":
        add(2, "DMARC failed")

    if (
        domains["reply_to"]
        and domains["from"]
        and domains["reply_to"] != domains["from"]
    ):
        add(2, "Reply-To differs from From")

    if (
        domains["return_path"]
        and domains["from"]
        and domains["return_path"] != domains["from"]
    ):
        add(1, "Return-Path differs from From")

    if is_lookalike(domains["from"]):
        add(3, "From domain is a look-alike")

    if mismatches:
        add(3, "Visible link and actual link differ")

    if any(is_lookalike(sec_utils.url_domain(u)) for u in urls):
        add(2, "URL contains a look-alike domain")

    if any(u.lower().startswith("http://") for u in urls):
        add(1, "URL uses unencrypted HTTP")

    if any(
        os.path.splitext(item["filename"])[1].lower()
        in SUSPICIOUS_EXTENSIONS
        for item in files
    ):
        add(2, "Suspicious attachment extension")

    subject = str(msg.get("Subject", "")).lower()

    if any(word in subject for word in URGENT_WORDS):
        add(1, "Urgent or misleading subject")

    body = " ".join(text for _, text in body_texts(msg)).lower()

    if any(word in body for word in MONEY_WORDS):
        add(2, "Suspicious payment language")

    return score, reasons


def verdict(score):
    if score >= 6:
        return "phishing"
    if score >= 3:
        return "suspicious"
    return "clean"


def analyse(path):
    msg = load_email(path)
    score, reasons = score_email(msg)

    return {
        "file": os.path.basename(path),
        "from": str(msg.get("From", "")),
        "subject": str(msg.get("Subject", "")),
        "auth": auth_results(msg),
        "score": score,
        "verdict": verdict(score),
        "reasons": reasons
    }


def registered_domain(domain):
    if not domain:
        return None

    labels = domain.lower().strip(".").split(".")

    if len(labels) < 2:
        return domain.lower()

    return ".".join(labels[-2:])


def iocs(path):
    msg = load_email(path)
    filename = os.path.basename(path)
    rows = []

    ip = originating_ip(msg)

    if ip:
        rows.append((
            "ip",
            sec_utils.defang(ip),
            filename
        ))

    domains = set()

    for domain in sender_domains(msg).values():
        if domain and registered_domain(domain) != TRUSTED:
            domains.add(domain)

    urls = extract_urls(msg)

    for url in urls:
        domain = sec_utils.url_domain(url)

        if domain and registered_domain(domain) != TRUSTED:
            domains.add(domain)

    for domain in sorted(domains):
        rows.append((
            "domain",
            sec_utils.defang(domain),
            filename
        ))

    for url in urls:
        domain = sec_utils.url_domain(url)

        if domain and registered_domain(domain) != TRUSTED:
            rows.append((
                "url",
                sec_utils.defang(url),
                filename
            ))

    for item in attachments(msg):
        rows.append((
            "sha256",
            item["sha256"],
            filename
        ))

    return rows


def write_iocs(rows, path="out/iocs.csv"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["type", "value", "source"])

        writer.writerows(rows)

    return path


def main(argv=None):
    files = sorted(glob.glob("data/emails/*.eml"))
    all_iocs = []

    for path in files:
        result = analyse(path)
        auth = result["auth"]

        print(
            f'{result["file"]}: score {result["score"]} '
            f'-> {result["verdict"]} '
            f'(spf={auth["spf"]} '
            f'dkim={auth["dkim"]} '
            f'dmarc={auth["dmarc"]})'
        )

        if result["verdict"] == "phishing":
            all_iocs.extend(iocs(path))

    write_iocs(all_iocs)

    print(f"IOCs: {len(all_iocs)} saved to out/iocs.csv")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
