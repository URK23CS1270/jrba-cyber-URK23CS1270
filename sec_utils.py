
"""Small security helpers for Sembaruthi Pharmacy's analysis scripts."""
import hashlib
import math
from datetime import datetime
from urllib.parse import urlsplit

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12
}


def parse_syslog_ts(text, year):
    """Parse syslog timestamps, including space-padded single-digit days."""
    mon, day, hms = text.split()
    h, m, s = (int(x) for x in hms.split(":"))
    return datetime(year, MONTHS[mon], int(day), h, m, s)


def is_private_ip(ip):
    """Check whether an IP belongs to an RFC 1918 private range."""
    a, b, _, _ = (int(x) for x in ip.split("."))
    return (
        a == 10
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
    )


def defang(text):
    """Replace http with hxxp and every dot with [.]."""
    return text.replace("http", "hxxp").replace(".", "[.]")


def url_domain(url):
    """Return the lowercase hostname without its port."""
    return (urlsplit(url).hostname or "").lower()


def shannon_entropy(s):
    """Calculate Shannon entropy in bits per character, rounded to 2 decimals."""
    if not s:
        return 0.0

    n = len(s)
    counts = {ch: s.count(ch) for ch in set(s)}

    entropy = -sum(
        (count / n) * math.log2(count / n)
        for count in counts.values()
    )
    return round(entropy, 2)


def levenshtein(a, b):
    """Calculate the minimum single-character edit distance."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(
                prev[j] + 1,
                cur[j - 1] + 1,
                prev[j - 1] + (ca != cb)
            ))
        prev = cur
    return prev[-1]


def sha256_hex(data):
    """Return SHA-256 as 64 lowercase hexadecimal characters."""
    return hashlib.sha256(data).hexdigest()


def roundup(x):
    """CVSS v3.1 roundup to one decimal place."""
    import math
    return math.ceil(round(x * 1000000) / 100000) / 10


def cvss_severity(score):
    """Return the CVSS v3.1 qualitative severity rating."""
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"