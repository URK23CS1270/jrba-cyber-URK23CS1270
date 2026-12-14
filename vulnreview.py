
# AI-assisted code: JRBA Task 3
# CVSS 3.1 and SSH/Nginx configuration risk review

import os
import csv
import re
import sys

import sec_utils

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def parse_vector(vector):
    if not isinstance(vector, str) or not vector.startswith("CVSS:3.1/"):
        raise ValueError("Vector must start with CVSS:3.1/")

    result = {}

    for part in vector[len("CVSS:3.1/"):].split("/"):
        if ":" not in part:
            raise ValueError("Invalid metric: " + part)

        key, value = part.split(":", 1)

        if key in result:
            raise ValueError("Duplicate metric: " + key)

        result[key] = value

    if any(key not in result for key in METRICS):
        raise ValueError("All eight CVSS metrics are required")

    if set(result) != set(METRICS):
        raise ValueError("Unexpected CVSS metric")

    if result["AV"] not in AV:
        raise ValueError("Invalid AV")

    if result["AC"] not in AC:
        raise ValueError("Invalid AC")

    if result["PR"] not in PR_UNCHANGED:
        raise ValueError("Invalid PR")

    if result["UI"] not in UI:
        raise ValueError("Invalid UI")

    if result["S"] not in ("U", "C"):
        raise ValueError("Invalid Scope")

    for key in ("C", "I", "A"):
        if result[key] not in CIA:
            raise ValueError("Invalid " + key)

    return result


def cvss31_base_score(vector):
    m = parse_vector(vector)

    av = AV[m["AV"]]
    ac = AC[m["AC"]]
    ui = UI[m["UI"]]

    pr = (
        PR_CHANGED[m["PR"]]
        if m["S"] == "C"
        else PR_UNCHANGED[m["PR"]]
    )

    c = CIA[m["C"]]
    i = CIA[m["I"]]
    a = CIA[m["A"]]

    iss = 1 - (1 - c) * (1 - i) * (1 - a)

    if m["S"] == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (
            iss - 0.02
        ) ** 15

    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui

    if m["S"] == "U":
        base = min(impact + exploitability, 10)
    else:
        base = min(1.08 * (impact + exploitability), 10)

    return sec_utils.roundup(base)


def parse_sshd_config(text):
    settings = {}

    for line in text.splitlines():
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        parts = line.split(None, 1)

        if len(parts) != 2:
            continue

        key, value = parts

        key = key.lower()

        # OpenSSH uses the first value found.
        if key not in settings:
            settings[key] = value.strip()

    return settings


def nginx_directives(text):
    directives = []

    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()

        if not line.endswith(";"):
            continue

        line = line[:-1].strip()

        if not line:
            continue

        parts = line.split(None, 1)

        name = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""

        directives.append((name, value))

    return directives


def make_finding(
    finding_id, asset, setting, found,
    recommended, vector
):
    score = cvss31_base_score("CVSS:3.1/" + vector)

    return {
        "id": finding_id,
        "asset": asset,
        "setting": setting,
        "found": found,
        "recommended": recommended,
        "vector": "CVSS:3.1/" + vector,
        "score": score,
        "severity": sec_utils.cvss_severity(score)
    }


SSH_CHECKS = [
    (
        "SSH-1", "permitrootlogin", "prohibit-password",
        lambda v: v.lower() not in ("no", "prohibit-password"),
        "no",
        "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
    ),
    (
        "SSH-2", "passwordauthentication", "yes",
        lambda v: v.lower() != "no",
        "no (keys only)",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    ),
    (
        "SSH-3", "maxauthtries", "6",
        lambda v: int(v.split()[0]) > 4,
        "4 or less",
        "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"
    ),
    (
        "SSH-4", "permitemptypasswords", "no",
        lambda v: v.lower() != "no",
        "no",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    ),
    (
        "SSH-5", "x11forwarding", "no",
        lambda v: v.lower() != "no",
        "no",
        "AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"
    ),
]


def audit_sshd(text):
    settings = parse_sshd_config(text)
    findings = []

    for (
        finding_id, keyword, default,
        is_weak, recommended, vector
    ) in SSH_CHECKS:

        found = settings.get(keyword, default)

        if is_weak(found):
            findings.append(make_finding(
                finding_id,
                "sshd",
                keyword,
                found,
                recommended,
                vector
            ))

    # AllowUsers is weak when the directive is missing.
    if "allowusers" not in settings:
        findings.append(make_finding(
            "SSH-6",
            "sshd",
            "allowusers",
            "(not set)",
            "AllowUsers with the named admin accounts",
            "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"
        ))

    return findings


def audit_nginx(text):
    directives = nginx_directives(text)
    findings = []

    autoindex_values = [
        value.lower()
        for name, value in directives
        if name == "autoindex"
    ]

    if any(value == "on" for value in autoindex_values):
        findings.append(make_finding(
            "WEB-1", "nginx", "autoindex",
            "on", "off (never list folders)",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        ))

    server_tokens = [
        value.lower()
        for name, value in directives
        if name == "server_tokens"
    ]

    found = server_tokens[0] if server_tokens else "(not set = on)"

    if found != "off":
        findings.append(make_finding(
            "WEB-2", "nginx", "server_tokens",
            found, "off",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        ))

    limit_req = [
        value for name, value in directives
        if name == "limit_req"
    ]

    if not limit_req:
        findings.append(make_finding(
            "WEB-3", "nginx", "limit_req",
            "(not set)", "limit_req on /api/login",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
        ))

    ssl_values = [
        value.lower()
        for name, value in directives
        if name == "ssl_protocols"
    ]

    for value in ssl_values:
        protocols = value.split()

        if any(p in ("tlsv1", "tlsv1.1") for p in protocols):
            findings.append(make_finding(
                "WEB-4", "nginx", "ssl_protocols",
                value, "TLSv1.2 TLSv1.3",
                "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
            ))
            break

    hsts = [
        value for name, value in directives
        if name == "add_header"
        and value.lower().startswith("strict-transport-security")
    ]

    if not hsts:
        findings.append(make_finding(
            "WEB-5", "nginx",
            "add_header Strict-Transport-Security",
            "(not set)", "max-age=31536000",
            "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
        ))

    return findings


def risk_register(sshd_text, nginx_text):
    findings = audit_sshd(sshd_text)
    findings.extend(audit_nginx(nginx_text))

    # Application findings are always included.
    findings.append(make_finding(
        "APP-1",
        "shop web app",
        "/search?q=",
        "XSS reflected in HTTP 200 response",
        "Encode output; add a Content-Security-Policy",
        "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    ))

    findings.append(make_finding(
        "APP-2",
        "shop web app",
        "/product?id=",
        "SQL text in id gives HTTP 500",
        "Use parameterised SQL queries; validate id as a number",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    ))

    return sorted(
        findings,
        key=lambda row: (-row["score"], row["id"])
    )


def write_register(rows, path="out/risk_register.csv"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    columns = [
        "id", "asset", "setting", "found",
        "recommended", "vector", "score", "severity"
    ]

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()

        for row in rows:
            writer.writerow(row)

    return path


def main(argv=None):
    with open("config/sshd_config", encoding="utf-8") as file:
        sshd_text = file.read()

    with open("config/nginx.conf", encoding="utf-8") as file:
        nginx_text = file.read()

    findings = risk_register(sshd_text, nginx_text)
    write_register(findings)

    counts = {
        level: sum(
            1 for row in findings
            if row["severity"].lower() == level.lower()
        )
        for level in ("Critical", "High", "Medium", "Low")
    }

    print(
        f'Findings: {len(findings)} '
        f'(Critical {counts["Critical"]}, '
        f'High {counts["High"]}, '
        f'Medium {counts["Medium"]}, '
        f'Low {counts["Low"]})'
    )

    for row in findings[:3]:
        print(
            f'{row["id"]} {row["setting"]} = {row["found"]}: '
            f'{row["score"]:.1f} {row["severity"]}'
        )

    print("Saved out/risk_register.csv")

    return 0


if __name__ == "__main__":
    sys.exit(main())
