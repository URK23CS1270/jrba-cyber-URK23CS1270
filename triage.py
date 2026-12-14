import re
import sys
import csv
import os
import ipaddress
from datetime import datetime
from collections import Counter

from sec_utils import parse_syslog_ts


def parse_auth_line(line, year=2026):
    line = line.rstrip("\r\n")
    pattern = r'^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) (\S+) ([\w-]+)(?:\[(\d+)\])?: (.*)$'
    match = re.match(pattern, line)

    if not match:
        return None

    time_text, host, process, pid, message = match.groups()

    # Normalize whitespace for the supplied helper's timestamp parser.
    ts = parse_syslog_ts(" ".join(time_text.split()), year)

    event = None
    user = None
    ip = None
    port = None
    method = None
    invalid_user = False
    command = None

    failed = re.search(
        r'Failed password for (invalid user )?(\S+) from ([\d.]+) port (\d+)',
        message
    )
    accepted = re.search(
        r'Accepted (password|publickey) for (\S+) from ([\d.]+) port (\d+)',
        message
    )

    if failed:
        event = "failed"
        invalid_user = bool(failed.group(1))
        user = failed.group(2)
        ip = failed.group(3)
        port = int(failed.group(4))
        method = "password"

    elif accepted:
        event = "accepted"
        method = accepted.group(1)
        user = accepted.group(2)
        ip = accepted.group(3)
        port = int(accepted.group(4))

    elif process == "sudo":
        sudo = re.search(
            r'^\s*(\S+)\s*:.*?COMMAND=(.*)$',
            message
        )
        if sudo:
            event = "sudo"
            user = sudo.group(1)
            command = sudo.group(2).strip()

    elif process == "useradd":
        new_user = re.search(r'new user: name=(\S+),', message)
        if new_user:
            event = "new_user"
            user = new_user.group(1)

    if event is None:
        return None

    return {
        "ts": ts,
        "host": host,
        "process": process,
        "event": event,
        "user": user,
        "ip": ip,
        "port": port,
        "method": method,
        "invalid_user": invalid_user,
        "command": command
    }


def load_auth(path="data/auth.log", year=2026):
    events = []
    with open(path, encoding="utf-8") as file:
        for line in file:
            event = parse_auth_line(line, year)
            if event is not None:
                events.append(event)
    return events


def parse_access_line(line):
    pattern = (
        r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" '
        r'(\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$'
    )
    match = re.match(pattern, line.rstrip("\r\n"))

    if not match:
        return None

    ip, date_text, method, path, status, size, referrer, agent = match.groups()

    try:
        ts = datetime.strptime(
            date_text.split()[0],
            "%d/%b/%Y:%H:%M:%S"
        )
    except ValueError:
        return None

    return {
        "ts": ts,
        "ip": ip,
        "method": method,
        "path": path,
        "status": int(status),
        "size": 0 if size == "-" else int(size),
        "referrer": referrer,
        "agent": agent
    }


def load_access(path="data/access.log"):
    requests = []
    with open(path, encoding="utf-8") as file:
        for line in file:
            request = parse_access_line(line)
            if request is not None:
                requests.append(request)
    return requests


def auth_summary(events):
    failed = [e for e in events if e["event"] == "failed"]
    accepted = [e for e in events if e["event"] == "accepted"]
    invalid = [e for e in failed if e["invalid_user"]]

    counts = Counter(e["ip"] for e in failed if e["ip"])
    top = sorted(counts.items(), key=lambda x: (-x[1], x[0]))[:5]

    return {
        "failed": len(failed),
        "accepted": len(accepted),
        "invalid_user": len(invalid),
        "failed_ips": len(counts),
        "top_failed_ips": top
    }


def compromised_logins(events, min_failures=5):
    failures = Counter()
    results = []

    for event in sorted(events, key=lambda e: e["ts"]):
        ip = event["ip"]

        if not ip:
            continue

        if ipaddress.ip_address(ip) in ipaddress.ip_network("10.20.0.0/16"):
            continue

        if event["event"] == "failed":
            failures[ip] += 1

        elif (
            event["event"] == "accepted"
            and event["method"] == "password"
            and failures[ip] >= min_failures
        ):
            results.append({
                "ts": event["ts"],
                "ip": ip,
                "user": event["user"],
                "failures_before": failures[ip]
            })

    return results


def web_summary(requests):
    statuses = Counter(r["status"] for r in requests)
    ip_counts = Counter(
        r["ip"] for r in requests if r["status"] == 404
    )

    top_404 = sorted(
        ip_counts.items(),
        key=lambda x: (-x[1], x[0])
    )[:3]

    return {
        "requests": len(requests),
        "unique_ips": len(set(r["ip"] for r in requests)),
        "status_counts": dict(sorted(statuses.items())),
        "client_errors": sum(n for s, n in statuses.items() if 400 <= s <= 499),
        "server_errors": sum(n for s, n in statuses.items() if s >= 500),
        "top_404_ips": top_404
    }


def incident_timeline(auth_events, web_requests, ips):
    rows = []

    for e in auth_events:
        if e["ip"] in ips or e["event"] in ("sudo", "new_user"):
            rows.append({
                "time": e["ts"],
                "source": "auth",
                "ip": e["ip"] or "-",
                "activity": e["event"],
                "detail": e["command"] if e["event"] == "sudo" else e["user"]
            })

    for r in web_requests:
        if r["ip"] in ips:
            rows.append({
                "time": r["ts"],
                "source": "web",
                "ip": r["ip"],
                "activity": f'{r["method"]} {r["status"]}',
                "detail": r["path"]
            })

    rows.sort(key=lambda x: (x["time"], 0 if x["source"] == "auth" else 1))

    grouped = []

    for row in rows:
        if (
            grouped
            and grouped[-1]["source"] == row["source"]
            and grouped[-1]["ip"] == row["ip"]
            and grouped[-1]["activity"] == row["activity"]
        ):
            grouped[-1]["last"] = row["time"]
            grouped[-1]["count"] += 1
        else:
            grouped.append({
                "first": row["time"],
                "last": row["time"],
                "source": row["source"],
                "ip": row["ip"],
                "activity": row["activity"],
                "count": 1,
                "detail": row["detail"]
            })

    return grouped


def write_timeline(rows, path="out/timeline.csv"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    columns = ["first", "last", "source", "ip", "activity", "count", "detail"]

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()

        for row in rows:
            output = row.copy()
            output["first"] = row["first"].strftime("%Y-%m-%d %H:%M:%S")
            output["last"] = row["last"].strftime("%Y-%m-%d %H:%M:%S")
            writer.writerow(output)

    return path


def main(argv=None):
    auth = load_auth()
    web = load_access()

    a = auth_summary(auth)
    c = compromised_logins(auth)
    w = web_summary(web)

    print(
        f'Auth events: {len(auth)} '
        f'(failed {a["failed"]}, accepted {a["accepted"]}, '
        f'invalid-user tries {a["invalid_user"]})'
    )

    top3 = a["top_failed_ips"][:3]
    print("Top failed IPs: " + ", ".join(f"{ip} ({n})" for ip, n in top3))

    for item in c:
        print(
            f'Compromised: {item["user"]} from {item["ip"]} '
            f'at {item["ts"]:%Y-%m-%d %H:%M:%S} '
            f'(after {item["failures_before"]} failures)'
        )

    print(
        f'Web requests: {w["requests"]} from {w["unique_ips"]} IPs; '
        f'4xx {w["client_errors"]}, 5xx {w["server_errors"]}'
    )

    if w["top_404_ips"]:
        ip, count = w["top_404_ips"][0]
        print(f"Top 404 IP: {ip} ({count})")

    ips = ["203.0.113.45", "203.0.113.77"]
    timeline = incident_timeline(auth, web, ips)
    output_path = write_timeline(timeline)

    print(f"Timeline: {len(timeline)} rows saved to {output_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
