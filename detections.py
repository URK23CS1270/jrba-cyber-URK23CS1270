
# AI-assisted code: JRBA Task 2
# Detection rules and MITRE ATT&CK mapping

import os
import csv
import sys
import uuid
from collections import defaultdict
from urllib.parse import unquote

import triage


# Six required detection rules
RULES = {
    "SSH_BRUTE_FORCE": ("T1110.001", "high"),
    "SSH_PASSWORD_SPRAY": ("T1110.003", "medium"),
    "LOGIN_AFTER_BRUTE_FORCE": ("T1078", "critical"),
    "NEW_LOCAL_ACCOUNT": ("T1136.001", "high"),
    "WEB_CREDENTIAL_STUFFING": ("T1110.004", "high"),
    "WEB_ATTACK_PATTERN": ("T1190", "high"),
}

WEB_PATTERNS = [
    "../", "/etc/passwd", "' or '1'='1", "union select",
    "<script", "/.env", "/.git/", "/wp-admin",
    "/wp-login", "/backup/"
]


def make_alert(rule, ip, user, first, last, count):
    technique, severity = RULES[rule]
    return {
        "rule": rule,
        "technique": technique,
        "severity": severity,
        "ip": ip,
        "user": user,
        "first": first,
        "last": last,
        "count": count
    }


def max_in_window(times, minutes):
    if not times:
        return 0

    ordered = sorted(times)
    left = 0
    maximum = 0

    for right in range(len(ordered)):
        while (ordered[right] - ordered[left]).total_seconds() > minutes * 60:
            left += 1

        maximum = max(maximum, right - left + 1)

    return maximum


def detect_bruteforce(events, threshold=10, minutes=5):
    groups = defaultdict(list)

    for event in events:
        if event.get("event") == "failed" and event.get("ip"):
            groups[event["ip"]].append(event)

    alerts = []

    for ip in sorted(groups):
        group = groups[ip]
        times = [event["ts"] for event in group]

        if max_in_window(times, minutes) >= threshold:
            alerts.append(make_alert(
                "SSH_BRUTE_FORCE",
                ip,
                None,
                min(times),
                max(times),
                len(group)
            ))

    return alerts


def detect_password_spray(events, min_users=10, minutes=60):
    groups = defaultdict(list)

    for event in events:
        if event.get("event") == "failed" and event.get("ip"):
            groups[event["ip"]].append(event)

    alerts = []

    for ip in sorted(groups):
        group = sorted(groups[ip], key=lambda e: e["ts"])
        qualifying = None

        # Check every window starting at a failure.
        for start in range(len(group)):
            end = start
            users = set()

            while end < len(group):
                if (group[end]["ts"] - group[start]["ts"]).total_seconds() > minutes * 60:
                    break

                if group[end].get("user"):
                    users.add(group[end]["user"])

                end += 1

            if len(users) >= min_users:
                candidate = (start, end - 1, len(users))
                if qualifying is None or candidate[2] > qualifying[2]:
                    qualifying = candidate

        if qualifying:
            all_users = {
                event["user"] for event in group if event.get("user")
            }

            start, end, _ = qualifying
            alerts.append(make_alert(
                "SSH_PASSWORD_SPRAY",
                ip,
                None,
                group[start]["ts"],
                group[end]["ts"],
                len(all_users)
            ))

    return alerts


def detect_login_after_bruteforce(events, min_failures=5):
    results = triage.compromised_logins(
        events, min_failures=min_failures
    )

    alerts = []

    for item in results:
        alerts.append(make_alert(
            "LOGIN_AFTER_BRUTE_FORCE",
            item["ip"],
            item["user"],
            item["ts"],
            item["ts"],
            item["failures_before"]
        ))

    return alerts


def detect_new_account(events):
    alerts = []

    for event in events:
        if event.get("event") == "new_user":
            alerts.append(make_alert(
                "NEW_LOCAL_ACCOUNT",
                None,
                event.get("user"),
                event["ts"],
                event["ts"],
                1
            ))

    return alerts


def detect_credential_stuffing(requests, threshold=10, minutes=10):
    groups = defaultdict(list)

    for request in requests:
        if (
            request.get("method") == "POST"
            and request.get("path", "").split("?")[0] == "/api/login"
            and request.get("status") == 401
        ):
            groups[request["ip"]].append(request)

    alerts = []

    for ip in sorted(groups):
        group = groups[ip]
        times = [item["ts"] for item in group]

        if max_in_window(times, minutes) >= threshold:
            alerts.append(make_alert(
                "WEB_CREDENTIAL_STUFFING",
                ip,
                None,
                min(times),
                max(times),
                len(group)
            ))

    return alerts


def stuffing_successes(requests, ips):
    results = []

    for request in requests:
        if (
            request.get("ip") in ips
            and request.get("method") == "POST"
            and request.get("path", "").split("?")[0] == "/api/login"
            and request.get("status") == 200
        ):
            results.append((request["ts"], request["ip"]))

    return sorted(results)


def is_attack_path(path):
    decoded = unquote(path).lower()
    return any(pattern in decoded for pattern in WEB_PATTERNS)


def detect_web_attacks(requests):
    groups = defaultdict(list)

    for request in requests:
        if is_attack_path(request.get("path", "")):
            groups[request["ip"]].append(request)

    alerts = []

    for ip in sorted(groups):
        group = groups[ip]
        times = [item["ts"] for item in group]

        alerts.append(make_alert(
            "WEB_ATTACK_PATTERN",
            ip,
            None,
            min(times),
            max(times),
            len(group)
        ))

    return alerts


def run_all(auth_events, web_requests):
    alerts = []

    alerts.extend(detect_bruteforce(auth_events))
    alerts.extend(detect_password_spray(auth_events))
    alerts.extend(detect_login_after_bruteforce(auth_events))
    alerts.extend(detect_new_account(auth_events))
    alerts.extend(detect_credential_stuffing(web_requests))
    alerts.extend(detect_web_attacks(web_requests))

    return sorted(
        alerts,
        key=lambda alert: (alert["first"], alert["rule"])
    )


def load_truth(path="data/ground_truth.csv"):
    truth = defaultdict(set)

    with open(path, newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        for row in reader:
            normalized = {
                str(key).strip().lower(): str(value).strip()
                for key, value in row.items() if key
            }

            activity = (
                normalized.get("activity")
                or normalized.get("rule")
                or normalized.get("attack")
                or normalized.get("type")
            )

            ip = (
                normalized.get("ip")
                or normalized.get("source_ip")
                or normalized.get("src_ip")
            )

            if activity and ip:
                truth[activity].add(ip)

    return dict(truth)


def evaluate(alert_ips, truth_ips):
    alerted = set(alert_ips)
    truth = set(truth_ips)

    tp = len(alerted & truth)
    fp = len(alerted - truth)
    fn = len(truth - alerted)

    precision = round(tp / (tp + fp), 2) if tp + fp else 0.0
    recall = round(tp / (tp + fn), 2) if tp + fn else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall
    }


def threshold_table(events, truth_ips, thresholds=(3, 5, 10, 20)):
    table = []

    for threshold in thresholds:
        alerts = detect_bruteforce(events, threshold=threshold)
        alert_ips = {alert["ip"] for alert in alerts}

        result = evaluate(alert_ips, truth_ips)
        table.append({"threshold": threshold, **result})

    return table


def write_alerts(alerts, path="out/alerts.csv"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    columns = [
        "first", "last", "rule", "technique",
        "severity", "ip", "user", "count"
    ]

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()

        for alert in alerts:
            row = alert.copy()

            row["first"] = row["first"].strftime("%Y-%m-%d %H:%M:%S")
            row["last"] = row["last"].strftime("%Y-%m-%d %H:%M:%S")
            row["ip"] = row["ip"] if row["ip"] is not None else "-"
            row["user"] = row["user"] if row["user"] is not None else "-"

            writer.writerow(row)

    return path


def get_truth_activity(truth, keywords):
    for activity, ips in truth.items():
        name = activity.lower().replace("-", "_").replace(" ", "_")
        if any(keyword in name for keyword in keywords):
            return ips
    return set()


def main(argv=None):
    auth = triage.load_auth()
    web = triage.load_access()

    alerts = run_all(auth, web)
    write_alerts(alerts)

    print(f"Alerts: {len(alerts)}")

    for rule, (technique, severity) in RULES.items():
        matching = [a for a in alerts if a["rule"] == rule]
        line = f"  {rule} ({technique}): {len(matching)}"

        if len(matching) in (1, 2):
            if rule in ("LOGIN_AFTER_BRUTE_FORCE", "NEW_LOCAL_ACCOUNT"):
                names = sorted({a["user"] for a in matching if a["user"]})
                line += " - " + ", ".join(names)
            else:
                ips = sorted({a["ip"] for a in matching if a["ip"]})
                line += " - " + ", ".join(ips)

        print(line)

    truth = load_truth()

    brute_truth = get_truth_activity(
        truth, ("brute", "ssh")
    )

    print("Brute-force threshold (5 min): TP FP FN precision recall")
    for row in threshold_table(auth, brute_truth):
        print(
            f'{row["threshold"]:>4}: {row["tp"]} {row["fp"]} '
            f'{row["fn"]} {row["precision"]:.2f} {row["recall"]:.2f}'
        )

    stuffing_alerts = detect_credential_stuffing(web)
    stuffing_ips = {a["ip"] for a in stuffing_alerts}

    stuffing_truth = get_truth_activity(
        truth, ("stuff", "credential")
    )

    stuffing_result = evaluate(stuffing_ips, stuffing_truth)
    successes = stuffing_successes(web, stuffing_ips)
    success_ips = sorted({ip for _, ip in successes})

    print(
        f'Credential stuffing: {len(stuffing_ips)} IPs '
        f'(precision {stuffing_result["precision"]:.2f}, '
        f'recall {stuffing_result["recall"]:.2f}), '
        f'{len(successes)} logins succeeded: '
        f'{", ".join(success_ips)}'
    )

    print("Saved out/alerts.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
