import re
import sys
from collections import Counter

THRESHOLD = 5  # failures needed before an IP is considered suspicious

FAILED = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED = re.compile(
    r"Accepted \w+ for (\S+) from (\d+\.\d+\.\d+\.\d+)"
)


def analyze(path):
    ip_counts = Counter()
    user_counts = Counter()
    alerts = []

    with open(path) as log_file:
        for line in log_file:
            failed = FAILED.search(line)
            if failed:
                user, ip = failed.groups()
                ip_counts[ip] += 1
                user_counts[user] += 1
                continue

            accepted = ACCEPTED.search(line)
            if accepted:
                user, ip = accepted.groups()
                if ip_counts[ip] >= THRESHOLD:
                    alerts.append((user, ip, ip_counts[ip]))

    return ip_counts, user_counts, alerts


def print_report(ip_counts, user_counts, alerts):
    total = sum(ip_counts.values())
    print("=== Failed Login Report ===")
    print(f"Total failed logins: {total}\n")

    print("Failed logins per IP:")
    for ip, count in ip_counts.most_common():
        flag = "  <-- SUSPICIOUS" if count >= THRESHOLD else ""
        print(f"  {ip:<16} {count}{flag}")

    print("\nMost targeted usernames:")
    for user, count in user_counts.most_common(5):
        print(f"  {user:<10} {count}")

    print("\nHigh-priority alerts:")
    if alerts:
        for user, ip, count in alerts:
            print(f"  ALERT: '{user}' logged in from {ip} after {count} failed attempts")
    else:
        print("  None")


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "sample.log"
    ip_counts, user_counts, alerts = analyze(path)
    print_report(ip_counts, user_counts, alerts)