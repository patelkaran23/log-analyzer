import re
import sys
from collections import Counter

THRESHOLD = 5  # flag an IP with this many failed logins or more

# Matches: "Failed password for [invalid user] NAME from IP"
PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)


def analyze(path):
    ip_counts = Counter()
    user_counts = Counter()

    with open(path) as log_file:
        for line in log_file:
            match = PATTERN.search(line)
            if match:
                user, ip = match.groups()
                ip_counts[ip] += 1
                user_counts[user] += 1

    return ip_counts, user_counts


def print_report(ip_counts, user_counts):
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


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "sample.log"
    ip_counts, user_counts = analyze(path)
    print_report(ip_counts, user_counts)