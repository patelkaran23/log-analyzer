# Failed Login Log Analyzer

A Python script that parses SSH authentication logs, counts failed logins per IP address and username, and flags IPs that look like brute-force attacks.

## How it works
- Reads a log file line by line
- Raises a high-priority alert when an IP with many failed logins later logs in successfully
- Uses a regular expression to extract the username and source IP from failed login entries
- Counts attempts per IP and per username
- Flags any IP at or above a configurable threshold

## Run it
    python3 analyzer.py sample.log

## Sample output
Includes a flagged IP with 7 failed attempts across several usernames in 18 seconds.

## Notes
- sample.log contains made-up data using reserved documentation IP addresses
- Only analyze logs from systems you own or are authorized to review



