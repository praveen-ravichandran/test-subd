
import json
import csv
from pathlib import Path
from collections import Counter

OUT = Path("results")

def read_jsonl(path):
    if not path.exists():
        return []

    records = []

    for line in path.read_text().splitlines():
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    return records


scope = (OUT / "validated-scope.txt").read_text().splitlines() \
    if (OUT / "validated-scope.txt").exists() else []

hosts = (OUT / "in-scope.txt").read_text().splitlines() \
    if (OUT / "in-scope.txt").exists() else []

dns = read_jsonl(OUT / "dns-results.jsonl")

candidates = [
    item for item in dns
    if item.get("potential_dangling") is True
]

status_counts = Counter(
    item.get("a_status", "UNKNOWN") for item in dns
)

# Candidate-only report
with (OUT / "potential-dangling.csv").open(
    "w", newline=""
) as file:

    writer = csv.writer(file)

    writer.writerow([
        "Hostname",
        "CNAME",
        "A status",
        "AAAA status",
        "Classification"
    ])

    for item in candidates:
        for target in item.get("target_checks", []):
            if target.get("potential_dangling"):
                writer.writerow([
                    item.get("hostname", ""),
                    target.get("target", ""),
                    target.get("a_status", ""),
                    target.get("aaaa_status", ""),
                    "Potential dangling CNAME - manual validation required"
                ])

summary = f"""
SUBDOMAIN TAKEOVER DNS ASSESSMENT
=================================

Authorized root domains: {len(scope)}
Discovered in-scope hostnames: {len(hosts)}
DNS records inspected: {len(dns)}

Potential dangling CNAME candidates: {len(candidates)}

DNS A-record outcomes:
"""

for status, count in sorted(status_counts.items()):
    summary += f"{status}: {count}\n"

summary += """
IMPORTANT
=========

These are DNS-level indicators, not confirmed vulnerabilities.

A provider-specific ownership check is necessary before
classifying a hostname as vulnerable.

No resource claiming or registration was attempted.
"""

(OUT / "summary.txt").write_text(summary)

print(summary)
