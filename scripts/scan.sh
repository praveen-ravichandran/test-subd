
#!/usr/bin/env bash

set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

RESULTS="results"
SCOPE="scope/domains.txt"

mkdir -p "$RESULTS"

echo "[INFO] Starting authorized takeover assessment"

# --------------------------------------------------
# 1. Validate scope
# --------------------------------------------------

if [[ ! -s "$SCOPE" ]]; then
    echo "[ERROR] Scope file missing or empty"
    exit 1
fi

python3 - "$SCOPE" <<'PY'
import re
import sys

pattern = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}"
    r"[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

domains = []

with open(sys.argv[1]) as f:
    for line in f:
        value = line.strip().lower()

        if not value or value.startswith("#"):
            continue

        if not pattern.fullmatch(value):
            sys.exit(f"Invalid scope entry: {value}")

        domains.append(value)

if not domains:
    sys.exit("No valid domains in scope")

with open("results/validated-scope.txt", "w") as f:
    f.write("\n".join(sorted(set(domains))) + "\n")

print(f"Validated {len(set(domains))} root domains")
PY

# --------------------------------------------------
# 2. Passive subdomain discovery
# --------------------------------------------------

echo "[INFO] Running Subfinder"

subfinder \
    -dL "$RESULTS/validated-scope.txt" \
    -silent \
    -o "$RESULTS/subfinder.txt"

# --------------------------------------------------
# 3. Enforce domain scope
# --------------------------------------------------

echo "[INFO] Filtering discovered hostnames"

python3 - <<'PY'
from pathlib import Path

scope = {
    x.strip().lower()
    for x in Path("results/validated-scope.txt").read_text().splitlines()
    if x.strip()
}

found = {
    x.strip().lower().rstrip(".")
    for x in Path("results/subfinder.txt").read_text().splitlines()
    if x.strip()
}

allowed = set(scope)

for host in found:
    if any(host.endswith("." + root) for root in scope):
        allowed.add(host)

Path("results/in-scope.txt").write_text(
    "\n".join(sorted(allowed)) + "\n"
)

print(f"In-scope hostnames: {len(allowed)}")
PY

# --------------------------------------------------
# 4. DNS resolution
# --------------------------------------------------

echo "[INFO] Running DNS resolution"

dnsx \
    -l "$RESULTS/in-scope.txt" \
    -silent \
    -o "$RESULTS/resolved.txt"

dnsx \
    -l "$RESULTS/in-scope.txt" \
    -cname \
    -resp \
    -json \
    -o "$RESULTS/dns-cname.jsonl"

# --------------------------------------------------
# 5. Takeover detection
# --------------------------------------------------

if [[ -s "$RESULTS/resolved.txt" ]]; then

    echo "[INFO] Running takeover-specific Nuclei templates"

    nuclei \
        -l "$RESULTS/resolved.txt" \
        -t http/takeovers/ \
        -rl 2 \
        -c 2 \
        -timeout 5 \
        -retries 0 \
        -jsonl \
        -o "$RESULTS/takeover-findings.jsonl"

else
    echo "[INFO] No DNS-resolved hosts found"
    touch "$RESULTS/takeover-findings.jsonl"
fi

# --------------------------------------------------
# 6. Generate CSV report
# --------------------------------------------------

echo "[INFO] Generating CSV report"

python3 - <<'PY'
import csv
import json
from pathlib import Path

source = Path("results/takeover-findings.jsonl")
destination = Path("results/takeover-report.csv")

fields = [
    "hostname",
    "template_id",
    "finding",
    "severity",
    "matched_at"
]

with destination.open("w", newline="") as output:
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()

    if source.exists():
        for line in source.read_text().splitlines():
            try:
                item = json.loads(line)
                info = item.get("info", {})

                writer.writerow({
                    "hostname": item.get("host", ""),
                    "template_id": item.get("template-id", ""),
                    "finding": info.get("name", ""),
                    "severity": info.get("severity", ""),
                    "matched_at": item.get("matched-at", "")
                })

            except json.JSONDecodeError:
                continue

print(f"Report created: {destination}")
PY

# --------------------------------------------------
# 7. Assessment summary
# --------------------------------------------------

DISCOVERED=$(wc -l < "$RESULTS/in-scope.txt")
RESOLVED=$(wc -l < "$RESULTS/resolved.txt")
FINDINGS=$(grep -cve '^[[:space:]]*$' \
    "$RESULTS/takeover-findings.jsonl" || true)

cat > "$RESULTS/summary.txt" <<EOF
SUBDOMAIN TAKEOVER ASSESSMENT
=============================

Discovered in-scope hostnames: $DISCOVERED
DNS-resolved hostnames: $RESOLVED
Potential takeover detections: $FINDINGS

Files:
- validated-scope.txt
- subfinder.txt
- in-scope.txt
- resolved.txt
- dns-cname.jsonl
- takeover-findings.jsonl
- takeover-report.csv

IMPORTANT:
Scanner detections require manual verification.
A fingerprint match does not establish exploitability.
EOF

cat "$RESULTS/summary.txt"

echo "[INFO] Assessment completed"
