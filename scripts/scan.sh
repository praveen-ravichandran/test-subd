
#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OUT="results"

mkdir -p "$OUT"

LOG="$OUT/assessment.log"

exec > >(tee -a "$LOG") 2>&1

echo "======================================"
echo " SUBDOMAIN TAKEOVER DNS ASSESSMENT"
echo "======================================"

# ----------------------------------------
# 1. Validate authorized scope
# ----------------------------------------

if [[ ! -s scope/domains.txt ]]; then
    echo "[ERROR] Missing scope/domains.txt"
    exit 1
fi

python3 - <<'PY'
import re
from pathlib import Path

pattern = re.compile(
    r"(?=.{1,253}$)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$"
)

domains = set()

for line in Path("scope/domains.txt").read_text().splitlines():
    domain = line.strip().lower().rstrip(".")

    if not domain or domain.startswith("#"):
        continue

    if not pattern.fullmatch(domain):
        raise SystemExit(f"Invalid scope entry: {domain}")

    domains.add(domain)

if not domains:
    raise SystemExit("No authorized domains configured")

Path("results/validated-scope.txt").write_text(
    "\n".join(sorted(domains)) + "\n"
)

print(f"[INFO] Authorized root domains: {len(domains)}")
PY

# ----------------------------------------
# 2. Passive subdomain discovery
# ----------------------------------------

echo "[INFO] Running passive Subfinder discovery"

subfinder \
    -dL "$OUT/validated-scope.txt" \
    -silent \
    -o "$OUT/subfinder.txt"

touch "$OUT/subfinder.txt"

# ----------------------------------------
# 3. Strict scope enforcement
# ----------------------------------------

echo "[INFO] Validating discovered hostnames"

python3 - <<'PY'
from pathlib import Path

roots = set(
    Path("results/validated-scope.txt")
    .read_text().splitlines()
)

discovered = set()

for line in Path("results/subfinder.txt").read_text().splitlines():
    host = line.strip().lower().rstrip(".")

    if not host:
        continue

    if any(host == root or host.endswith("." + root)
           for root in roots):
        discovered.add(host)

discovered.update(roots)

Path("results/in-scope.txt").write_text(
    "\n".join(sorted(discovered)) + "\n"
)

print(f"[INFO] In-scope hosts: {len(discovered)}")
PY

# ----------------------------------------
# 4. DNS collection
# ----------------------------------------

echo "[INFO] Running rate-limited DNS collection"

python3 scripts/dns_audit.py

# ----------------------------------------
# 5. Generate assessment summary
# ----------------------------------------

python3 scripts/report.py

echo "======================================"
echo "[INFO] Assessment completed"
echo "======================================"

cat "$OUT/summary.txt"
