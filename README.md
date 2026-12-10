
# Subdomain Takeover DNS Assessment

GitHub Actions-based DNS misconfiguration assessment.

## Features

- Passive subdomain discovery
- Strict root-domain scope validation
- Batched DNS investigation
- CNAME record collection
- A and AAAA record checks
- Potential dangling CNAME identification
- JSONL and CSV reporting
- GitHub Actions artifacts

## Installation

Install Python 3 and Go.

Install dependencies:

pip install -r requirements.txt

Install Subfinder:

go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

## Configure scope

Edit:

scope/domains.txt

Add only authorized domains.

## Local execution

chmod +x scripts/scan.sh

./scripts/scan.sh

## GitHub execution

1. Push the repository.
2. Open GitHub Actions.
3. Select Authorized Subdomain DNS Assessment.
4. Click Run workflow.
5. Download the assessment artifact.

## Results

results/
  validated-scope.txt
  subfinder.txt
  in-scope.txt
  dns-results.jsonl
  dns-report.csv
  potential-dangling.csv
  summary.txt
  assessment.log

## Security limitations

DNS findings are preliminary indicators.

A dangling CNAME does not prove that a third-party
resource can be claimed.

Provider-specific ownership verification and
manual security validation are required.

This project does not claim resources or modify
third-party infrastructure.
