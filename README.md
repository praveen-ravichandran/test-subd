
# Subdomain Takeover Assessment

Automated, authorized subdomain takeover detection
using GitHub Actions and ProjectDiscovery tools.

## Tools

- Subfinder
- dnsx
- Nuclei
- Python 3

## Setup

1. Fork or clone this repository.
2. Edit scope/domains.txt.
3. Add only authorized domains.
4. Push changes to GitHub.
5. Open the Actions tab.
6. Select Authorized Subdomain Takeover Assessment.
7. Click Run workflow.

## Results

GitHub Actions generates an assessment artifact.

The artifact contains:

- Discovered subdomains
- Validated scope
- Resolved DNS hosts
- CNAME records
- Nuclei detections
- CSV report
- Summary report

## Security

- Scope is maintained in the repository.
- No arbitrary target input is accepted.
- No resource claiming or registration is performed.
- Detection results require manual verification.

## Important

A scanner fingerprint is not proof of a
confirmed subdomain takeover.

Validate provider ownership status before
classifying any finding as exploitable.
