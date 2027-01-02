# Data handling and privacy

Public Scanner is intended for authorized, limited inspection. Review the following data flows before running a check.

## Local processing
- DNS, TLS, and HTTP inspection results are written to local report files when report output is enabled.
- JSON and HTML reports may contain target names, discovered public hostnames, response metadata, and findings.
- Treat generated reports as potentially sensitive operational information; store them in a private folder and remove them when no longer needed.

## Third-party requests
- Email breach lookup sends the supplied email address to the configured community lookup provider over HTTPS.
- Phone lookup currently reports that exact-match lookup is unsupported and should not transmit the phone number to a third party.
- Passive certificate-transparency discovery sends the queried domain to the configured public data source.

## Safe handling
- Use only email addresses you own or have permission to check.
- Do not commit generated reports, credentials, API tokens, or private target inventories.
- A result with no matches is not proof that an account or domain is safe.
- Check provider terms, rate limits, and privacy notices before use.

## Pre-scan authorization check

Before each run, record the approved domain or asset, the permitted scan mode, and any rate or time limits. Keep discovery within that explicit scope; do not treat a related hostname or third-party service as automatically authorized.

When reviewing a report, separate observed facts from inferred risk. Include the collection time and the scan mode so readers can interpret the result, and redact sensitive operational details before sharing it outside the authorized team.