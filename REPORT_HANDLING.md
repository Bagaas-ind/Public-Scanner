# Report handling and interpretation

Public Scanner writes JSON/HTML reports locally. Treat those files as potentially sensitive, even when contact details are masked.

## Protect generated reports

- Store reports in a directory with access limited to the assessment team.
- Do not commit reports from real targets to a public repository.
- Remove or redact personal data, internal hostnames, tokens, and unrelated findings before sharing.
- Keep only the reports needed for the agreed retention period, then securely delete the rest.
- Do not upload reports to third-party services without the data owner's approval.

## Interpret findings carefully

- DNS records and certificate-transparency entries can be stale.
- A discovered subdomain is not necessarily owned by the same organization or in scope.
- A reachable HTTP endpoint does not establish application security.
- An absent breach match means only that the queried source returned no match; it does not prove an email address has never appeared in a breach.
- Phone validation and masking are not phone-number breach lookup.

## Reproducibility

When documenting a result, include the scan timestamp, selected mode, target scope, tool version, and relevant error messages. Keep raw evidence private and avoid publishing personal contact information.

## Incident response

If a scan unexpectedly exposes sensitive data, stop further collection, restrict access to the report, notify the authorized owner through the agreed channel, and follow their incident-handling instructions. Do not investigate beyond the approved scope.