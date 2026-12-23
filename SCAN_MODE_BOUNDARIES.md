# Scan Mode Boundaries

Public Scanner is designed for public-asset reconnaissance and basic configuration review. Choose the least intrusive mode that answers the assessment question.

## Passive mode

Use passive mode for initial discovery. It relies on publicly available information and should avoid sending probing traffic to discovered hosts beyond what is necessary to retrieve public-source data.

Typical uses include:

- Reviewing public DNS records.
- Collecting certificate-transparency names.
- Building an initial list of candidate assets for manual verification.

Passive discovery is not proof of ownership, control, or authorization.

## Deep mode

Deep mode is for domains that you own or are explicitly authorized to assess. Before using it:

1. Confirm the exact domain and subdomain scope in writing.
2. Confirm the permitted techniques, request volume, and assessment window.
3. Add only the approved target to the local scope list.
4. Start with the narrowest check and monitor service behavior.
5. Stop if the target owner requests it or unexpected impact appears.

A local allowlist is a guardrail, not evidence of legal authorization.

## Out of scope

Public Scanner is not intended for credential attacks, brute force, account enumeration, exploitation, bypassing access controls, private-data scraping, denial-of-service, or scanning third-party systems without permission.

## Evidence handling

Keep reports private by default. Redact personal data, internal hostnames, tokens, and infrastructure details before sharing a finding outside the authorized assessment team.
