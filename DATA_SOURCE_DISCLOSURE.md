# Data Source Disclosure

Public Scanner combines local checks with a small set of external public data sources. A result is only as complete and current as the source queried.

## Current external sources described by the project

| Source | Use | Important limitation |
| --- | --- | --- |
| Certificate Transparency via crt.sh | Passive discovery of certificate names associated with a domain. | Certificates may be absent, delayed, duplicated, or unrelated to currently active hosts. |
| Certificate Transparency via Cert Spotter | Additional passive certificate-name discovery. | Coverage and freshness depend on the provider's dataset and service availability. |
| XposedOrNot Community API | User-initiated email breach lookup. | Community dataset coverage is not universal; service limits and matching behavior apply. |

DNS and HTTP/TLS checks query the relevant public infrastructure or target host directly. They are observations at the time of the scan, not a complete inventory of an organization's assets.

## Interpreting results

- A discovered subdomain is a lead for authorized asset inventory, not proof that the host is active.
- No breach match does not prove an email address has never appeared in an incident.
- A breach entry does not establish that every listed data category belongs to the person submitting the address.
- DNS records can change between scans and may be cached by resolvers.
- Provider outages, rate limits, and network errors can produce incomplete results.

## Privacy

Only submit an email address you own or are authorized to check. The email-check workflow sends the submitted address to its configured external provider over HTTPS. Do not submit another person's address without consent.

Review the provider's current privacy policy and terms before relying on an external dataset for a sensitive decision.
