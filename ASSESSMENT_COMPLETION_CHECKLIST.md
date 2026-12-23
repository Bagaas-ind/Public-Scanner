# Authorized Assessment Closeout Checklist

Use this checklist when ending an authorized Public Scanner assessment.

## Before closing

- [ ] Confirm that all checks stayed within the written scope.
- [ ] Stop any active scan process.
- [ ] Record the assessment date, tool version, target scope, and scan mode.
- [ ] Separate confirmed observations from unverified leads.
- [ ] Note unavailable sources, rate limits, timeouts, and other coverage gaps.
- [ ] Remove targets from the local allowlist when they are no longer approved.

## Report review

- [ ] Remove credentials, tokens, session values, and unnecessary personal data.
- [ ] Mask email addresses and phone numbers in shared evidence.
- [ ] Avoid publishing internal IP addresses, hostnames, or sensitive DNS records.
- [ ] Include timestamps and enough context to reproduce benign observations.
- [ ] State the limits of public datasets and passive discovery.
- [ ] Do not describe an unverified lead as a confirmed vulnerability.

## After the assessment

- [ ] Store the report in an access-controlled location.
- [ ] Share findings only with the authorized recipient.
- [ ] Delete temporary copies that are no longer needed, subject to the organization's retention policy.
- [ ] Track remediation separately and obtain approval before any retest.

This checklist supports responsible handling; it does not replace the organization's authorization, retention, or incident-response requirements.
