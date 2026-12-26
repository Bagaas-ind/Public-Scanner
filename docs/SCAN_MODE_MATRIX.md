# Scan mode boundaries

| Mode | Intended activity | Authorization expectation |
| --- | --- | --- |
| `passive` | DNS inspection and public certificate-transparency discovery | Use only domains you are permitted to assess; public data does not imply permission for intrusive follow-up |
| `active` | Low-impact HTTP/TLS inspection | Target must be present in the local authorization scope |
| `deep` | Expanded inspection, including the modules enabled for deep mode | Explicit authorization is required and the target must be in local scope |

## Before an active or deep scan
1. Obtain explicit permission from the domain owner.
2. Add the exact authorized domain to the local scope with a reason.
3. Confirm the target and selected mode before running.
4. Keep request rates and scope proportionate to the written authorization.
5. Remove the domain from local scope when the assessment ends.

The local allowlist is a safety guard, not proof of legal authorization. It does not replace written permission or a defined assessment scope.
