# Authorized assessment workflow

Public Scanner is intended for public-surface review of domains you own or are explicitly authorized to assess. A local allowlist is a guardrail, not proof of permission.

## 1. Establish scope

Before scanning, record:

- The exact domain and any permitted subdomains.
- The person or organization granting permission.
- The allowed assessment window.
- Whether active HTTP/TLS checks are permitted.
- Any excluded hosts, paths, or third-party services.

Do not infer authorization from a domain being publicly reachable.

## 2. Start with passive checks

Use passive DNS and certificate-transparency discovery first. Review discovered names manually; third-party infrastructure and stale records may appear in results.

## 3. Add only approved targets

For a domain you control, add the exact approved target to the local scope:

```bash
public-scanner scope add example.com --reason "Owned domain; approved assessment"
public-scanner scope list
```

The reason is an audit note, not an authorization token.

## 4. Run only the permitted mode

```bash
public-scanner scan example.com --mode passive
```

Use active/deep mode only when the written scope explicitly permits it. Keep request rates conservative and stop if the service becomes unstable or the owner asks you to stop.

## 5. Close the assessment

Remove the target when work is complete:

```bash
public-scanner scope remove example.com
public-scanner scope list
```

## Reporting limits

A missing finding is not proof that a system is secure. DNS, certificate, and HTTP observations are point-in-time signals and may be incomplete. Do not use this tool for exploitation, credential testing, private-data access, or denial-of-service.