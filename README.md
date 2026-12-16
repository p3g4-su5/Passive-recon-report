# Passive Recon Report: Safaricom / M-PESA

Passive-only OSINT assessment of Safaricom / M-PESA's external attack surface, produced for the Offensive: Recon fundamentals mission (December 2026).

> **Passive only.** No packets, requests or probes were sent to any Safaricom or M-PESA host. All data came from third-party sources (certificate transparency and DNS aggregators, BGP/ASN registries, GitHub, job boards, security-rating sites, press).
> **No vulnerabilities were validated or reported here.** The target's HackerOne program forbids public disclosure of vulnerability reports, so this repository should stay private or unlisted.

## Contents

| File | Description |
|---|---|
| [`Passive-Recon-Report-Safaricom-MPESA.md`](Passive-Recon-Report-Safaricom-MPESA.md) | Full 2-4 page report |

## Target and policy

- **Target:** Safaricom PLC, focus on M-PESA (telco and fintech, Kenya)
- **Disclosure policy:** https://hackerone.com/mpesa (limited disclosure)

## What the report covers

1. Target and disclosure-policy summary, with scope caveats
2. Eight OSINT source classes with named tools
3. External surface: subdomain inventory (count and examples), third-party SaaS dependencies, code repositories, hiring and employee mentions, DNS and ASN mapping
4. Top three findings with impact reasoning:
   - Hostnames that leak environment tiers, cloud provider and payment/identity systems
   - Third-party Daraja integration repos as a credential-leak surface
   - Identity edge (ADFS, webmail, 2FA) plus the stack published in job ads
5. Positive controls observed
6. Scope line and activity log
7. What was **not** done, and why
8. Limitations
9. Sources

## Limitations

- Subdomain counts come from aggregators and may include stale names. [Update this line with your own crt.sh / `subfinder -passive` count once you have run it.]
- HackerOne's structured scope table was not readable passively, so per-host bounty scope is unconfirmed. [Update this line once you have checked the live table.]
- Findings are hypotheses from public data, not confirmed vulnerabilities.

## AI use

Claude was used to gather and structure passive sources and draft the report. [Add what you verified and edited yourself.]

## Author

[Your name] | [Date] | Mission: Offensive, Recon fundamentals
