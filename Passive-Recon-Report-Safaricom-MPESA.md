# Passive Recon Report: Safaricom / M-PESA

**Author:** [Your name] | **Date:** 14 December 2026 | **Mission:** Offensive, Recon fundamentals
**Classification:** Keep unlisted/private. The target's program forbids public disclosure of vulnerability reports (see section 1).

---

## 1. Target and disclosure policy

**Target:** Safaricom PLC (Kenya), with focus on the M-PESA mobile-money platform. This is a telco and fintech operator, and a high-value regional target.

**Public disclosure policy:** https://hackerone.com/mpesa (policy history: https://hackerone.com/mpesa/policy_versions)

Key points from the policy text (latest version I could read, dated 31 July 2025):
- Disclosure declaration is "Limited": reports may not be made public.
- Social engineering, DoS, brute force, banner-grabbing/host-header issues, subdomain takeover reports and automated-scanner output are out of scope.
- A leaked-credentials clause accepts reports of admin-level or service-account credentials on the M-PESA attack surface, but not customer personal credentials or MFA-protected ones.
- An earlier version (29 July 2025) excluded subdomains containing: uat, oat, mat, dev, jenkins, sandpit, nonprodss, test, miniapps. Later versions I saw dropped that list.
- Employees and contractors have a separate reporting address (mpabugbounty@safaricom.co.ke).

**Scope caveat:** HackerOne renders the structured scope table with JavaScript, which I could not read passively. This report therefore treats `safaricom.co.ke` as the parent brand surface and does not claim every host below is in bounty scope. Confirm against the live scope table before any active work.

## 2. Method: OSINT source classes and tools

| # | Source class | Named tools / sites | Used for |
|---|---|---|---|
| 1 | Certificate transparency and passive DNS aggregators | subanalyzer.com, C99 Subdomain Finder, WebTechSurvey (CT/crt.sh-derived data) | Subdomain inventory |
| 2 | Traffic and technology profiling | webrate.org, WebTechSurvey | Which hosts matter, tech hints |
| 3 | Code hosting | GitHub search | Third-party repos referencing the target's APIs |
| 4 | Job boards and recruiting platforms | MyJobMag, Fuzu, BrighterMonday, Built In | Technology stack, security roles |
| 5 | Third-party security ratings | UpGuard (passive monitoring) | Email, header and takeover posture |
| 6 | Bug-bounty platform records | HackerOne policy pages | Rules, scope hints, disclosure terms |
| 7 | News and court reporting | TechCabal, Techweez, Techeconomy | Incident history and context |
| 8 | ASN, BGP and DNS data | bgp.he.net, ipinfo.io, PeeringDB, bigdatacloud, hashXP | Network ownership, hosting model |

All data came from third parties. No request was sent to any Safaricom or M-PESA host.

## 3. External surface

### 3.1 Subdomain inventory
- **Count:** subanalyzer.com lists **1,272** discovered subdomains of `safaricom.co.ke`. This is an aggregator count that includes historic and possibly dead names, and it was not independently verified. Re-run a CT query (crt.sh) or `subfinder -passive` to confirm before submitting.
- **Three examples with security relevance:**
  - `cardpayments-internal.safaricom.co.ke` (payments-adjacent, "internal" in the name)
  - `channelsawsprod.safaricom.co.ke` (names both the cloud provider and the production tier)
  - `adfs.safaricom.co.ke` (Microsoft identity federation, publicly resolvable)
- **Other patterns in the sample:** `channelsawsuat`, `channelssandbox`, `cardpaymentsawsuat`, `devapix`, `vault`, `2fa`, `webexadmin`, `webexmedia`, `dealerportal`, `daraja`, plus sub-brand trees such as `afya.` and `tm.`.
- **Freshness warning:** the C99 sample is from a scan dated 2 October 2023, so some of those names may no longer exist.
- **Traffic ranking (webrate.org):** the root domain, then `developer`, `webmail`, `selfcare`, `business`, `domains`, `internet`, `adfs`.

### 3.2 Exposed services and third-party SaaS dependencies (inferred)
- Cisco Webex (`webex`, `webexadmin`, `webexmedia` hostnames)
- Microsoft ADFS for identity federation
- Oracle Cloud-hosted recruiting portal (job application redirects)
- A public developer portal and the Daraja API ecosystem
- Hybrid and multi-cloud: AWS, Azure, GCP and OCI named in job ads; hostnames show AWS naming

### 3.3 Code repositories
Many third-party repositories integrate Safaricom's Daraja API, for example `savannabits/daraja`, `Psycadelik/mpesa`, `L00P3R93/daraja-mpesa`, `fbiego/android-mpesa-api`, `CreamyMilk/DarajaSTK` and `levizwannah/mpesa-sdk-php`. Their READMEs publish the configuration convention: consumer key, consumer secret, paybill or till, passkey, initiator credential, and callback/validation URLs. I read README-level content only. I did not open commit histories, `.env` files or any secret.

### 3.4 Employee and hiring mentions
Public job ads (infrastructure SRE, DevSecOps, cloud infrastructure, data architect, big data) name: Kubernetes (EKS/AKS/GKE/OpenShift), VMware ESXi/KVM, Kafka, Oracle GoldenGate, Oracle/MySQL/MongoDB/Cassandra, Hadoop/NiFi/Airflow, Jenkins/GitLab CI, Terraform/Ansible, and Dell/Cisco/Huawei hardware. No individuals were profiled. Only published role requirements and published reporting mailboxes were used.

### 3.5 DNS and ASN mapping (self-hosted vs third-party)
- **Network ownership:** Safaricom Limited originates **AS33771** (AFRINIC, allocated 2005) and a separate **AS37061** that peers with it and carries enterprise ranges (bgp.he.net, ipinfo.io, PeeringDB, bigdatacloud). Address-space totals differ by source (roughly 1.8M to 3.3M IPv4), so I treat the size as "very large" rather than quoting one number.
- **Self-hosted versus SaaS:** Safaricom owns a lot of its own address space (many prefixes carry ROA-valid routes), so much of the estate is self-hosted. The cloud signals are the AWS-named hostnames in section 3.1 and job ads naming AWS, Azure, GCP and OCI. Cloudflare appears as a downstream network of AS33771.
- **Shared DNS and hosting for third parties:** ipinfo lists roughly 8,900 to 10,000 domains hosted on this ASN. Name servers `ns1` to `ns4.safaricombusiness.co.ke` also serve unrelated Kenyan domains (hashXP shows a government domain using them). This is a different brand and domain from M-PESA, so it is out of scope for this target, but it shows a shared-infrastructure blast radius.
- **Gap:** I could not retrieve the A, MX and NS records of `safaricom.co.ke` itself through a passive third-party view in this session. UpGuard reports a DMARC reject policy and strict SPF for the domain (section 5). To fill the gap, open `https://bgp.he.net/dns/safaricom.co.ke` in your browser and add the records.

## 4. Top three findings

### Finding 1: Hostnames leak environment tiers, cloud provider and payment/identity systems (Medium)
**Evidence:** `channelsawsprod`, `channelsawsuat`, `channelssandbox`, `cardpayments-internal`, `devapix`, `vault`, `2fa`.
**Impact reasoning:** The names tell an attacker which cloud hosts production, which hosts are likely weaker UAT/sandbox twins, and where card-payment and secrets-management services sit. That narrows target selection for phishing pretexts, certificate-based recon and later active testing. For a platform that moves money, non-production environments reachable on the public internet are the classic route to real data or credentials. Note the policy's own history excluded `uat`, `oat`, `dev`, `jenkins` and `sandpit` names, which suggests such hosts exist.
**For the security team:** audit which of these names resolve publicly today, put non-production behind VPN or SSO, and consider wildcard or private-CA certificates to reduce CT leakage.

### Finding 2: Third-party Daraja integration repos are a credential-leak surface outside the vendor's control (High, ecosystem risk)
**Evidence:** Public repos advertise the exact variable names for consumer key/secret, shortcode passkeys, initiator credentials and callback URLs, and many are tutorial-grade code that merchants copy.
**Impact reasoning:** Any merchant who commits a real `.env` exposes credentials that can be used for STK-push abuse, fraudulent callbacks or reversal calls against their own shortcode. The policy accepts leaked service-account credentials only when they touch M-PESA infrastructure, so merchant-level leaks fall into a gap nobody owns. This is the most likely path to real financial loss in the ecosystem.
**For the security team:** run continuous secret scanning for Daraja key patterns across public GitHub, notify affected merchants, and publish a "never commit secrets" integration guide.

### Finding 3: Identity edge and published stack create a ready-made password-spray and pretexting profile (Medium)
**Evidence:** `adfs`, `2fa`, `webmail` and Webex hostnames are public, and `adfs` and `webmail` rank among the most-visited subdomains. Job ads publish the CI/CD, cloud and database stack.
**Impact reasoning:** A public ADFS endpoint is the usual entry point for password spraying against staff. Combined with a known stack, an attacker can write convincing recruiter or vendor pretexts ("Jenkins migration", "OpenShift upgrade") and pick the likely-valid credential formats. Email spoofing is well defended (see section 5), so attackers pivot to credential attacks and phishing from look-alike domains.
**For the security team:** enforce MFA and smart lockout on ADFS, monitor for spray patterns, and keep CI/CD systems off the public internet.

**Context from press reporting (not findings):** a Safaricom-backed health platform (M-Tiba) was reported breached in October 2025; a Kenyan court in May 2026 found Safaricom liable over a customer data breach and cited systemic security failures; and a six-year home-fibre shared-password flaw was reported fixed in July 2025. These raise the likelihood that data-governance gaps exist.

## 5. Positive controls observed (UpGuard, October 2026)
- Overall rating 850 out of 950
- DMARC policy not `none`, strict SPF (no `~all`), no subdomain-takeover condition detected
- Server and X-Powered-By headers not exposed
- Weaker points reported: CSP contains `unsafe-eval`, and HSTS lacks `includeSubDomains`

## 6. Scope line and activity log

**Scope line (drawn before any activity):**

| In scope for this report | Off-limits |
|---|---|
| Public third-party data about Safaricom / M-PESA (CT and DNS aggregators, BGP/ASN registries, GitHub READMEs, job ads, news, HackerOne policy text) | Any direct request to a Safaricom or M-PESA host, name server or API |
| Reading the published HackerOne policy and its version history | Any asset not confirmed in the live HackerOne scope table |
| Aggregate role and technology information from job ads | Named employees, personal accounts, customer data |
| | Breach dumps, paste sites, opening any committed secret |

**Activity log (all on 14 December 2026, EAT, approximate):** policy and target search; subdomain aggregator and technology-profile review; GitHub README review; job-ad review; UpGuard and press review; ASN and DNS aggregator review. Replace this with your own timestamps and add screenshots of the policy page as evidence of what the rules said that day.

**Reporting route if a real issue is later confirmed:** only through the program at https://hackerone.com/mpesa, never publicly, and only after validating scope. This report contains no validated vulnerability.

**People and code pass:** code was covered in section 3.3 and people only at aggregate level in section 3.4 (role requirements, published mailboxes). A LinkedIn headcount of security and DevOps roles would add little here and risks profiling individuals, so I left it out. If you add it, record counts only, not names.

## 7. What was NOT done, and why
- **No packets to target infrastructure:** no port scans, no HTTP requests, no header or banner probes, no DNS queries to the target's nameservers. The brief requires passive-only work and the policy bans automated scanning.
- **No validation of any finding:** everything above is a hypothesis from third-party data. Nothing is claimed as a confirmed vulnerability.
- **No secrets accessed:** I did not open `.env` files, commit histories, paste sites or breach dumps, and did not test any credential.
- **No social engineering or employee profiling:** no outreach, no LinkedIn mining of named staff.
- **Nothing submitted to the program,** and no vulnerability details published (policy forbids it).

## 8. Limitations
- The A, MX and NS records of `safaricom.co.ke` were not retrieved (section 3.5).
- Subdomain counts come from aggregators and may include stale names; C99 data is from 2023.
- HackerOne's scope table was not readable, so bounty scope per host is unconfirmed.
- UpGuard results are a vendor's passive assessment, not a first-party audit.

## 9. Sources
- https://bgp.he.net/AS33771 and https://ipinfo.io/AS33771
- https://www.peeringdb.com/net/12078 and https://bigdatacloud.com/asn-lookup/AS33771
- https://hashxp.org/en/dns-lookup/ke/go/cob
- https://hackerone.com/mpesa/policy_versions
- https://subanalyzer.com/domain/safaricom.co.ke
- https://subdomainfinder.c99.nl/scans/2023-10-02/safaricom.co.ke
- https://webtechsurvey.com/website/safaricom.co.ke
- https://webrate.org/index.php/site/safaricom.co.ke/
- https://www.upguard.com/security-report/safaricom-plc
- https://github.com/savannabits/daraja and https://github.com/Psycadelik/mpesa
- https://www.fuzu.com/kenya/jobs/engineer-infrastructure-sre-safaricom-0dd91473
- https://www.myjobmag.co.ke/jobs/careers-at-safaricom-kenya-15
- https://www.brightermonday.co.ke/listings/m-pesa-africa-senior-data-architect-gw2rg2
- https://techweez.com/2026/05/18/safaricom-data-breach-high-court-ruling/
- https://techcabal.com/2025/10/28/safaricom-backed-m-tiba-hacked-exposing-4-8-patient-records/
- https://techeconomy.ng/safaricom-shuts-down-six-year-internet/
