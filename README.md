# Practical Threat Hunting

Official companion repository for the **Practical Threat Hunting** book series by **Grant Halden**.

The series combines durable threat-hunting methodology with an updateable implementation layer for endpoint, identity, cloud, SaaS, threat-intelligence, adversary-infrastructure, and AI-assisted investigations. The books explain how to reason through a hunt; this repository carries query examples, source notes, figures, errata, and platform-specific material that can change between print revisions.

- Author website: [granthaldenbooks.com](https://granthaldenbooks.com/?utm_source=github&utm_campaign=companion)
- Author contact: granthalden.author@gmail.com

## Start here: a free SOC investigation

**[Work the free pilot: The Beacon That Wasn’t](https://granthaldenbooks.com/labs/the-beacon-that-wasnt/?utm_source=github&utm_campaign=companion)**

A workstation makes regular outbound connections. Is the timing enough to justify isolation? Work through three evidence releases, record your decisions, and decide when a focused request for help would change the investigation.

- **60–90 minutes**, self-paced. No email signup, book purchase, VM, SIEM, or paid tool required.
- Thirteen fictional CSV, JSON, and JSONL evidence files, an analyst packet, worksheets, and diagrams.
- A worked solution to open **after** your final decision. Extract the ZIP and open `START-HERE.html`.
- Original synthetic training records, with documented schemas and limitations; no real incident or customer data.

### Test a handoff in five minutes

[Try a handoff test for two analysts](resources/soc-shift-handoff.md). West support acknowledges an alert one minute before the deadline. Does the next shift still need to page the duty officer? Write a short note, swap roles and check both outcomes against the worked answer. All records are fictional.

### Run a 15-minute shift exercise

Two detection runs succeeded. An approved test grant appears in the source log. The alert queue is empty. Would you sign off?

[**The Missing Alert**](https://granthaldenbooks.com/team-training/?utm_source=github&utm_campaign=companion) is a free, fictional SOC team exercise by Grant Halden. Present it one step at a time in a browser or use the three-page PDF. No signup is required.

Ask each pair of analysts to write a two-sentence handoff. Swap notes without explaining them aloud. Can the next pair name the check, its owner, and the result that would change the decision? Compare answers before revealing the facilitator key.

- Testing the rule? [Detection Engineering · 24 hands-on builds](https://granthaldenbooks.com/books/detection-engineering?utm_source=github&utm_campaign=detection)
- Running a recovery drill? [Tabletop Exercises · 12 scenarios](https://granthaldenbooks.com/books/cybersecurity-tabletop-exercises?utm_source=github&utm_campaign=tabletop)

### Onboard a commercial SOC or MDR shift

[The First 30 Days on the SOC Desk](https://granthaldenbooks.com/team-training/first-30-days/?utm_source=github&utm_campaign=companion) includes a free schedule, facilitator agenda, 15-minute opening drill and printable review sheet.

For the three optional follow-on labs, [preview Grant Halden’s $99 Starter Internal Team dashboard](https://granthaldenbooks.com/team-training/first-30-days?utm_source=github&utm_campaign=team#license). Share nine packets in stages, score five criteria and export a private coaching report for each analyst. For example, when a handoff says a file ran, ask which record shows execution and which shows only a download.

For a no-cost review, use the first drill twice. Give a fresh reader only the original note and one minute to name the decision, supporting record and next owner. Rewrite one unclear sentence, repeat with a different reader and record where they still need a hint. Use fictional client names throughout.

### Investigate a transfer discrepancy

[Would you block a transfer three times the approved size?](resources/network-casebook-transfer.md) Compare two sensor counters, repeated TCP sequence ranges, and the receiving service’s record. Write a shift handoff before opening the solution. This fictional exercise comes from *The Network Investigation Casebook* by Grant Halden.

### Continue with SOC Investigation Labs

In **Grant Halden’s** paid labs, individual learners record a decision at each stage, test it against one changed fact and compare their work with the evidence board and worked answer. Internal Team adds an offline facilitator dashboard, staged learner packets and individual coaching reports.

| Bundle | Labs | Individual | Team |
| --- | ---: | ---: | ---: |
| Starter | 3 | $29 | $99 |
| Expanded | 6 | $49 | $179 |
| Complete | 12 | $79 | $299 |

One-time USD prices before applicable tax. Each team license covers up to 10 named learners and one facilitator in one organization. Expanded includes Starter. Complete includes Expanded. Choose one bundle to avoid paying twice for the same cases. The free pilot is separate from these paid labs.

**[Compare the labs and choose an edition](https://granthaldenbooks.com/labs/?utm_source=github&utm_campaign=companion)** — purchases and digital delivery are through Grant Halden’s Gumroad store.

Prefer a short read first? [When a pattern is not a verdict](https://granthaldenbooks.com/field-notes/when-a-pattern-is-not-a-verdict/?utm_source=github&utm_campaign=companion) explores the reasoning behind the pilot. [Optional field notes by email](https://grant-halden.author-pages.com/mailing-list).

## Books in the Series

### Book 1 — Modern Techniques for the AI-Augmented SOC

**Practical Threat Hunting: Modern Techniques for the AI-Augmented SOC**<br>
*25 Hands-On Hunts Across Endpoint, Identity, Cloud, Microsoft 365, and AI Systems*

Status: **Published — First Edition, August 2026**

- [Kindle edition](https://www.amazon.com/dp/B0HFGYN38J) — ASIN `B0HFGYN38J`
- [Paperback edition](https://www.amazon.com/dp/B0HFHD55GB) — ASIN `B0HFHD55GB`
- Paperback ISBN: `9798192696538`
- [Book 1 hunt implementations](hunts/README.md#book-1--modern-techniques-for-the-ai-augmented-soc)
- [Book 1 figures](assets/figures/README.md#book-1--modern-techniques-for-the-ai-augmented-soc)
- [Book 1 Amazon A+ content assets](assets/a-plus/book-01-modern-techniques/README.md)

### Book 2 — Endpoint and Identity Threats

**Practical Threat Hunting: Endpoint and Identity Threats**<br>
*24 Hands-On Hunts for the AI-Augmented SOC*

Status: **Published — August 2026**

- [Kindle edition](https://www.amazon.com/dp/B0HFLS6MVC) — ASIN `B0HFLS6MVC`
- [Paperback edition](https://www.amazon.com/dp/B0HFNDYLTJ) — ASIN `B0HFNDYLTJ`
- Paperback ISBN: `9798193349570`
- [Book 2 hunt implementations](hunts/book-02-endpoint-and-identity/README.md)
- [Book 2 figures](assets/figures/README.md#book-2--endpoint-and-identity-threats)
- [Book 2 Amazon A+ content assets](assets/a-plus/book-02-endpoint-identity/README.md)
- [Book 2 edition information](book/endpoint-and-identity-threats.md)

### Book 3 — Cloud and SaaS Environments

**Practical Threat Hunting: Cloud and SaaS Environments**<br>
*24 Hands-On Hunts Across AWS, Azure, Microsoft 365, Google Workspace, and GitHub*

Status: **Published — First Edition, August 2026**

- [Kindle edition](https://www.amazon.com/dp/B0HFZHHHGR) — ASIN `B0HFZHHHGR`
- [Paperback edition](https://www.amazon.com/dp/B0HFZGXY3X) — ASIN `B0HFZGXY3X`
- Paperback ISBN: `9798193986522`
- Amazon A+ content published August 21, 2026 and applied to two Book 3 ASINs
- [Book 3 hunt index and reference queries](hunts/book-03-cloud-and-saas/README.md)
- [Book 3 figures](assets/figures/README.md#book-3--cloud-and-saas-environments)
- [Book 3 Amazon A+ content package](assets/a-plus/book-03-cloud-saas/README.md)
- [Book 3 edition information](book/cloud-and-saas-environments.md)

### Book 4 — Threat Intelligence and Adversary Infrastructure

**Practical Threat Hunting: Threat Intelligence and Adversary Infrastructure**<br>
*24 Hands-On Hunts for the AI-Augmented SOC*

Status: **Published — First Edition, August 2026**

- Paperback ISBN: `9798194699377`
- [Kindle edition](https://www.amazon.com/dp/B0HGCKRXP4) — ASIN `B0HGCKRXP4`
- [Paperback edition](https://www.amazon.com/dp/B0HGCZ35RS) — ASIN `B0HGCZ35RS`
- [Book 4 hunt index and reference patterns](hunts/book-04-threat-intelligence-and-infrastructure/README.md)
- [Book 4 evidence-bound AI prompts](hunts/book-04-threat-intelligence-and-infrastructure/ai-prompts.md)
- [Book 4 figures](assets/figures/README.md#book-4--threat-intelligence-and-adversary-infrastructure)
- [Book 4 technical source notes](resources/book-04-source-notes.md)
- [Book 4 edition information](book/threat-intelligence-and-adversary-infrastructure.md)

### Book 5 — Network Traffic and Command-and-Control

**Practical Threat Hunting: Network Traffic and Command-and-Control**<br>
*24 Hands-On Hunts for Network Behavior, Covert Channels, Lateral Movement, and Exfiltration*

Status: **Published — First Edition, September 2026**

- [Kindle edition](https://www.amazon.com/dp/B0HHYQJMJ2) — ASIN `B0HHYQJMJ2`
- [Paperback edition](https://www.amazon.com/dp/B0HHYWRKB9) — ASIN `B0HHYWRKB9`
- [Book 5 deterministic lab and all 24 SQL listings](hunts/book-05-network-traffic-and-command-control/README.md)
- [Book 5 figures](assets/figures/README.md#book-5--network-traffic-and-command-and-control)
- [Book 5 technical source notes](resources/book-05-source-notes.md)
- [Book 5 release manifest](resources/book-05-release-manifest.yml)
- [Book 5 edition information](book/network-traffic-and-command-and-control.md)

### Book 6 — Detection Engineering and Detection-as-Code

**Practical Threat Hunting: Detection Engineering and Detection-as-Code**<br>
*24 Hands-On Builds with Sigma, KQL, SPL, Git, Testing, and CI/CD*

Status: **Published — September 2026**

- [Kindle edition](https://www.amazon.com/dp/B0HJC26PSF) — ASIN `B0HJC26PSF`
- [Paperback edition](https://www.amazon.com/dp/B0HJBZ4PJF) — ASIN `B0HJBZ4PJF`

- [Book 6 cumulative engineering lab](engineering/book-06-detection-as-code/README.md)
- [Book 6 chapter guides](engineering/book-06-detection-as-code/docs/chapters/)
- [Book 6 evidence and limitations](engineering/book-06-detection-as-code/docs/evidence/README.md)
- [Book 6 edition information](book/detection-engineering-and-detection-as-code.md)

## Representative Visuals

### Book 1: AI Validation Loop

![AI validation loop showing the cycle from approved evidence through AI assistance, verification, analyst review, and documented output.](assets/figures/fig_3_1_ai_validation_loop.png)

### Book 2: Endpoint–Identity Pivot Loop

![Endpoint-identity pivot loop showing evidence preservation, entity resolution, identity and endpoint pivots, contextual comparison, and a documented conclusion.](assets/figures/book-02/endpoint_identity_pivot_loop.png)

### Book 3: Cloud and SaaS Evidence-Plane Map

![Six evidence planes—identity, control, data, application, workload, and network—connected through shared identity, session, resource, time, and coverage context.](assets/figures/book-03/cloud_saas_evidence_plane_map.png)

### Book 4: Time-Bound Infrastructure Graph

![Infrastructure graph connecting a message, URL, domain, IP address, BGP prefix, origin AS, and certificate through explicitly typed and time-bounded relationships.](assets/figures/book-04/time_bound_infrastructure_graph.png)

### Book 5: Network Evidence Ladder

![Six evidence stages rise from observed network facts to a bounded decision while provenance, coverage, and uncertainty remain attached.](assets/figures/book-05/B05-F01-01.png)

See the [complete figure gallery](assets/figures/README.md) for supporting visuals from all five books.

## What You'll Find Here

- Companion implementations for 25 Book 1 hunts and 24 hunts in each of Books 2 through 5
- Microsoft Defender XDR and Microsoft Sentinel KQL examples
- Selected Athena SQL, DuckDB SQL, normalized SQL, Python, Splunk SPL, CrowdStrike LogScale, PowerShell, Google Workspace Reports API pseudocode, Windows-event, Okta, and provider-neutral examples
- Evidence-bound AI analysis prompts and verification guidance
- Detection opportunities, telemetry requirements, and investigation pivots
- MITRE ATT&CK, Zeek, Suricata, IPFIX, DNS, TLS, QUIC, STIX/TAXII, MISP, OpenCTI, MITRE ATLAS, OWASP, NIST, and first-party product references
- Book figures, edition notes, errata, and corrections

## Repository Structure

- [`hunts/`](hunts/) — book-specific hunt implementations and query files.
- [`resources/`](resources/) — AI-validation, framework, query, source, and hunt-library references.
- [`book/`](book/) — series edition information and errata.
- [`assets/figures/`](assets/figures/) — supporting figures organized by book.
- [`assets/a-plus/`](assets/a-plus/) — upload-ready Amazon A+ images and module copy organized by book.

## Book vs. Repository

The **books are the durable teaching layer**: methodology, reasoning, interpretation, investigation pivots, and analyst judgment.

The **repository is the updateable implementation layer**: query syntax, field names, current schemas, source links, corrections, validation notes, and platform-specific variants.

Queries and examples must be reviewed and adapted to the target organization's telemetry, schemas, licensing, authorization boundaries, and security controls before use. See [DISCLAIMER.md](DISCLAIMER.md).

## Corrections and Feedback

If you identify an outdated field, broken query, book correction, or technical issue, open the appropriate GitHub Issue. External pull requests are not currently accepted.
