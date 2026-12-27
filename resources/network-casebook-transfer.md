# A transfer three times the approved size?

A ticket authorizes one 6,000-byte diagnostic file. The dashboard reports 18,000 bytes for the job. The next run is approaching. An analyst asks you to block the destination.

| Dashboard row | Session | Client TCP payload bytes observed |
| --- | --- | ---: |
| tap-west | transfer-T52 | 9,000 |
| tap-core | transfer-T52 | 9,000 |

Both counters include payload in packets that repeat earlier sequence ranges. The row names alone tell you little about where the packets were collected.

## Before opening the files

1. Sketch a collection arrangement in which adding the numbers double-counts traffic.
2. Write one question for the network team about the two feeds.
3. Decide what evidence from the receiver would change your recommendation.

## Inspect the fictional records

Use the [Network Investigation Casebook evidence package](https://granthaldenbooks.com/network-casebook/?utm_source=github&utm_campaign=companion). Extract the ZIP, then open the `evidence/case-02` folder. Everything can be inspected offline.

* First compare the dashboard rows with the sender capture. Group the payload by TCP sequence range within that direction and session.
* Next check the sensor map and sequence table. Keep a separate tally for observed payload and distinct sequence space.
* Finally compare your estimate with the application receipt. Match the job, file size, and approved destination.

## Handoff

Write four lines for the person taking the next shift.

- The dashboard counted …
- The collection map changes my interpretation because …
- The receiving service confirms …
- I would recommend … unless …

<details>
<summary>Compare your answer after inspecting the evidence</summary>

The second feed duplicates the first in this exercise. Each copy counts six 1,000-byte ranges and three repeated ranges, yielding 9,000 bytes observed per feed. Across both rows the dashboard adds up to 18,000. The distinct payload covers 6,000 bytes. The receiver confirms one 6,000-byte object and a digest matching the sender’s manifest. For this job, the difference alone is insufficient reason to block the destination. Keep the conclusion limited to the matched object and job.

</details>

Adapted from Case Two of *The Network Investigation Casebook* by Grant Halden. All records are synthetic.
