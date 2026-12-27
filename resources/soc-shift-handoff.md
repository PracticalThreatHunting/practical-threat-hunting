# A handoff test for two analysts

**Time** — five minutes. **Materials** — a blank note and a timer. All records and local rules are fictional. No software or real incident data is needed.

## Round one · writer

At 11:20 UTC you inherit this note.

> “Two alerts cleared. Check the third later.”

| Alert | Sensor | Last recorded action |
| --- | --- | --- |
| E61 | East | 11:16 · analyst closed as expected activity |
| W61 | West | 11:17 · assigned to West support |
| E62 | East | 11:19 · analyst closed as duplicate of E61 |

In this exercise, an assignment can remain open. West support owns the technical review. The incoming SOC analyst owns follow-up ticket F12. At 11:25 UTC, if W61 has no recorded closure, the analyst must page the West duty officer. Otherwise the analyst skips the page. Log the time, decision and supporting alert ID in F12. The exercise ends here.

Write a note of at most 60 words. Hand your partner only that note. Give them one minute to find the right alert, owner, time and action.

## Round two · reader

Take one update at a time. Each starts from the original state. These are the only updates before the 11:25 check.

- **A** — At 11:24 West support acknowledges W61.
- **B** — At 11:24 West support records closure of W61.

State the decision, who carries it out and where it goes in the record.

<details>
<summary>Worked note and decisions</summary>

> 11:20 UTC. E61 and E62 closed. W61 is assigned to West support and still open. Incoming SOC analyst owns F12. At 11:25 UTC page the West duty officer unless W61 has a recorded closure. Log W61, decision and time in F12.

**A** — Page at 11:25. Acknowledgment leaves the closure requirement unmet. Record W61, the page and time in F12.

**B** — Skip the page at 11:25. Log W61, its 11:24 closure and the 11:25 decision in F12.

Give one point each for the exact alert, follow-up owner, deadline, condition, correct actions on both updates and record location. If the reader needed a hint, rewrite that sentence before repeating the test.

</details>

Grant Halden · [Try another free exercise with a worked handoff](https://granthaldenbooks.com/shift-handoff/?utm_source=github&utm_campaign=companion)
