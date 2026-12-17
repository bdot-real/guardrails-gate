# Demo script: three minutes

| Time | Show | Say |
|---|---|---|
| 0:00 | Portal | "Your people are already building tools with AI. This gives them a quick, safe yes." |
| 0:20 | Notes formatter: approved for personal use | "Low risk needs no meeting." |
| 0:50 | Fee tracker: sent to a reviewer | "Shared use gets a named owner and a sign-off." |
| 1:20 | Deal summarizer: blocked | "It found a hardcoded key. It shows the line and how to fix it." |
| 1:50 | Resubmit without the key: engineering, with a brief | "It isn't a rejection. Engineering starts with the purpose, data and risks already written." |
| 2:30 | Audit view | "Every decision shows its evidence, rule version and approver." |
| 2:50 | Close | "I'd buy almost all of this. The part worth building is the rules and the record." |

## Before presenting

- Run all four submissions from a clean database.
- Use a fake key that the scanner detects, and confirm that it does.
- Keep a recording in case the network or model is unavailable.
- Present it as a conversation starter, not as a view on anyone's current setup.

## Likely questions

- **Why not let the AI decide?** The same tool must get the same answer, and someone must be able to explain it.
- **What if people skip it?** Make it faster than the workaround, then tie shared hosting and data access to approval.
- **Why build it at all?** First check whether the existing security or ticketing tools can do it. See ADR 0009.
- **What would you measure?** Time to decision, share auto-approved, reviewer overrides, and tools found outside the gate.
