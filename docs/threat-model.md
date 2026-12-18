# Threat model

Submitted code is untrusted, even when the submitter is trusted. They may not know what their AI assistant wrote.

| Threat | Control | What remains |
|---|---|---|
| Malicious code runs on our systems | Never executed; scanned read-only with no network | Bugs in the scanners themselves |
| Archive escapes its folder or exhausts disk | Reject absolute paths, `..` and links; cap file count and expanded size | Limits need tuning |
| Text in the code manipulates the AI reviewer | No tools, strict output schema, can only raise risk | It may hide a risk the AI would have flagged |
| A real secret reaches the model provider | Nothing is sent unless the secret scan is complete and found nothing | Secrets in unusual formats |
| Client data in sample files reaches the provider | Send source files only; data files go to a person instead; warn at upload | Data pasted into source |
| Submitter declares the wrong data class | Compare declaration to evidence (R4) | Data reached through unclear names |
| Tool changes after approval | Approval is tied to the content hash | Nothing stops use of an unapproved copy |
| Someone edits the audit log | Hash chain reveals edits | A database admin could rebuild the chain until hashes are stored elsewhere |
| Someone acts as another person in the demo portal | It accepts connections from this machine only and refuses requests from other sites | Anyone at the machine can act as anyone until company sign-in exists |
| Reviewer approves their own tool | Reviewer must differ from submitter | Collusion |

## Ordering constraint

Secret scanning must finish before the AI reviewer starts. If it fails or finds a secret, nothing is sent to the model.

## What this gate does not claim

It does not prove a tool is safe or correct. It also cannot see tools nobody submits, so adoption depends on the gate being faster than going around it.
