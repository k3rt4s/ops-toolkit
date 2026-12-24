# Incident postmortem

Use this template after any incident of severity [level] or higher, and after any smaller incident that taught the team something. Write it within [number] business days of resolution while memory is fresh.

## Blameless approach

This review exists to learn how the system and our process allowed the incident, not to find someone to blame. People acted on the information they had at the time. Where a person's action contributed, ask what made that action reasonable and how the system can make the right action easier. Name roles and actions, and keep personal criticism out of the document.

## Summary

| Field             | Entry                                                         |
| ----------------- | ------------------------------------------------------------- |
| Incident ID       | [Incident ID]                                                 |
| Severity          | [Severity level]                                              |
| Start             | [Date] [Time] [Time zone]                                     |
| Detected          | [Date] [Time] [Time zone]                                     |
| Mitigated         | [Date] [Time] [Time zone]                                     |
| Resolved          | [Date] [Time] [Time zone]                                     |
| Duration          | [Hours and minutes from start to resolution]                  |
| Time to detect    | [Minutes from start to detection]                             |
| Time to mitigate  | [Minutes from detection to mitigation]                        |
| Services affected | [Service], [Service]                                          |
| Environment       | [Environment]                                                 |
| Customer impact   | [One or two sentences: who, how many, what they could not do] |
| Incident lead     | [Name], [Role]                                                |
| Author            | [Name], [Role]                                                |
| Review date       | [Date]                                                        |

## Timeline

Record events in time order using one time zone ([Time zone]). Include detection, escalation, decisions, and the actions that did and did not help.

| Time   | Event                                | Source                  | Who    |
| ------ | ------------------------------------ | ----------------------- | ------ |
| [Time] | [Change, trigger, or first symptom]  | [Log, alert, or ticket] | [Role] |
| [Time] | [Alert fired or report received]     | [Source]                | [Role] |
| [Time] | [Incident declared, lead assigned]   | [Source]                | [Role] |
| [Time] | [Hypothesis tried and result]        | [Source]                | [Role] |
| [Time] | [Mitigation applied]                 | [Source]                | [Role] |
| [Time] | [Service confirmed recovered]        | [Source]                | [Role] |
| [Time] | [Incident closed and users notified] | [Source]                | [Role] |

## Impact

- Users affected: [Number or percentage, and which groups]
- Services degraded or down: [Service], with the duration of each
- Data: [Any loss, corruption, or exposure; state none if none]
- Financial or contractual: [Service level targets missed, credits owed, or none]
- Support load: [Tickets and calls raised]
- Internal cost: [People and hours spent]

## Root cause and contributing factors

Root cause: [One or two sentences stating the underlying cause, not the trigger].

### Five whys

1. Why did the incident happen? [Answer]
2. Why did that happen? [Answer]
3. Why did that happen? [Answer]
4. Why did that happen? [Answer]
5. Why did that happen? [Answer, usually a gap in process, design, or ownership]

Stop when the answer is something the team can change. Branch the list if there is more than one cause.

### Contributing factors

- [Factor, for example a missing alert, an unclear runbook, or an untested change]
- [Factor]
- [Factor]

## What went well

- [Detection, response, or teamwork that helped]
- [Tooling or preparation that paid off]

## What went poorly

- [Delay, confusion, or gap that made the incident longer or worse]
- [Missing information, access, or ownership]

## Where we got lucky

List things that limited the damage by chance rather than by design. These are risks that did not happen this time.

- [Circumstance that could easily have made this worse]

## Action items

Every action has one owner, a ticket, and a due date. Prefer actions that prevent recurrence over actions that rely on people remembering.

Type values: Prevent (stops it happening), Detect (finds it sooner), Mitigate (reduces the impact).

| Action   | Type     | Owner  | Ticket      | Due    | Status                       |
| -------- | -------- | ------ | ----------- | ------ | ---------------------------- |
| [Action] | Prevent  | [Name] | [Ticket ID] | [Date] | [Open, in progress, or done] |
| [Action] | Detect   | [Name] | [Ticket ID] | [Date] | [Open, in progress, or done] |
| [Action] | Mitigate | [Name] | [Ticket ID] | [Date] | [Open, in progress, or done] |

## Follow-up review

Review action item progress on [Date]. Owner of the review: [Name], [Role]. Close this postmortem only when every action is done or consciously accepted with a recorded reason.

## Sharing

Distribution: [Teams and roles that receive this document]. Customer-facing summary needed: [Yes or no]. Location of the final copy: [Location].
