# Unplanned interruption notice

Use these templates to tell users about an unplanned service interruption by email or on a status page. Send an initial notice, then updates, then a resolved notice. Keep every message short, factual, and free of internal jargon.

## Cadence guidance

- Send the initial notice within [minutes] minutes of confirming user impact. Do not wait for the cause.
- Send an update at the time promised in the previous message, even if nothing has changed. Say so plainly.
- Promise a next-update time you can keep. Pick a shorter interval early (every 30 minutes) and lengthen it as the incident settles (every 60 minutes or more).
- Update on any material change: scope grows, a workaround is found, or the estimate moves.
- Send the resolved notice once service is confirmed healthy, not when the fix is applied.
- Use the same channel and subject pattern throughout so messages thread together.
- State what you know, what you do not know, and when you will next know more. Never guess at a cause or a time.

## Fields used in every notice

| Field                        | Guidance                                                                  |
| ---------------------------- | ------------------------------------------------------------------------- |
| Audience                     | Who receives it, for example all users of [Service] or one customer group |
| Service impact               | What is not working, in plain words                                       |
| User impact                  | What the reader cannot do, and who is affected                            |
| Environment                  | [Environment], for example production                                     |
| Start time                   | [Date] [Time] [Time zone]                                                 |
| Estimated time to resolution | A time, or "not yet known" with when you will know                        |
| Workaround                   | A step the reader can take now, or "none available"                       |
| Next update                  | [Time] [Time zone] via [Channel]                                          |
| Point of contact             | [Name], [Role], [Contact method]                                          |

## Initial notice

Subject: [Service] unplanned interruption, [Day] [Time] [Time zone]

Audience: [Audience]

Body:

```text
We are investigating an unplanned interruption affecting [Service].

Service impact: [What is not working]
User impact: [What users cannot do and who is affected]
Environment: [Environment]
Started: [Day] [Date] at [Time] [Time zone]
Estimated time to resolution: [Estimate, or "not yet known; we will confirm by [Time]"]
Workaround: [Workaround, or "None available at this time"]

Our team is working on this now. We will send the next update by [Time] [Time zone] via [Channel].

Point of contact: [Name], [Role], [Contact method]
```

## Update

Subject: UPDATE: [Service] unplanned interruption, [Day] [Time] [Time zone]

Audience: [Audience]

Body:

```text
Update on the interruption affecting [Service].

Current status: [Investigating, cause identified, fix in progress, or monitoring]
What we know: [One or two facts, without speculation]
Service impact: [Current scope, noting any change]
User impact: [Current effect on users]
Environment: [Environment]
Started: [Day] [Date] at [Time] [Time zone]
Estimated time to resolution: [Updated estimate, or "still not known"]
Workaround: [Workaround or "None available"]

Next update by [Time] [Time zone] via [Channel], or sooner if the situation changes.

Point of contact: [Name], [Role], [Contact method]
```

## Resolved

Subject: RESOLVED: [Service] unplanned interruption, [Day] [Time] [Time zone]

Audience: [Audience]

Body:

```text
The interruption affecting [Service] is resolved.

Service restored: [Day] [Date] at [Time] [Time zone]
Total duration: [Hours and minutes]
Service impact: [What was affected]
User impact: [What users experienced]
Environment: [Environment]
Cause (summary): [One sentence, or "under review; we will share findings by [Date]"]
Action needed from you: [None, or the step users should take, such as signing in again]

If you still see problems, contact [Name], [Role], at [Contact method].

We apologize for the disruption. A review will follow, and we will share what we change as a result.
```

## Status page version

Use the same wording, split into the status page's fields.

| Status page field   | Entry                                                                 |
| ------------------- | --------------------------------------------------------------------- |
| Title               | [Service] interruption                                                |
| Status              | Investigating, Identified, Monitoring, or Resolved                    |
| Components affected | [Service], [Service]                                                  |
| Message             | The "What we know" and "User impact" lines from the matching template |
| Timestamp           | [Time] [Time zone]                                                    |

## Checklist before sending

- The subject has the right prefix (none, UPDATE, or RESOLVED), service, day, and time.
- The next-update time is realistic and in the stated time zone.
- No internal hostnames, ticket links, or blame appear in the message.
- The point of contact is reachable now.
- The same message is posted to every channel you use.
