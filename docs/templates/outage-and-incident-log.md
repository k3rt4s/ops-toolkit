# Outage and incident log

Use this template as the running record of every outage, degradation, and incident the team handles, so patterns show up that no single ticket reveals. Keep one log per team or per [Company] service area, add an entry the same day, and review the whole log once a month. Copy the file, replace every bracketed placeholder, and delete guidance lines you do not need.

## When to record an entry

Record an entry when any of these is true:

- A service was down, degraded, or unreachable for users or customers for more than [number] minutes.
- An on-call page, monitoring alert, or user report led to unplanned work on a production system.
- A change was rolled back or failed in a way that affected a user.
- A near miss happened that would have caused an outage without luck or a quick catch.

Do not wait for the cause. Add the entry when the incident starts or ends, then fill in the cause and fix as they become known. Update the same row instead of adding a second one.

## Field definitions

| Field              | Definition                                                                              |
| ------------------ | --------------------------------------------------------------------------------------- |
| Date               | Calendar date the incident started, in [Time zone].                                     |
| Day                | Day of the week. It shows patterns such as Monday morning or end-of-month failures.     |
| Start              | Time the problem began, not the time it was noticed. Use the earliest evidence.         |
| End                | Time service was confirmed restored for users.                                          |
| Duration           | End minus start, in minutes. Use [Ongoing] until the incident ends.                     |
| Environment        | [Production, staging, development, or other environment name].                          |
| Service            | The service or system affected, named as in the [Service catalog].                      |
| What happened      | One or two plain sentences describing what users or systems experienced.                |
| Cause              | The underlying cause once known. Write [Unknown] until then, never a guess.             |
| Customer impact    | Who was affected, how many, and what they could not do. Write [None] if none.           |
| Fix                | What restored service, and any follow-up change still needed.                           |
| Communication sent | What was sent, to whom, and when, for example notice, update, and resolved message.     |
| Link               | Ticket or postmortem link. Required for any entry at or above the postmortem threshold. |

## Severity scale

Assign the severity when the entry is created and change it if the impact turns out to be larger or smaller.

| Severity | Name     | Meaning                                                                         | Example   | Postmortem |
| -------- | -------- | ------------------------------------------------------------------------------- | --------- | ---------- |
| 1        | Critical | Full outage of a critical service, data loss or exposure, or most users blocked | [Example] | Required   |
| 2        | Major    | Critical service badly degraded, or a major feature down for many users         | [Example] | Required   |
| 3        | Moderate | A feature down or slow for some users, with a workaround available              | [Example] | Optional   |
| 4        | Minor    | Small or brief effect, or a near miss, with little or no user impact            | [Example] | Not needed |

Write a postmortem for every severity [1 or 2] entry, and for any lower entry that repeats a cause already in the log. Use [incident-postmortem.md](incident-postmortem.md) and put its link in the Link column. Send user communication using [unplanned-interruption-notice.md](unplanned-interruption-notice.md).

## Log

Newest entries go at the top. Durations are in minutes.

| Date   | Day   | Start  | End       | Duration  | Environment   | Service   | What happened               | Cause              | Customer impact             | Fix                     | Communication sent         | Link                        |
| ------ | ----- | ------ | --------- | --------- | ------------- | --------- | --------------------------- | ------------------ | --------------------------- | ----------------------- | -------------------------- | --------------------------- |
| [Date] | [Day] | [Time] | [Time]    | [Minutes] | [Environment] | [Service] | [What users or systems saw] | [Cause or Unknown] | [Who and how many, or None] | [What restored service] | [Notice, update, resolved] | [Ticket or postmortem link] |
| [Date] | [Day] | [Time] | [Time]    | [Minutes] | [Environment] | [Service] | [What users or systems saw] | [Cause or Unknown] | [Who and how many, or None] | [What restored service] | [Notice, update, resolved] | [Ticket or postmortem link] |
| [Date] | [Day] | [Time] | [Ongoing] | [Ongoing] | [Environment] | [Service] | [What users or systems saw] | [Unknown]          | [Who and how many, or None] | [Pending]               | [Notice sent]              | [Ticket link]               |

## Monthly review

Hold the review in the first week of each month. The log owner is [Name], [Role]. Add a row for the month to the summary table, then work through the questions below.

| Month   | Severity 1 | Severity 2 | Severity 3 | Severity 4 | Total incidents | Total downtime (minutes) | Longest incident (minutes) | Repeat causes |
| ------- | ---------- | ---------- | ---------- | ---------- | --------------- | ------------------------ | -------------------------- | ------------- |
| [Month] | [Count]    | [Count]    | [Count]    | [Count]    | [Count]         | [Minutes]                | [Minutes]                  | [Count]       |
| [Month] | [Count]    | [Count]    | [Count]    | [Count]    | [Count]         | [Minutes]                | [Minutes]                  | [Count]       |

How to calculate the figures:

- Count by severity: count the rows for the month at each severity.
- Total downtime: add the durations of entries where users could not use the service. Count overlapping incidents once.
- Repeat causes: count causes that appear in two or more entries in the last [number] months.

Review questions:

- Which service or cause appears most often, and is there an open action to remove it?
- Did any entry lack a start time, cause, or link that should have been filled in by now?
- Did we meet the notice target of [number] minutes for severity 1 and 2 entries?
- Are there severity 1 or 2 entries without a completed postmortem?
- Which patterns by day or time suggest a scheduled job, a change window, or a staffing gap?
- What should we stop, start, or fix before the next review?

Record decisions as tickets with an owner and a due date, and note them here.

| Decision | Owner  | Ticket      | Due    |
| -------- | ------ | ----------- | ------ |
| [Action] | [Name] | [Ticket ID] | [Date] |
