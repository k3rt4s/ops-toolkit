# Change and cutover runbook

Use this template for any planned change that needs a maintenance window: a migration, an upgrade, a failover, or a move of a system from one environment to another. It starts with the change request, which doubles as the request form, and continues into the runbook that is executed during the window. Copy the file, replace every bracketed placeholder, and delete guidance lines you do not need.

## When to use

- The change needs downtime, a freeze, or a coordinated hand-off between teams.
- The change touches a production system for [Company] or a shared dependency.
- Rollback is not a single command and needs a decision owner and a trigger.

For a routine change with no downtime and a one-line backout, a normal change ticket is enough.

## Change request

Complete this section first. Submit it for approval at least [number] business days before the window.

| Field          | Entry                                                                            |
| -------------- | -------------------------------------------------------------------------------- |
| Scope          | [What is changing, and what is explicitly out of scope]                          |
| Justification  | [Why the change is needed now, and the cost of not doing it]                     |
| Impact         | [Services, users, and integrations affected; expected downtime]                  |
| Test evidence  | [Where the change was rehearsed, the date, the result, and a link to the record] |
| Backout plan   | [Summary of the rollback and the point of no return]                             |
| Requested by   | [Name], [Role]                                                                   |
| Date requested | [Date]                                                                           |

### Approvals

| Approver | Role                   | Decision               | Date   |
| -------- | ---------------------- | ---------------------- | ------ |
| [Name]   | [Role], technical      | [Approved or rejected] | [Date] |
| [Name]   | [Role], service owner  | [Approved or rejected] | [Date] |
| [Name]   | [Role], change manager | [Approved or rejected] | [Date] |

## Change summary

| Field                   | Entry                                                 |
| ----------------------- | ----------------------------------------------------- |
| Change ID               | [Change ID]                                           |
| Change owner            | [Name], [Role]                                        |
| Window start            | [Date] [Time] [Time zone] / [Time] [Second time zone] |
| Window end              | [Date] [Time] [Time zone] / [Time] [Second time zone] |
| Environment             | [Environment]                                         |
| Systems in scope        | [System], [System]                                    |
| Risk                    | [Low, medium, or high], with one line on why          |
| Approver                | [Name], [Role]                                        |
| Rollback decision owner | [Name], [Role]                                        |
| Bridge or channel       | [Link or channel name]                                |

### Go and no-go criteria

Hold a go/no-go call at [Time] on [Date]. Proceed only if every line is true.

- All pre-window checklist items below are complete.
- A verified backup or snapshot of every in-scope system exists and a restore has been tested.
- Every named owner is present and reachable for the whole window.
- No open incident affects an in-scope system or its dependencies.
- The rollback decision owner has confirmed the rollback time estimate fits inside the window.

## Pre-window checklist

| Item                                                | Owner  | Due    | Done | Notes |
| --------------------------------------------------- | ------ | ------ | ---- | ----- |
| Change request approved                             | [Name] | [Date] | [ ]  |       |
| Rehearsal completed and timings recorded            | [Name] | [Date] | [ ]  |       |
| Backups or snapshots taken and restore tested       | [Name] | [Date] | [ ]  |       |
| Maintenance notice sent to affected users           | [Name] | [Date] | [ ]  |       |
| Monitoring alerts suppressed for in-scope systems   | [Name] | [Date] | [ ]  |       |
| Access and permissions confirmed for every executor | [Name] | [Date] | [ ]  |       |
| Vendor or third-party contacts on standby           | [Name] | [Date] | [ ]  |       |
| Scheduled jobs that touch in-scope systems paused   | [Name] | [Date] | [ ]  |       |
| Go/no-go call held                                  | [Name] | [Date] | [ ]  |       |

## In-window steps

Record the actual end time of each step as it finishes. Update the later start times if a step overruns.

| Step | Status      | Task                                              | Owner  | Start [Time zone] | Start [Second time zone] | Planned minutes | Actual end | Notes |
| ---- | ----------- | ------------------------------------------------- | ------ | ----------------- | ------------------------ | --------------- | ---------- | ----- |
| 1    | Not started | Announce window open on [Channel]                 | [Name] | [Time]            | [Time]                   | 5               |            |       |
| 2    | Not started | Stop dependent services and block new connections | [Name] | [Time]            | [Time]                   | 15              |            |       |
| 3    | Not started | Take final backup or snapshot                     | [Name] | [Time]            | [Time]                   | [Minutes]       |            |       |
| 4    | Not started | Apply the change to [System]                      | [Name] | [Time]            | [Time]                   | [Minutes]       |            |       |
| 5    | Not started | Reconfigure dependencies and connection settings  | [Name] | [Time]            | [Time]                   | [Minutes]       |            |       |
| 6    | Not started | Run verification and smoke tests                  | [Name] | [Time]            | [Time]                   | [Minutes]       |            |       |
| 7    | Not started | Go or rollback decision                           | [Name] | [Time]            | [Time]                   | 10              |            |       |
| 8    | Not started | Restart services, re-enable jobs and alerts       | [Name] | [Time]            | [Time]                   | [Minutes]       |            |       |
| 9    | Not started | Announce window closed                            | [Name] | [Time]            | [Time]                   | 5               |            |       |

Status values: Not started, In progress, Done, Blocked, Skipped.

## Components

List every database or component touched by the change, in the order they are processed.

| Order | Component   | Downtime required    | Dependencies                      | Size   | Stakeholders   | Notes |
| ----- | ----------- | -------------------- | --------------------------------- | ------ | -------------- | ----- |
| 1     | [Component] | [Yes or no, minutes] | [Upstream and downstream systems] | [Size] | [Name], [Role] |       |
| 2     | [Component] | [Yes or no, minutes] | [Dependencies]                    | [Size] | [Name], [Role] |       |
| 3     | [Component] | [Yes or no, minutes] | [Dependencies]                    | [Size] | [Name], [Role] |       |

## Verification and smoke tests

Run every test after the change and again after any rollback. Record the result and who ran it.

| Test                                      | Expected result                     | Result | Run by | Time |
| ----------------------------------------- | ----------------------------------- | ------ | ------ | ---- |
| [Service] responds on its health endpoint | Healthy status returned             |        | [Name] |      |
| Sign in as a standard test user           | Sign-in succeeds                    |        | [Name] |      |
| Read a known record                       | Record matches the pre-change value |        | [Name] |      |
| Write and read back a test record         | Record saved and returned           |        | [Name] |      |
| Scheduled jobs and integrations run       | No errors in the job log            |        | [Name] |      |
| Monitoring shows the system healthy       | No active alerts                    |        | [Name] |      |
| Error and warning logs reviewed           | No new errors since the change      |        | [Name] |      |

## Rollback

The rollback decision owner decides. Do not continue past the point of no return without their explicit approval.

Point of no return: [Step number and what becomes irreversible after it].

| Step | Trigger                                                       | Action                                         | Owner  | Planned minutes | Done |
| ---- | ------------------------------------------------------------- | ---------------------------------------------- | ------ | --------------- | ---- |
| R1   | Any smoke test fails and cannot be fixed in [minutes] minutes | Declare rollback on [Channel]                  | [Name] | 5               | [ ]  |
| R2   | Rollback declared                                             | Stop services and block connections            | [Name] | [Minutes]       | [ ]  |
| R3   | Services stopped                                              | Restore from the pre-change backup or snapshot | [Name] | [Minutes]       | [ ]  |
| R4   | Restore complete                                              | Revert configuration and connection settings   | [Name] | [Minutes]       | [ ]  |
| R5   | Configuration reverted                                        | Re-run verification and smoke tests            | [Name] | [Minutes]       | [ ]  |
| R6   | Tests pass                                                    | Restart services and notify stakeholders       | [Name] | [Minutes]       | [ ]  |

Automatic triggers: the window is within [minutes] minutes of ending and verification is not complete, or data integrity is in doubt.

## Post-window checklist

| Item                                                  | Owner  | Done | Notes |
| ----------------------------------------------------- | ------ | ---- | ----- |
| Services running and monitoring re-enabled            | [Name] | [ ]  |       |
| Paused jobs resumed                                   | [Name] | [ ]  |       |
| Final status sent to stakeholders                     | [Name] | [ ]  |       |
| Change record updated with actual times and outcome   | [Name] | [ ]  |       |
| Backups confirmed running against the new state       | [Name] | [ ]  |       |
| Documentation and diagrams updated                    | [Name] | [ ]  |       |
| Old resources scheduled for decommission, with a date | [Name] | [ ]  |       |
| Review held for lessons learned                       | [Name] | [ ]  |       |

## Remaining items

Track work that was not finished in the window and is still open.

| Item          | Owner  | Status                       | ETA    |
| ------------- | ------ | ---------------------------- | ------ |
| [Description] | [Name] | [Open, in progress, or done] | [Date] |
| [Description] | [Name] | [Open, in progress, or done] | [Date] |

## Communication plan

| When                 | Audience                            | Channel             | Message                                             | Sender |
| -------------------- | ----------------------------------- | ------------------- | --------------------------------------------------- | ------ |
| [Number] days before | All affected users                  | Email               | Maintenance notice with window, impact, and contact | [Name] |
| 1 day before         | Stakeholders and support            | Email and [Channel] | Reminder and go/no-go time                          | [Name] |
| Window open          | Technical team                      | [Channel]           | Window open, step 1 starting                        | [Name] |
| Each step done       | Technical team                      | [Channel]           | Step number, result, and time                       | [Name] |
| Delay or issue       | Stakeholders                        | [Channel]           | What happened, impact, new estimate                 | [Name] |
| Window closed        | All affected users                  | Email               | Change complete and who to contact for issues       | [Name] |
| Rollback             | All affected users and stakeholders | Email and [Channel] | Rolled back, current state, next steps              | [Name] |
