# Server build standard

Use this standard to build every new virtual server for [Company] the same way. It sets the decisions to make, the rules to follow, and the checklist to complete before handover. Fill in the build record for each server and keep it with the server's documentation.

## Placement

| Decision                        | Standard                                                                                             | This build                  |
| ------------------------------- | ---------------------------------------------------------------------------------------------------- | --------------------------- |
| Subscription or site            | Use the subscription or site that matches the [Environment] and the owning team                      | [Subscription or site]      |
| Resource group or cluster       | One group or cluster per application and environment; never mix environments                         | [Resource group or cluster] |
| Region or primary site          | Closest to the users and to the systems it depends on                                                | [Region]                    |
| Paired region or secondary site | The documented recovery pair for the primary; backups and replicas go here                           | [Paired region]             |
| Availability                    | Use an availability set, zone, or cluster for any service that cannot tolerate a single host failure | [Choice]                    |
| Tags or labels                  | Owner, application, environment, cost center, and data classification on every resource              | [Tags]                      |

## Naming convention

Pattern: `[environment code][role code][sequence]-[site code]`

- Environment code: one letter, for example `p` for production, `t` for test, `d` for development.
- Role code: two or three letters for the function, for example `web`, `app`, `db`.
- Sequence: two digits, starting at `01`.
- Site code: short code for the region or site.

Example: `pweb01-east` is the first production web server in the east site.

Names are lowercase, use letters, digits, and hyphens only, and stay within [number] characters. Check the name is unused in the inventory and in directory and DNS before you build.

## Sizing and image

- Start from the application vendor's documented minimums, then size to measured or expected load. Record the basis.
- Choose the smallest size that meets the load with headroom of [percent] percent. Resize later rather than over-provisioning now.
- Use only the approved base image: [Image name and version]. It must be current, supported, and patched. Never build from an unapproved image or an unmanaged template.
- Record the operating system, version, vCPU count, memory, and size name in the build record.

## Networking

| Rule              | Standard                                                                                                              |
| ----------------- | --------------------------------------------------------------------------------------------------------------------- |
| Security group    | A network security group or firewall policy is always attached. Never build with none                                 |
| Subnet            | Place the server in the subnet for its workload tier (web, application, data, management). Never mix tiers            |
| Public IP         | None. A public address needs written approval from [Role] and is recorded in the build record                         |
| Private address   | Static. Reserve it before the build and run an overlap check against the address inventory and all connected networks |
| DNS               | Create forward and reverse records, and remove them at decommission                                                   |
| Inbound rules     | Allow only the ports the application needs, from named sources. Deny by default                                       |
| Management access | Only from the management subnet or a jump host, with multi-factor authentication                                      |

## Disks and backup

- System disk: separate from data. Use the standard tier for the operating system.
- Data disks: one per workload need (data, logs, temporary), sized with [percent] percent growth headroom, on the performance tier the workload needs.
- Encryption at rest is on for every disk.
- Backup tier: assign one of the following and record it.

| Tier   | Use for                             | Frequency   | Retention   |
| ------ | ----------------------------------- | ----------- | ----------- |
| Gold   | Business-critical systems           | [Frequency] | [Retention] |
| Silver | Important systems                   | [Frequency] | [Retention] |
| Bronze | Rebuildable or non-critical systems | [Frequency] | [Retention] |

Run a test restore before handover and again at least every [number] months.

## Monitoring and patching

- Enroll the server in monitoring before handover: availability, CPU, memory, disk space, and the key application service.
- Alerts route to [Team or channel] with an owner and an escalation path.
- Ship system and security logs to the central log store.
- Enroll the server in the patch management group for its tier. Assign a maintenance window of [Day] [Time] [Time zone] and record it.
- Install the endpoint protection agent and confirm it reports in.
- Add the server to the asset and configuration inventory.

## Hardening baseline

- Disable or remove services, roles, and features the workload does not need.
- Allow TLS 1.2 and above only. Disable SSL and earlier TLS versions.
- Allow strong cipher suites only. Disable weak and export-grade ciphers.
- Control local administrator access: rename or disable default accounts, use unique credentials per server, and hold them in the approved vault. Grant admin rights by group, not by person.
- Require named accounts and multi-factor authentication for remote administration.
- Enable the host firewall with deny-by-default inbound rules.
- Turn on audit logging for sign-ins, privilege use, and configuration changes, and keep logs for [number] days.
- Set time synchronization to the approved source and the correct [Time zone].
- Remove default sample content, test accounts, and unused shares.
- Apply the current vendor or industry hardening benchmark and record any approved deviation.

## Build checklist

Complete every step in order. Initial and date each one. Do not hand over with an open step.

| Step                                                              | Done | By  | Date | Notes |
| ----------------------------------------------------------------- | ---- | --- | ---- | ----- |
| 1. Request approved and ticket recorded                           | [ ]  |     |      |       |
| 2. Name chosen and checked for conflicts                          | [ ]  |     |      |       |
| 3. Placement, size, and image confirmed                           | [ ]  |     |      |       |
| 4. Static private address reserved with overlap check             | [ ]  |     |      |       |
| 5. Security group created and attached                            | [ ]  |     |      |       |
| 6. Server built in the correct subnet with no public IP           | [ ]  |     |      |       |
| 7. Disks added, sized, and encrypted                              | [ ]  |     |      |       |
| 8. Operating system patched to current                            | [ ]  |     |      |       |
| 9. Hardening baseline applied and verified                        | [ ]  |     |      |       |
| 10. Joined to directory and DNS records created                   | [ ]  |     |      |       |
| 11. Local administrator access configured and credentials vaulted | [ ]  |     |      |       |
| 12. Monitoring and log shipping enabled                           | [ ]  |     |      |       |
| 13. Patch group and maintenance window assigned                   | [ ]  |     |      |       |
| 14. Endpoint protection installed and reporting                   | [ ]  |     |      |       |
| 15. Backup tier assigned and first backup completed               | [ ]  |     |      |       |
| 16. Test restore passed                                           | [ ]  |     |      |       |
| 17. Application installed and smoke tested                        | [ ]  |     |      |       |
| 18. Tags, inventory, and documentation updated                    | [ ]  |     |      |       |
| 19. Handover to the service owner accepted                        | [ ]  |     |      |       |

## Build record

Complete one record per server.

| Field                              | Entry                                  |
| ---------------------------------- | -------------------------------------- |
| Server name                        | [Name]                                 |
| Ticket                             | [Ticket ID]                            |
| Owner                              | [Name], [Role]                         |
| Application                        | [System]                               |
| Environment                        | [Environment]                          |
| Subscription or site               | [Subscription or site]                 |
| Resource group or cluster          | [Resource group or cluster]            |
| Region and paired region           | [Region], [Paired region]              |
| Operating system and version       | [OS and version]                       |
| Size (vCPU, memory)                | [vCPU], [Memory]                       |
| Image used                         | [Image name and version]               |
| Subnet and tier                    | [Subnet], [Tier]                       |
| Private address (static)           | [Address]                              |
| Public IP                          | None, or [Approval reference]          |
| Security group                     | [Group name]                           |
| Disks                              | [System size], [Data size], [Log size] |
| Backup tier                        | [Tier]                                 |
| Patch group and window             | [Group], [Day] [Time] [Time zone]      |
| Monitoring enrolled                | [Yes or no, date]                      |
| Hardening benchmark and deviations | [Benchmark], [Deviations]              |
| Built by and date                  | [Name], [Date]                         |
| Handed over to and date            | [Name], [Date]                         |
