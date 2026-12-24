# Certificate tracker

Use this template to keep one inventory of every certificate [Company] depends on, including web server certificates, internal CA certificates, code signing certificates, and VPN client certificates, so none expires unnoticed and any certificate can be revoked quickly. The tables are layout only. Copy the file, replace every bracketed placeholder, and delete columns you do not need.

## Never store secrets here

This tracker holds facts about certificates and nothing that lets anyone use one. Private keys, key files, export passwords, PINs, and pre-shared keys never go in this tracker, in a ticket, in chat, or in email. Record only a reference to the vault entry that holds them, for example [Vault name]/[Entry name]. If a secret is pasted here by mistake, remove it, treat it as exposed, and rotate it.

A thumbprint or serial number is an identifier and is safe to record. A private key or password is not.

## Tracker details

| Field                  | Entry                       |
| ---------------------- | --------------------------- |
| Tracker owner          | [Name], [Role]              |
| Backup owner           | [Name], [Role]              |
| Last full review       | [Date]                      |
| Next full review       | [Date]                      |
| Vault used for secrets | [Vault name]                |
| Alert destination      | [Shared mailbox or channel] |

## Field definitions

| Column               | Meaning                                                             |
| -------------------- | ------------------------------------------------------------------- |
| Name                 | Short unique name for the certificate.                              |
| Type                 | Server, client, VPN client, code signing, CA, or other.             |
| Issued to            | The person, device, or service the certificate identifies.          |
| Subject or SAN       | The subject name and any subject alternative names.                 |
| Issuer               | The CA that signed it.                                              |
| Serial or thumbprint | An identifier to find the certificate again. Never a key.           |
| Issued date          | Date the certificate became valid.                                  |
| Expiry date          | Date the certificate stops being valid.                             |
| Days left            | Expiry date minus today. Recalculate at each review.                |
| Owner                | The one named person or team who renews it.                         |
| Where installed      | Systems, load balancers, devices, or applications that use it.      |
| Renewal method       | Automatic, request through the CA, or manual with the steps linked. |
| Status               | Active, Renewing, Revoked, Blocked, or Expired.                     |
| Reason blocked       | Why a certificate was revoked or blocked, and the date.             |

## Active

| Name   | Type           | Issued to        | Subject or SAN    | Issuer   | Serial or thumbprint   | Issued date | Expiry date | Days left | Owner  | Where installed | Renewal method        | Status |
| ------ | -------------- | ---------------- | ----------------- | -------- | ---------------------- | ----------- | ----------- | --------- | ------ | --------------- | --------------------- | ------ |
| [Name] | [Server]       | [Service]        | [Subject and SAN] | [Issuer] | [Serial or thumbprint] | [Date]      | [Date]      | [Days]    | [Name] | [System]        | [Automatic or manual] | Active |
| [Name] | [VPN client]   | [User or device] | [Subject]         | [Issuer] | [Serial or thumbprint] | [Date]      | [Date]      | [Days]    | [Name] | [Device]        | [Request through CA]  | Active |
| [Name] | [Code signing] | [Team]           | [Subject]         | [Issuer] | [Serial or thumbprint] | [Date]      | [Date]      | [Days]    | [Name] | [Build system]  | [Manual]              | Active |

## Revoked or blocked

Keep a revoked certificate here until it would have expired, so a reappearing certificate is recognized. Confirm the revocation list or block list has been updated and record the date.

| Name   | Type         | Issued to        | Subject or SAN | Issuer   | Serial or thumbprint   | Issued date | Expiry date | Owner  | Where installed | Status  | Reason blocked                                           |
| ------ | ------------ | ---------------- | -------------- | -------- | ---------------------- | ----------- | ----------- | ------ | --------------- | ------- | -------------------------------------------------------- |
| [Name] | [VPN client] | [User or device] | [Subject]      | [Issuer] | [Serial or thumbprint] | [Date]      | [Date]      | [Name] | [Device]        | Revoked | [Lost device, departed user, or key exposure, with date] |
| [Name] | [Type]       | [Issued to]      | [Subject]      | [Issuer] | [Serial or thumbprint] | [Date]      | [Date]      | [Name] | [System]        | Blocked | [Reason and date]                                        |

## Expired

Move a certificate here after it expires. Remove it from the systems listed under Where installed, then delete the row after [number] months.

| Name   | Type   | Issued to   | Subject or SAN | Issuer   | Serial or thumbprint   | Issued date | Expiry date | Owner  | Where installed | Status  | Replaced by                   |
| ------ | ------ | ----------- | -------------- | -------- | ---------------------- | ----------- | ----------- | ------ | --------------- | ------- | ----------------------------- |
| [Name] | [Type] | [Issued to] | [Subject]      | [Issuer] | [Serial or thumbprint] | [Date]      | [Date]      | [Name] | [System]        | Expired | [Name of replacement or None] |

## Alert thresholds

Alerts go to the owner and to [Alert destination]. Each stage has a required action.

| Days left | Alert    | Required action                                                                        |
| --------- | -------- | -------------------------------------------------------------------------------------- |
| 90        | Notice   | Owner confirms the renewal method and who will do it.                                  |
| 60        | Warning  | Renewal request submitted, or a ticket opened with a due date.                         |
| 30        | Urgent   | Replacement issued and scheduled for install. Backup owner is told.                    |
| 7         | Critical | Escalate to [Role]. Install the replacement now or accept the outage in writing.       |
| 0         | Expired  | Raise an incident. Log it in [outage-and-incident-log.md](outage-and-incident-log.md). |

Use shorter thresholds, such as [number] days, for certificates that need a change window or a third party to install.

## Renewal process

1. Find the row and confirm the owner, where installed, and renewal method.
2. Open a ticket and link it from the tracker. Record the ticket ID in [Column or notes].
3. Generate a new key and certificate request on the target system. Do not reuse the old key unless policy allows it.
4. Submit the request to the issuer and wait for the signed certificate.
5. Validate the new certificate: subject, SAN, issuer, validity dates, and the full chain.
6. Schedule the install. Use a change record if the install causes downtime. See [change-cutover-runbook.md](change-cutover-runbook.md).
7. Install the new certificate, restart or reload the service, and test with a client that does not hold a cached copy.
8. Store any new secret in the vault. Record only the vault reference here.
9. Update the tracker: add the new row, set the old row to Expired, and recalculate days left.
10. Remove the old certificate from the systems listed under Where installed.
11. Close the ticket and note the date.

## Revoking a certificate

1. Confirm the request comes from the owner, security, or [Role].
2. Revoke the certificate at the issuer and publish the updated revocation list.
3. Remove the certificate from the device or service, or block it at the VPN or gateway.
4. Move the row to Revoked or blocked and record the reason and date.
5. If a private key may have been exposed, rotate any related secret and record the incident.

## Review cadence

- Weekly: check alerts for the 30 and 7 day stages.
- Monthly: recalculate days left for every active row and confirm owners are still correct.
- Quarterly: compare the tracker against a scan of the systems for certificates that are missing from it.
- On every staff change: reassign certificates owned by the person who left, and revoke their client certificates.
