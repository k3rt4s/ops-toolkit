# Hardware refresh tracker

Use this template to run a recurring replacement program for laptops, desktops, servers, network gear, and other devices at [Company], from the age policy through planning, buying, deploying, and secure disposal. Copy the file, replace every bracketed placeholder, and delete device classes you do not manage. Keep one copy per fiscal year.

## Program details

| Field                | Entry                         |
| -------------------- | ----------------------------- |
| Program owner        | [Name], [Role]                |
| Budget owner         | [Name], [Role]                |
| Fiscal year          | [Year]                        |
| Inventory source     | [Asset system or spreadsheet] |
| Last inventory check | [Date]                        |
| Vendor or reseller   | [Vendor]                      |

## Refresh policy

A device becomes a refresh candidate when it reaches the replacement age, or sooner if it fails the early replacement tests. Adjust the ages to match your warranty terms and workload.

| Device class             | Replacement age (years) | Review age (years) | Notes                                              |
| ------------------------ | ----------------------- | ------------------ | -------------------------------------------------- |
| Laptop                   | [number]                | [number]           | [For example, battery health or performance tests] |
| Desktop                  | [number]                | [number]           | [Notes]                                            |
| Workstation              | [number]                | [number]           | [Notes]                                            |
| Mobile phone or tablet   | [number]                | [number]           | [Notes]                                            |
| Server                   | [number]                | [number]           | [Align with support end dates]                     |
| Network switch or router | [number]                | [number]           | [Align with vendor support end]                    |
| Wireless access point    | [number]                | [number]           | [Notes]                                            |
| Firewall                 | [number]                | [number]           | [Notes]                                            |
| Printer                  | [number]                | [number]           | [Notes]                                            |
| Peripheral               | [number]                | [number]           | [Replace on failure]                               |

Early replacement tests. Replace sooner if any is true:

- The device is out of warranty and out of vendor support.
- It cannot run the supported operating system or security updates.
- Repeat repairs exceed [number] in [number] months, or a repair costs more than [percent] of a new device.
- It no longer meets the performance needs of the user's role.
- It has a safety, battery, or physical damage problem.

Condition values: Good, Fair, Poor, Failed.

Action values: Keep, Replace, Reassign, Retire.

## Task list

| Step | Task                                                        | Owner  | Due    | Status        | Notes |
| ---- | ----------------------------------------------------------- | ------ | ------ | ------------- | ----- |
| 1    | Update the inventory and confirm every device and user      | [Name] | [Date] | [Not started] |       |
| 2    | Calculate age and warranty end for each device              | [Name] | [Date] | [Not started] |       |
| 3    | Apply the policy and mark each device with an action        | [Name] | [Date] | [Not started] |       |
| 4    | Build the quarterly forecast of counts and cost             | [Name] | [Date] | [Not started] |       |
| 5    | Submit and get the budget approved                          | [Name] | [Date] | [Not started] |       |
| 6    | Choose models and confirm pricing and lead times            | [Name] | [Date] | [Not started] |       |
| 7    | Place orders and record order numbers                       | [Name] | [Date] | [Not started] |       |
| 8    | Receive, tag, and add new devices to the inventory          | [Name] | [Date] | [Not started] |       |
| 9    | Image and configure devices, and test the build             | [Name] | [Date] | [Not started] |       |
| 10   | Schedule users and deploy the new devices                   | [Name] | [Date] | [Not started] |       |
| 11   | Migrate user data and confirm the user can work             | [Name] | [Date] | [Not started] |       |
| 12   | Collect old devices and match them to the inventory         | [Name] | [Date] | [Not started] |       |
| 13   | Wipe each old device and record it in the data wipe record  | [Name] | [Date] | [Not started] |       |
| 14   | Obtain certificates of destruction from the disposal vendor | [Name] | [Date] | [Not started] |       |
| 15   | Dispose, donate, or recycle and update the inventory        | [Name] | [Date] | [Not started] |       |
| 16   | Close the program and review results against the forecast   | [Name] | [Date] | [Not started] |       |

## Device list

Age is in years from the purchase date to today. Target quarter is the quarter the device will be replaced, for example [Year] Q1.

| Asset tag   | Type      | Model   | User or role      | Purchase date | Age     | Warranty end | Condition | Action     | Target quarter |
| ----------- | --------- | ------- | ----------------- | ------------- | ------- | ------------ | --------- | ---------- | -------------- |
| [Asset tag] | [Laptop]  | [Model] | [User or role]    | [Date]        | [Years] | [Date]       | [Good]    | [Replace]  | [Year Q1]      |
| [Asset tag] | [Desktop] | [Model] | [User or role]    | [Date]        | [Years] | [Date]       | [Fair]    | [Keep]     | [None]         |
| [Asset tag] | [Server]  | [Model] | [Role or service] | [Date]        | [Years] | [Date]       | [Poor]    | [Replace]  | [Year Q2]      |
| [Asset tag] | [Switch]  | [Model] | [Location]        | [Date]        | [Years] | [Date]       | [Good]    | [Reassign] | [Year Q3]      |

## Forecast by quarter

Estimated cost is the count multiplied by the unit cost, plus tax, shipping, licenses, and accessories. Keep a contingency of [percent] percent.

| Quarter   | Device class | Count   | Unit cost | Estimated cost | Notes   |
| --------- | ------------ | ------- | --------- | -------------- | ------- |
| [Year] Q1 | [Laptop]     | [Count] | [Cost]    | [Cost]         | [Notes] |
| [Year] Q1 | [Desktop]    | [Count] | [Cost]    | [Cost]         | [Notes] |
| [Year] Q2 | [Server]     | [Count] | [Cost]    | [Cost]         | [Notes] |
| [Year] Q2 | [Network]    | [Count] | [Cost]    | [Cost]         | [Notes] |
| [Year] Q3 | [Class]      | [Count] | [Cost]    | [Cost]         | [Notes] |
| [Year] Q4 | [Class]      | [Count] | [Cost]    | [Cost]         | [Notes] |

Totals:

| Measure         | Value    |
| --------------- | -------- |
| Total devices   | [Count]  |
| Estimated cost  | [Amount] |
| Contingency     | [Amount] |
| Approved budget | [Amount] |
| Variance        | [Amount] |

## Data wipe record

Record every device before it leaves [Company] control. Wipe by the method in the data sanitization standard ([Standard name]). Use physical destruction for devices that cannot be wiped. Keep the certificate of destruction with this record for [number] years.

| Asset tag   | Serial number | Type   | Date collected | Data encrypted | Wipe method | Wiped by | Date wiped | Verified by | Certificate reference | Final disposition                 |
| ----------- | ------------- | ------ | -------------- | -------------- | ----------- | -------- | ---------- | ----------- | --------------------- | --------------------------------- |
| [Asset tag] | [Serial]      | [Type] | [Date]         | [Yes or no]    | [Method]    | [Name]   | [Date]     | [Name]      | [Certificate ID]      | [Recycled, donated, or destroyed] |
| [Asset tag] | [Serial]      | [Type] | [Date]         | [Yes or no]    | [Method]    | [Name]   | [Date]     | [Name]      | [Certificate ID]      | [Disposition]                     |

Rules for the wipe record:

- No device is released, donated, or sold until its row is complete and verified by a second person.
- Remove the device from management tools, directory, and monitoring, and revoke any certificates it held.
- Remove asset tags and any labels that identify [Company] before release.
- Disposal vendor: [Vendor]. Pickup reference: [Reference].
