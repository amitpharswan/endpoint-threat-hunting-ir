---
date: 2026-11-26
platform: Windows 11 ARM64
project: Enterprise Endpoint Threat Hunting & Incident Response Platform
scenario_id: WIN-01
status: Completed --- evidence retention checklist remains
title: WIN-01 --- Windows System and User Discovery
---

# WIN-01 --- Windows System and User Discovery

> **Scenario status:** Completed for the executed lab lifecycle.\
> **Evidence status:** Detection and investigation results were
> observed; the supporting raw exports, screenshots, and hashes must be
> retained in the repository evidence package before public release.\
> **Classification:** Controlled, benign discovery simulation. No
> compromise was established.

## 1. Executive summary

This scenario validated whether ordinary Windows system and account
discovery activity could be observed, investigated, detected, alerted
on, and presented through the project's Splunk and Velociraptor
components.

Six commands were executed in a normal PowerShell session on the
monitored Windows 11 endpoint:

-   `hostname`
-   `whoami`
-   `whoami /groups`
-   `systeminfo`
-   `Get-LocalUser`
-   `Get-Process | Select-Object -First 15`

The investigation established the following:

1.  Windows Security Event ID **4688** provided process-creation
    evidence for the native executables `hostname.exe`, `whoami.exe`,
    and `systeminfo.exe`.
2.  PowerShell Operational Event ID **4104** contained script-block text
    for `Get-LocalUser` and `Get-Process | Select-Object -First 15`.
3.  These event categories were searchable in Splunk under `index=main`.
4.  Velociraptor's Windows EVTX collection returned relevant Security
    4688 and PowerShell 4104 records.
5.  The scheduled Splunk alert
    **`EDR - Windows Scenario 1 - Discovery Alert`** was confirmed in
    Triggered Alerts after a fresh `hostname` execution. The observed
    result was `hostname | 4688 | 1`.
6.  The six-panel dashboard
    **`EDR - Windows Scenario 1 - Discovery Monitoring`** was refreshed
    and all six panels were confirmed populated.
7.  The temporary Velociraptor health-check file was removed. A
    subsequent `Test-Path` returned `False`.

This is a successful telemetry, investigation, search, alert, and
dashboard validation for the tested commands. It is **not** evidence of
a real compromise or proof that every form of discovery is detectable.

## 2. Scenario identification

  -----------------------------------------------------------------------
  Field                               Value
  ----------------------------------- -----------------------------------
  Scenario ID                         WIN-01

  Scenario name                       Windows System and User Discovery

  Target                              `DESKTOP-PPSKJ22`

  Target OS                           Windows 11 ARM64

  Target IP                           `192.168.64.8`

  User context observed               `DESKTOP-PPSKJ22\window` / account
                                      field `window`

  Splunk index                        `main`

  Central SIEM                        Splunk Enterprise on Mac M1

  Endpoint investigation              Velociraptor

  Velociraptor Windows client ID      `C.04b758b6559ce265`

  Primary Windows telemetry           Security 4688; PowerShell
                                      Operational 4104

  Scenario date                       2026-11-26

  Result                              Detection and alert validated; no
                                      compromise established
  -----------------------------------------------------------------------

### 2.1 Lab topology relevant to this scenario

  -----------------------------------------------------------------------
  System                  Role                    Lab address
  ----------------------- ----------------------- -----------------------
  Mac M1                  Splunk Enterprise and   `192.168.64.1`
                          Velociraptor Server     

  Windows 11 ARM64        Monitored endpoint      `192.168.64.8`

  Ubuntu ARM64            Other monitored         `192.168.64.5`
                          endpoint; not target in 
                          this scenario           

  Kali Linux ARM64        Simulation node in the  `192.168.64.6`
                          wider lab; not used to  
                          initiate these six      
                          commands                
  -----------------------------------------------------------------------

**Important scope note:** The six discovery commands documented here
were executed interactively on the Windows endpoint. This particular run
was not initiated from Kali. Do not describe it in GitHub as a
Kali-to-Windows remote attack. It is a controlled endpoint discovery
simulation used to validate the detection and investigation pipeline.

## 3. Attack / behavior explanation

### 3.1 What is system and user discovery?

System and user discovery is the collection of information about a host,
its operating system, local accounts, security groups, and running
processes. An operator may perform these actions during legitimate
administration, troubleshooting, or after gaining access to a system.

The same behavior can also occur during the discovery phase of an
intrusion. The commands in this exercise are built-in Windows utilities
and PowerShell cmdlets; their presence alone does not make an event
malicious.

### 3.2 Why defenders care

Discovery can help an operator understand:

-   Which machine is being accessed.
-   Which user account is active.
-   Which groups and privileges are associated with that account.
-   Which Windows version and system configuration are present.
-   Which local accounts exist.
-   Which processes are running.

A useful detection therefore considers the command, process lineage,
user, time, host, surrounding activity, and whether the behavior is
expected---not just a command name in isolation.

## 4. MITRE ATT&CK mapping

The mappings below describe the behavior represented by the commands.
They are not a claim that an adversary was present.

  -----------------------------------------------------------------------------------------------------------------------
  Technique                                                     Name              Scenario activity  Evidence source
  ------------------------------------------------------------- ----------------- ------------------ --------------------
  [T1082](https://attack.mitre.org/techniques/T1082/)           System            `hostname`,        Security 4688;
                                                                Information       `systeminfo`       PowerShell/session
                                                                Discovery                            context

  [T1033](https://attack.mitre.org/techniques/T1033/)           System Owner/User `whoami`           Security 4688
                                                                Discovery                            

  [T1069.001](https://attack.mitre.org/techniques/T1069/001/)   Permission Groups `whoami /groups`   Security 4688
                                                                Discovery: Local                     
                                                                Groups                               

  [T1087.001](https://attack.mitre.org/techniques/T1087/001/)   Account           `Get-LocalUser`    PowerShell 4104
                                                                Discovery: Local                     
                                                                Account                              

  [T1057](https://attack.mitre.org/techniques/T1057/)           Process Discovery `Get-Process`      PowerShell 4104
  -----------------------------------------------------------------------------------------------------------------------

**Mapping caution:** ATT&CK technique alignment is based on the
command's purpose. It does not establish malicious intent, successful
access, privilege escalation, or compromise.

## 5. Preparation and prerequisites

The following were already available in the lab and were used without
changing unrelated infrastructure:

-   Windows 11 endpoint enrolled in Velociraptor.
-   Splunk Universal Forwarder forwarding configured Windows event
    channels.
-   Sysmon and Windows Security event collection.
-   PowerShell Operational logging.
-   Splunk Enterprise receiving events in `main`.
-   Velociraptor Server reachable from the enrolled Windows client.
-   Time synchronization previously checked across the lab.

### 5.1 Relevant telemetry channels

  -----------------------------------------------------------------------------------------------
  Channel / sourcetype observed                               Purpose in this investigation
  ----------------------------------------------------------- -----------------------------------
  `XmlWinEventLog:Security`                                   Security process-creation Event ID
                                                              4688

  `XmlWinEventLog:Microsoft-Windows-PowerShell/Operational`   PowerShell script-block Event ID
                                                              4104

  Sysmon Operational                                          Supporting process and endpoint
                                                              telemetry where configured
  -----------------------------------------------------------------------------------------------

Sysmon Event ID 1 is process creation, but the principal process
evidence used in the final Scenario 1 SPL was Security Event ID 4688. Do
not conflate the two event sources.

## 6. Controlled execution

### 6.1 Execution location

The commands were run in a normal PowerShell session on:

-   Host: `DESKTOP-PPSKJ22`
-   Account: `window`

### 6.2 Commands executed

``` powershell
hostname
whoami
whoami /groups
systeminfo
Get-LocalUser
Get-Process | Select-Object -First 15
```

### 6.3 Command-by-command explanation

  ------------------------------------------------------------------------------------------
  Command                                    What it queries         Expected observable
                                                                     behavior
  ------------------------------------------ ----------------------- -----------------------
  `hostname`                                 Local computer name     Starts `hostname.exe`;
                                                                     expected Security 4688
                                                                     process-creation event

  `whoami`                                   Current security        Starts `whoami.exe`;
                                             identity                expected Security 4688
                                                                     event

  `whoami /groups`                           Group SIDs and          Starts `whoami.exe`
                                             attributes for current  with `/groups`;
                                             token                   expected Security 4688
                                                                     event with command line

  `systeminfo`                               OS and host             Starts
                                             configuration summary   `systeminfo.exe`;
                                                                     expected Security 4688
                                                                     event

  `Get-LocalUser`                            Local account objects   PowerShell cmdlet;
                                                                     expected PowerShell
                                                                     4104 script-block
                                                                     logging when enabled

  `Get-Process \| Select-Object -First 15`   First 15 process        PowerShell script
                                             objects returned by     block; expected
                                             `Get-Process`           PowerShell 4104 logging
  ------------------------------------------------------------------------------------------

**Interpretation:** Native executables are expected to appear as process
creation events. PowerShell cmdlets execute within PowerShell and should
not be expected to appear as separate native executable names in
Security 4688.

### 6.4 Execution verification

The commands were run interactively. The collected telemetry
demonstrates the corresponding native process starts and PowerShell
script-block content. The available 4104 records do not independently
preserve the rendered output of `Get-LocalUser` or `Get-Process`;
therefore, this report does not use 4104 alone as proof of command
output.

## 7. Endpoint telemetry and observed results

### 7.1 Windows Security Event ID 4688

Security 4688 records returned process-creation evidence for:

-   `hostname.exe`
-   `whoami.exe`
-   `whoami.exe` with `/groups`
-   `systeminfo.exe`

The reported process rows showed:

-   Account: `window`
-   Parent process: PowerShell
-   Command-line data for the native process invocations.

A later repeat execution cluster was visible in Splunk around
**19:25:38--19:25:38 IST** for the native discovery commands.

### 7.2 PowerShell Operational Event ID 4104

PowerShell 4104 records included:

-   `Get-LocalUser`
-   `Get-Process | Select-Object -First 15`

The later repeat execution cluster included records around
**19:25:43--19:25:46 IST**.

Event 4104 records script-block text. It is not a transcript of command
output and should not be represented as such.

### 7.3 Event-count result from the combined search

A grouped combined-search result in the queried 24-hour window reported:

  Discovery command     Event ID   Count
  ------------------- ---------- -------
  `Get-LocalUser`           4104       3
  `Get-Process`             4104       4
  `hostname`                4688       3
  `systeminfo`              4688       2
  `whoami`                  4688       2
  `whoami /groups`          4688       2

These are **event-record counts**, not guaranteed unique executions.
PowerShell script-block records may repeat or represent more than one
logged block for an interactive command. The table is a result from the
reported search window, not a permanent baseline.

## 8. Splunk investigation and detection engineering

### 8.1 Search 1 --- Native process discovery (Security 4688)

**Purpose:** Extract native process name, command line, parent process,
and account from raw Windows Security XML, then filter for the tested
discovery utilities.

``` spl
index=main sourcetype="XmlWinEventLog:Security" "Microsoft-Windows-Security-Auditing"
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| rex field=_raw "<Data Name='NewProcessName'>(?P<process>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?P<cmdline>[^<]*)</Data>"
| rex field=_raw "<Data Name='ParentProcessName'>(?P<parent>[^<]+)</Data>"
| rex field=_raw "<Data Name='SubjectUserName'>(?P<account>[^<]+)</Data>"
| where event_id="4688"
| where like(lower(process),"%whoami.exe")
    OR like(lower(process),"%hostname.exe")
    OR like(lower(process),"%systeminfo.exe")
| table _time process cmdline parent account
| sort _time
```

**Observed result:** The query returned the native process records for
the tested commands, including parent PowerShell and account `window` in
the reported rows.

**Why raw XML extraction was used:** Automatic field extraction did not
consistently expose the required values in the event format being
searched. The `rex` expressions were applied directly to `_raw`.

### 8.2 Search 2 --- PowerShell discovery script blocks (4104)

**Purpose:** Find the PowerShell script-block content for the two
cmdlets.

``` spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"
"Get-LocalUser" OR "Get-Process"
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| rex field=_raw "<Data Name='ScriptBlockText'>(?P<scriptblock>[^<]+)</Data>"
| table _time event_id scriptblock
| sort _time
```

**Observed result:** The search returned Event ID 4104 records
containing `Get-LocalUser` and `Get-Process | Select-Object -First 15`.
The broader result also contained unrelated PowerShell activity; review
the timestamp and exact script block before attributing an event to this
scenario.

### 8.3 Search 3 --- Combined discovery classification

**Purpose:** Normalize Security 4688 and PowerShell 4104 records into
six discovery-command categories.

``` spl
index=main
(sourcetype="XmlWinEventLog:Security" OR sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational")
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| rex field=_raw "<Data Name='NewProcessName'>(?P<process>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?P<cmdline>[^<]*)</Data>"
| rex field=_raw "<Data Name='ScriptBlockText'>(?P<scriptblock>[^<]+)</Data>"
| eval discovery_command=case(
    event_id="4688" AND like(lower(process),"%hostname.exe"),"hostname",
    event_id="4688" AND like(lower(process),"%whoami.exe") AND like(lower(cmdline),"%/groups%"),"whoami /groups",
    event_id="4688" AND like(lower(process),"%whoami.exe"),"whoami",
    event_id="4688" AND like(lower(process),"%systeminfo.exe"),"systeminfo",
    event_id="4104" AND like(lower(_raw),"%get-localuser%"),"Get-LocalUser",
    event_id="4104" AND like(lower(_raw),"%get-process%"),"Get-Process"
)
| where isnotnull(discovery_command)
| stats count by discovery_command event_id
| sort discovery_command
```

**Observed result:** The grouped output returned all six categories and
the event counts listed in Section 7.3.

**Detection logic:**

-   Event ID 4688 is classified using the extracted native process name.
-   `/groups` is checked before the generic `whoami` condition so it
    receives its own category.
-   Event ID 4104 is classified by searching the raw event for the
    relevant cmdlet text.
-   The result is grouped by normalized command category and event ID.

**Important limitation:** This is a targeted lab validation search. It
is not a universal discovery detector. It depends on the tested command
patterns and the availability/format of the relevant event channels.

### 8.4 Search 4 --- Dashboard time-series panel

**Purpose:** Show discovery event volume over time, separated by command
category.

``` spl
index=main
(sourcetype="XmlWinEventLog:Security" OR sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational")
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| rex field=_raw "<Data Name='NewProcessName'>(?P<process>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?P<cmdline>[^<]*)</Data>"
| eval discovery_command=case(
    event_id="4688" AND like(lower(process),"%hostname.exe"),"hostname",
    event_id="4688" AND like(lower(process),"%whoami.exe") AND like(lower(cmdline),"%/groups%"),"whoami /groups",
    event_id="4688" AND like(lower(process),"%whoami.exe"),"whoami",
    event_id="4688" AND like(lower(process),"%systeminfo.exe"),"systeminfo",
    event_id="4104" AND like(lower(_raw),"%get-localuser%"),"Get-LocalUser",
    event_id="4104" AND like(lower(_raw),"%get-process%"),"Get-Process"
)
| where isnotnull(discovery_command)
| timechart span=5m count by discovery_command
```

### 8.5 Search 5 --- Dashboard process execution details panel

**Purpose:** Present the process context supporting native discovery
events.

``` spl
index=main sourcetype="XmlWinEventLog:Security" "Microsoft-Windows-Security-Auditing"
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| rex field=_raw "<Data Name='NewProcessName'>(?P<process>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?P<cmdline>[^<]*)</Data>"
| rex field=_raw "<Data Name='ParentProcessName'>(?P<parent>[^<]+)</Data>"
| rex field=_raw "<Data Name='SubjectUserName'>(?P<account>[^<]+)</Data>"
| where event_id="4688"
| where like(lower(process),"%whoami.exe")
    OR like(lower(process),"%hostname.exe")
    OR like(lower(process),"%systeminfo.exe")
| table _time process cmdline parent account
| sort _time
```

### 8.6 Search 6 --- Dashboard total discovery events panel

**Purpose:** Return one total for the six classified command categories.

``` spl
index=main
(sourcetype="XmlWinEventLog:Security" OR sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational")
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| rex field=_raw "<Data Name='NewProcessName'>(?P<process>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?P<cmdline>[^<]*)</Data>"
| eval discovery_command=case(
    event_id="4688" AND like(lower(process),"%hostname.exe"),"hostname",
    event_id="4688" AND like(lower(process),"%whoami.exe") AND like(lower(cmdline),"%/groups%"),"whoami /groups",
    event_id="4688" AND like(lower(process),"%whoami.exe"),"whoami",
    event_id="4688" AND like(lower(process),"%systeminfo.exe"),"systeminfo",
    event_id="4104" AND like(lower(_raw),"%get-localuser%"),"Get-LocalUser",
    event_id="4104" AND like(lower(_raw),"%get-process%"),"Get-Process"
)
| where isnotnull(discovery_command)
| stats count as total_discovery_events
```

### 8.7 Search 7 --- Dashboard event-source distribution panel

**Purpose:** Compare the contribution from Security 4688 and PowerShell
4104.

``` spl
index=main
(sourcetype="XmlWinEventLog:Security" OR sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational")
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| rex field=_raw "<Data Name='NewProcessName'>(?P<process>[^<]+)</Data>"
| eval discovery_command=case(
    event_id="4688" AND like(lower(process),"%hostname.exe"),"hostname",
    event_id="4688" AND like(lower(process),"%whoami.exe"),"whoami",
    event_id="4688" AND like(lower(process),"%systeminfo.exe"),"systeminfo",
    event_id="4104" AND like(lower(_raw),"%get-localuser%"),"Get-LocalUser",
    event_id="4104" AND like(lower(_raw),"%get-process%"),"Get-Process"
)
| where isnotnull(discovery_command)
| eval event_source=if(event_id="4688","Windows Security 4688","PowerShell 4104")
| stats count by event_source
```

The source-distribution panel groups `whoami` and `whoami /groups` under
the same Security source. That is acceptable for a source-level chart;
the command-specific panels retain the separate `/groups` category.

### 8.8 Alert definition and validation

**Alert name:** `EDR - Windows Scenario 1 - Discovery Alert`

  Setting             Configured value
  ------------------- --------------------------------
  Schedule            Every 5 minutes
  Search window       Last 10 minutes
  Trigger condition   Result count greater than zero
  Trigger action      Triggered Alerts
  Throttle            10 minutes

**Validation performed:**

1.  The alert was configured in Splunk.
2.  A fresh `hostname` command was executed on Windows.
3.  The user checked Triggered Alerts.
4.  The alert was visible.
5.  The result shown was `hostname | 4688 | 1`.

**Outcome:** Alert firing confirmed for the tested `hostname` event.

**Not captured in the available run record:** a separately verified
alert severity value, email/webhook action, or alert delivery to an
external notification destination. Do not claim these were configured.

## 9. Velociraptor endpoint investigation

### 9.1 Endpoint identity

-   Client ID: `C.04b758b6559ce265`
-   Hostname: `DESKTOP-PPSKJ22`

### 9.2 Collection 1 --- Live process inventory

**Artifact:** `Windows.System.Pslist`\
**Collection ID:** `F.DC41G3MUL0K7O`

Recorded collection details:

-   Start: `2026-11-26T11:29:18.608Z`
-   Finish: `2026-11-26T11:29:23.378Z`
-   Rows returned: `153`
-   Output size shown: `0 B`

The collection returned live process records such as System, Registry,
`smss.exe`, and `csrss.exe`.

**Interpretation:** This verifies that Velociraptor could execute a
process-list artifact and return process inventory. It is a
point-in-time process snapshot. It does not prove that the six discovery
commands ran at an earlier time.

### 9.3 Collection 2 --- Historical Windows event logs

**Artifact:** `Windows.EventLogs.Evtx`

The investigation targeted the Windows Security EVTX file:

``` text
%SystemRoot%\System32\winevt\Logs\Security.evtx
```

A collection was attempted with Event ID filter `4688`, but that attempt
returned no rows. The collection was repeated with the default broad ID
filter (`.`); records including Event ID 4688 were then returned. Do not
state that the first filtered collection succeeded.

Relevant Security 4688 results included:

-   `whoami.exe`
-   `HOSTNAME.EXE`
-   `systeminfo.exe`
-   `whoami.exe` with `/groups`

The reported Security event records showed the `window` account. The
`HOSTNAME.EXE`, `systeminfo.exe`, and `whoami.exe /groups` records
shared a PowerShell parent PID in one observed cluster, consistent with
commands issued in the same PowerShell session. A separate `whoami.exe`
record was also present.

The PowerShell Operational EVTX file was:

``` text
%SystemRoot%\System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx
```

Relevant Event ID 4104 records included:

-   `Get-LocalUser`
-   `Get-Process | Select-Object -First 15`

The observed script block identifiers were:

-   `Get-LocalUser`: `b6b9429b-8260-46c3-9453-3c33b8564204`
-   `Get-Process | Select-Object -First 15`:
    `3b9963a6-1b01-4f63-90fb-b8d25bdbcff1`

**Interpretation:** The historical EVTX collection corroborated the
native process creation and PowerShell script-block categories. A 4104
event proves that the script block was logged, not the exact output
returned to the console.

### 9.4 Collection 3 --- FileFinder health check (tool validation, not attack evidence)

A temporary health-check file was created to validate Velociraptor's
targeted file search:

``` text
C:\Users\window\AppData\Local\Temp\VR_HealthCheck.txt
```

The file contained the harmless text:

``` text
Velociraptor endpoint health check successful
```

Observed properties:

-   Size: 47 bytes
-   Last write time shown: `2026-11-26 18:44:43` (endpoint display time)
-   `Test-Path` returned `True` before collection.

The first `Windows.Search.FileFinder` attempt returned no rows because
the search configuration used conflicting/incorrect
`SearchFilesGlobTable` and `Glob` settings. The collection log showed
completion and no errors, but no matching row was returned.

The corrected collection left `SearchFilesGlobTable` empty and set the
`Glob` parameter to the exact file path. It returned one row with file
metadata. `Upload_File` and `Calculate_Hash` were set to `N`.

**What this validates:** Velociraptor client/server communication,
artifact execution, and a targeted file metadata search.

**What this does not validate:** file upload, hash calculation, or
collection of the historical attack commands.

The health-check file was subsequently removed. The cleanup verification
command returned `False` from `Test-Path`.

## 10. Splunk and Velociraptor correlation

### 10.1 Correlation summary

  -------------------------------------------------------------------------
  Behavior           Splunk evidence   Velociraptor      Assessment
                                       evidence          
  ------------------ ----------------- ----------------- ------------------
  `hostname`         Security 4688     Security EVTX     Corroborated at
                                       4688              command-category
                                                         level

  `whoami`           Security 4688     Security EVTX     Corroborated at
                                       4688              command-category
                                                         level

  `whoami /groups`   Security 4688     Security EVTX     Corroborated at
                     with command line 4688              command-category
                                                         level

  `systeminfo`       Security 4688     Security EVTX     Corroborated at
                                       4688              command-category
                                                         level

  `Get-LocalUser`    PowerShell 4104   PowerShell EVTX   Corroborated at
                                       4104              script-block
                                                         category level

  `Get-Process`      PowerShell 4104   PowerShell EVTX   Corroborated at
                                       4104              script-block
                                                         category level
  -------------------------------------------------------------------------

### 10.2 Time normalization

Splunk search results were displayed in local India time (IST). EVTX
`SystemTime` values are UTC. For comparison, convert UTC to IST by
adding **05:30**.

The available Splunk results included repeat command activity around:

-   Native process events: approximately `19:25:38` IST.
-   PowerShell script-block events: approximately `19:25:43`--`19:25:46`
    IST.

An earlier repeat cluster appeared around `12:38` IST.

### 10.3 Correlation limitation

The available record supports correlation by endpoint, command category,
event type, and approximate time. The final evidence set does not
contain a complete row-by-row mapping of Splunk event IDs to
Velociraptor EVTX `EventRecordID`, `ScriptBlockId`, process IDs, and
normalized timestamps for every event.

Therefore:

-   Do claim that both platforms returned evidence for the six command
    categories.
-   Do not claim a fully reconstructed, one-to-one cross-platform event
    chain.
-   For a stronger portfolio evidence package, retain the raw EVTX rows
    and Splunk exports with their record identifiers and timestamps.

## 11. Dashboard documentation

**Dashboard title:** `EDR - Windows Scenario 1 - Discovery Monitoring`\
**Description:** Monitoring and detection of Windows system and user
discovery activity.\
**Time range used for verification:** Last 24 hours\
**Verification:** User refreshed the dashboard and confirmed all six
panels populated.

  -----------------------------------------------------------------------
  Panel                   Visualization           Purpose
  ----------------------- ----------------------- -----------------------
  Discovery Commands by   Bar                     Count by normalized
  Type                                            discovery command

  Discovery Activity Over Line / time series      Show activity volume in
  Time                                            5-minute buckets by
                                                  command

  Process Execution       Table                   Show time, process,
  Details                                         command line, parent,
                                                  and account

  Total Discovery Events  Single value            Show total classified
                                                  discovery event count

  Discovery Events by     Pie                     Compare Security 4688
  Source                                          and PowerShell 4104
                                                  sources

  Discovery Detection     Timeline                Chronological view of
  Timeline                                        classified discovery
                                                  events
  -----------------------------------------------------------------------

**Dashboard limitation:** The panels are driven by targeted command
patterns. The dashboard is not a general-purpose threat score, and a
populated panel does not by itself prove malicious activity. The
event-source chart intentionally groups `whoami` and `whoami /groups`
into the same Security source category.

## 12. Forensic evidence and preservation

### 12.1 Evidence observed

  -------------------------------------------------------------------------
  Evidence item     Source            What it supports  Preservation status
                                                        in current notes
  ----------------- ----------------- ----------------- -------------------
  Security 4688     Windows Security  Native discovery  Results reviewed;
  records           EVTX / Splunk     process execution export should be
                                                        retained

  PowerShell 4104   PowerShell        Logged            Results reviewed;
  records           Operational EVTX  script-block text export should be
                    / Splunk                            retained

  Pslist collection Velociraptor      Live process      Collection ID
                                      inventory at      recorded
                                      collection time   

  FileFinder result Velociraptor      Health-check file Result reviewed;
                                      metadata          upload/hash
                                                        disabled

  Alert firing      Splunk Triggered  Alert fired after User confirmed;
                    Alerts            `hostname`        screenshot/export
                                                        should be retained

  Dashboard         Splunk            Six populated     User confirmed;
                                      panels            screenshot/export
                                                        should be retained

  Cleanup result    Windows           Health-check file `Test-Path`
                    PowerShell        absent            returned `False`
  -------------------------------------------------------------------------

### 12.2 Hashes

No SHA-256 hashes for the historical EVTX exports, Splunk CSV exports,
screenshots, or health-check file were provided in the available
scenario record. FileFinder hash calculation was disabled for the
health-check collection.

**Do not insert invented hashes.** After exporting the evidence files to
the repository evidence directory, calculate SHA-256 hashes locally and
record them in an evidence manifest. Do not publish raw client
configuration secrets, private keys, credentials, or sensitive endpoint
data.

### 12.3 Recommended evidence filenames

Use sanitized exports and screenshots. These are suggested repository
names, not claims that files with these names already exist:

``` text
evidence/windows/WIN-01/
├── splunk-security-4688.csv
├── splunk-powershell-4104.csv
├── splunk-combined-discovery-results.csv
├── splunk-triggered-alert.png
├── splunk-dashboard.png
├── velociraptor-security-evtx-results.csv
├── velociraptor-powershell-evtx-results.csv
├── velociraptor-pslist-collection-summary.txt
├── velociraptor-filefinder-healthcheck-summary.txt
├── cleanup-verification.txt
└── SHA256SUMS.txt
```

Only add a file to the manifest after it has actually been exported and
checked.

## 13. Detection validation and quality assessment

  -------------------------------------------------------------------------
  Validation item         Result                  Basis
  ----------------------- ----------------------- -------------------------
  Security 4688           PASS                    Native discovery process
  searchable                                      records returned

  PowerShell 4104         PASS                    Relevant script-block
  searchable                                      text returned

  Combined classification PASS                    Six command categories
  search                                          returned

  Velociraptor process    PASS                    Pslist completed and
  artifact                                        returned 153 rows

  Velociraptor historical PASS                    Relevant Security and
  event collection                                PowerShell EVTX rows
                                                  returned

  Splunk alert firing     PASS                    Triggered Alerts showed
                                                  `hostname | 4688 | 1`

  Six-panel dashboard     PASS                    All panels populated
                                                  after refresh

  Health-check cleanup    PASS                    `Test-Path` returned
                                                  `False`

  Full event-by-event     PARTIAL                 Category/time
  SIEM/endpoint                                   corroboration; complete
  correlation                                     identifier mapping not
                                                  retained

  SHA-256 evidence        NOT YET VERIFIED        Hashes not supplied in
  manifest                                        the scenario record

  False-positive          NOT TESTED              No systematic
  elimination                                     benign-versus-malicious
                                                  tuning study completed
  -------------------------------------------------------------------------

### 13.1 Known detection limitations

1.  **Command-pattern dependency:** The SPL searches target specific
    executable names and cmdlet strings. Renamed binaries, aliases,
    alternate cmdlets, WMI/.NET queries, or other discovery methods may
    not match.
2.  **Logging dependency:** Missing or disabled 4688/4104 logging would
    reduce visibility.
3.  **Script-block semantics:** Event 4104 records script-block content,
    not the output or success state.
4.  **Process creation context:** Security 4688 depends on
    process-creation auditing and command-line policy configuration.
5.  **Benign administrative overlap:** These commands are common in
    legitimate administration. A production detection should add context
    and tuning rather than alert on every occurrence.
6.  **No broad false-positive study:** This scenario validated a
    controlled test and a triggered alert. It did not prove zero false
    positives or complete coverage.
7.  **No malicious sample:** The scenario did not execute credential
    theft, persistence, exploitation, or other harmful activity.

## 14. Incident response, containment, and recovery

### 14.1 Triage decision

The observed commands were expected, controlled discovery commands
executed by the lab operator. No malicious process, unauthorized
account, persistence mechanism, or confirmed compromise was established
by this scenario.

**Decision:** No host isolation, account disabling, service removal, or
other containment action was warranted.

This is a deliberate response decision, not an omitted response step.

### 14.2 Cleanup performed

The temporary Velociraptor health-check file was removed from the exact
path:

``` powershell
$p = "$env:TEMP\VR_HealthCheck.txt"
Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
Test-Path -LiteralPath $p
```

Observed result:

``` text
False
```

This verifies that the specific temporary health-check file was absent
after cleanup.

### 14.3 Recovery verification

-   The temporary health-check file was absent.
-   The discovery commands did not create a scheduled task, service,
    startup entry, or persistent configuration change.
-   No unrelated Splunk inputs, indexes, ports, audit policies, or
    services were changed as part of this scenario.
-   Existing Splunk and Velociraptor infrastructure remained in use.

## 15. Final findings

### Confirmed

-   The Windows endpoint generated searchable Security 4688
    process-creation evidence for the native discovery utilities.
-   PowerShell 4104 records contained the tested discovery cmdlet text.
-   Velociraptor returned relevant historical Security and PowerShell
    EVTX records.
-   Splunk's combined search classified all six discovery command
    categories.
-   The scheduled Splunk alert fired after a fresh `hostname` execution.
-   All six dashboard panels populated after refresh.
-   The temporary Velociraptor health-check file was removed and
    verified absent.

### Not established

-   A real attacker or compromise.
-   Successful malicious access or privilege escalation.
-   Command output for the PowerShell cmdlets from 4104 alone.
-   Complete one-to-one correlation of every Splunk record with a
    Velociraptor EVTX record.
-   SHA-256 hashes for the scenario's exported evidence.
-   Zero false positives or comprehensive discovery detection coverage.

## 16. Scenario closure

**Scenario outcome:** Completed for the agreed controlled discovery
exercise lifecycle.

  -----------------------------------------------------------------------
  Lifecycle stage                     Status
  ----------------------------------- -----------------------------------
  Understand behavior and ATT&CK      Complete
  mapping                             

  Prepare target and telemetry        Complete

  Execute controlled discovery        Complete
  commands                            

  Verify endpoint telemetry           Complete

  Splunk investigation and SPL        Complete
  detection                           

  Splunk alert validation             Complete

  Velociraptor endpoint investigation Complete

  Cross-source correlation            Complete with documented limits

  Dashboard creation and verification Complete

  Cleanup and recovery verification   Complete

  Incident Markdown report            Complete

  Raw evidence exports and SHA-256    Retention checklist remains
  manifest                            
  -----------------------------------------------------------------------

**Gate before WIN-02:** Retain the underlying event exports, Triggered
Alerts evidence, dashboard screenshot, Velociraptor collection outputs,
and a SHA-256 manifest. Do not mark evidence preservation as complete
until these artifacts are actually present and verified.

## 17. Reproducibility notes

-   Search the `main` index.
-   Use the exact sourcetypes shown in the SPL.
-   Set the time picker to include the test execution time; the
    dashboard validation used Last 24 hours.
-   Splunk displayed timestamps in IST in the reviewed results.
-   EVTX `SystemTime` timestamps are UTC; normalize to IST by adding
    05:30 before direct comparison.
-   Confirm field extraction against the raw event XML if the Splunk
    sourcetype or event format changes.
-   Do not interpret a zero-result search as proof that the behavior did
    not occur until time range, sourcetype, event channel, and
    collection status are checked.

## 18. References

-   [MITRE ATT&CK --- System Information Discovery
    (T1082)](https://attack.mitre.org/techniques/T1082/)
-   [MITRE ATT&CK --- System Owner/User Discovery
    (T1033)](https://attack.mitre.org/techniques/T1033/)
-   [MITRE ATT&CK --- Permission Groups Discovery: Local Groups
    (T1069.001)](https://attack.mitre.org/techniques/T1069/001/)
-   [MITRE ATT&CK --- Account Discovery: Local Account
    (T1087.001)](https://attack.mitre.org/techniques/T1087/001/)
-   [MITRE ATT&CK --- Process Discovery
    (T1057)](https://attack.mitre.org/techniques/T1057/)
-   [Microsoft Sysmon
    documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
-   [Microsoft Windows Security Auditing
    documentation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/basic-audit-policy-recommendations)
-   [Microsoft PowerShell logging
    documentation](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging)
-   [Splunk
    documentation](https://docs.splunk.com/Documentation/Splunk/latest)
-   [Velociraptor documentation](https://docs.velociraptor.app/)

------------------------------------------------------------------------

## GitHub publication checklist

Before committing this file:

-   [ ] Review the Markdown in GitHub preview.
-   [ ] Add sanitized Splunk CSV exports.
-   [ ] Add the Triggered Alerts screenshot/export.
-   [ ] Add the six-panel dashboard screenshot.
-   [ ] Add Velociraptor EVTX collection outputs and collection
    summaries.
-   [ ] Add cleanup verification.
-   [ ] Generate and verify SHA-256 hashes for retained evidence.
-   [ ] Remove usernames, host details, IPs, or other identifiers if the
    repository is public and disclosure is not intended.
-   [ ] Confirm no passwords, tokens, private keys, client configuration
    secrets, or sensitive raw forensic data are included.
-   [ ] Keep any evidence not yet captured marked as pending; do not
    imply it exists.

*Documentation standard: report only actions performed and results
observed. Keep limitations and unverified items explicit.*
