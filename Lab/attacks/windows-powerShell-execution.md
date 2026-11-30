---
scenario_id: WIN-02
title: Windows PowerShell Execution
endpoint: DESKTOP-PPSKJ22
status: Operationally complete; evidence retention user-confirmed
---

# WIN-02 — Windows PowerShell Execution

## 1. Executive summary

This scenario validated PowerShell execution visibility on Windows endpoint `DESKTOP-PPSKJ22`. The controlled activity included an initial script-file attempt, a one-time `-ExecutionPolicy Bypass` invocation with benign commands, and a separate PowerShell success-marker script block.

Splunk evidence included Security Event ID 4688 and PowerShell Operational Event IDs 4100 and 4104. Velociraptor's `Windows.EventLogs.Evtx` collection recovered historical records for the bypass command, a warning, and the success marker. A scheduled Splunk alert was enabled; the user confirmed it fired after a fresh controlled bypass test. The user also confirmed that all six dashboard panels were created and populated.

After evidence retention, the temporary test script was checked. `Test-Path` returned `False`, confirming that `%TEMP%\\EDR_Phase3_Test2.ps1` was absent at verification time.

This was an authorized lab validation, not evidence of compromise. The detector validated here is focused on execution-policy-bypass evidence, not every malicious PowerShell technique.

## 2. Scenario identification and objectives

| Field | Value |
|---|---|
| Scenario | WIN-02 — Windows PowerShell Execution |
| Endpoint | `DESKTOP-PPSKJ22` |
| Operating system | Windows 11 |
| User in event context | `DESKTOP-PPSKJ22\\window` |
| SIEM | Splunk Enterprise on Mac M1 |
| Endpoint investigation | Velociraptor |
| Event channels | Security; Microsoft-Windows-PowerShell/Operational |
| Event IDs | 4688, 4104, 4100 |

Objectives:
1. Verify process creation through Security Event ID 4688.
2. Verify script-block telemetry through Event ID 4104.
3. Review PowerShell warning/error telemetry through Event ID 4100.
4. Investigate historical EVTX evidence with Velociraptor.
5. Create and validate a Splunk detection search and scheduled alert.
6. Build a six-panel dashboard.
7. Retain evidence and verify removal of the temporary test script.

The test used benign output and system-information commands. `-ExecutionPolicy Bypass` was supplied as a one-time process argument; no persistent execution-policy setting was changed.

## 3. MITRE ATT&CK mapping

| Technique | ID | Relevance |
|---|---|---|
| Command and Scripting Interpreter: PowerShell | T1059.001 | PowerShell was used as the command interpreter. |
| Command and Scripting Interpreter | T1059 | Parent technique. |

This mapping describes the behavior, not malicious intent.

## 4. Simulation and execution history

### 4.1 Initial script-file attempt

The initial test used a temporary script named `EDR_Phase3_Test2.ps1`. The attempt was blocked or failed and generated a PowerShell Event ID 4100 record. Earlier test notes state that the initial file was removed.

The uploaded `win2spl.csv` included a Security 4688 record at `2026-11-26 12:51:27.425 +0530` for:

```powershell
powershell.exe -NoProfile -File ...\EDR_Phase3_Test2.ps1
```

This establishes process creation and the script-file argument, not successful script completion.

### 4.2 One-time execution-policy-bypass invocation

The successful repeat used:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Write-Output 'EDR Phase 3 Test 2 - Execution Successful'; Get-Date; Get-Location; Get-Process | Select-Object -First 5"
```

The user confirmed that command output appeared. The uploaded `win2spl.csv` contained a Security 4688 record at `2026-11-26 12:56:23.156 +0530`. Its command line included `-ExecutionPolicy Bypass`, the benign commands above, and PowerShell as the parent process.

### 4.3 Separate success-marker script block

The user supplied this Splunk result:

| Timestamp (IST) | Host | Event ID | Script block |
|---|---|---:|---|
| 2026-11-26 13:05:26.148 | DESKTOP-PPSKJ22 | 4104 | `Write-Output "EDR_PHASE3_TEST2_SUCCESS"` |

This marker event is separate from the earlier bypass invocation. The timestamps differ by approximately nine minutes; they must not be represented as one exact process execution without further event-level linkage.

## 5. Splunk and Velociraptor evidence

### 5.1 Security Event ID 4688

The uploaded `win2spl.csv` contained 650 process-creation records from `DESKTOP-PPSKJ22`. Relevant records:
- Initial script-file attempt at `12:51:27.425 +0530`.
- PowerShell invocation with `-ExecutionPolicy Bypass` at `12:56:23.156 +0530`.
- Command line included `Write-Output 'EDR Phase 3 Test 2 - Execution Successful'`, `Get-Date`, `Get-Location`, and `Get-Process | Select-Object -First 5`.
- Parent process was PowerShell.

### 5.2 Velociraptor artifact and source

Artifact: `Windows.EventLogs.Evtx`

Source:

```text
C:\Windows\System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx
```

The artifact was run with a broad/default ID regular expression (`.`), which returned relevant records.

| Event Record ID | Event ID | UTC timestamp | IST timestamp | Finding |
|---:|---:|---|---|---|
| 3772 | 4104 | 2026-11-26 07:26:23 | 12:56:23 | Script block containing `powershell.exe -NoProfile -ExecutionPolicy Bypass ...` |
| 3779 | 4100 | 2026-11-26 07:26:24 | 12:56:24 | Warning; message `System error.` |
| 3782 | 4104 | 2026-11-26 07:35:26 | 13:05:26 | Success-marker script block |

Additional record details:

**Record 3772**
- Process ID: `3972`
- ScriptBlock ID: `03f3c432-2320-4ef2-9143-bdbde952037f`
- Captured command:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Write-Output 'EDR Phase 3 Test 2 - Execution Successful'; Get-Date; Get-Location; Get-Process | Select-Object -First 5"
```

**Record 3779**
- Severity: Warning
- Host application included the PowerShell bypass command.
- The supplied `System error.` message does not establish the exact cause and should not be treated as proof that the command failed.

**Record 3782**
- ScriptBlock ID: `830d9650-5253-458f-b36f-714b554565aa`
- Script block: `Write-Output "EDR_PHASE3_TEST2_SUCCESS"`

The 4104 marker event at 07:35:26 UTC corresponds to the Splunk event at 13:05:26.148 IST. This is strong timestamp and content corroboration. The bypass 4104 at 07:26:23 UTC aligns with the 4688 process record at approximately 12:56:23 IST; the 4100 warning follows at approximately 12:56:24 IST.

This establishes event/time/content correlation. A full one-to-one process linkage using a shared process identifier across the Splunk 4688 and EVTX 4104 records was not documented. The exact Velociraptor collection ID and completion metadata were not supplied.

## 6. Splunk detection search

The following search was used to classify the three evidence categories:

```spl
index=main
(sourcetype="XmlWinEventLog:Security"
 OR sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational")
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| rex field=_raw "<Data Name='NewProcessName'>(?P<process>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?P<cmdline>[^<]*)</Data>"
| rex field=_raw "<Data Name='ScriptBlockText'>(?P<scriptblock>[^<]*)</Data>"
| eval evidence=case(
    event_id="4688" AND like(lower(cmdline),"%executionpolicy bypass%"),"PowerShell Execution Policy Bypass",
    event_id="4104" AND like(lower(_raw),"%executionpolicy bypass%"),"PowerShell Bypass Script Block",
    event_id="4104" AND like(lower(_raw),"%edr_phase3_test2_success%"),"Scenario 2 Success Marker"
)
| where isnotnull(evidence)
| stats count values(event_id) as event_ids values(process) as processes values(cmdline) as command_lines values(scriptblock) as script_blocks by host evidence
| sort host evidence
```

Observed output:

| Host | Evidence category | Count | Event ID |
|---|---|---:|---:|
| DESKTOP-PPSKJ22 | PowerShell Bypass Script Block | 1 | 4104 |
| DESKTOP-PPSKJ22 | PowerShell Execution Policy Bypass | 1 | 4688 |
| DESKTOP-PPSKJ22 | Scenario 2 Success Marker | 1 | 4104 |

These are event-record counts, not unique session or malicious-execution counts.

### Detection interpretation and limitations

- Event ID 4688 provides process-creation evidence and command-line data when configured.
- Event ID 4104 provides PowerShell script-block content.
- Event ID 4100 provides a warning/error record; the supplied message did not establish its precise cause.
- The success marker is a lab-specific string, not a general malicious indicator.
- `-ExecutionPolicy Bypass` is a hunting signal, not inherently malicious; legitimate administration and automation may use it.
- This focused lab search does not detect every PowerShell abuse technique, obfuscation method, encoded command, download cradle, or suspicious script behavior.
- A production detector should add contextual baselining, signer/path/account context, parent-child process analysis, network telemetry, script-content analytics, and environment-specific allowlisting.

## 7. Scheduled alert configuration and validation

The user created and enabled this scheduled alert:

| Setting | Value |
|---|---|
| Alert name | `EDR - Windows Scenario 2 - PowerShell Execution Alert` |
| Schedule | Every 5 minutes |
| Search window | Last 10 minutes |
| Trigger condition | Number of results greater than 0 |
| Trigger action | Add to Triggered Alerts |
| Throttle | 10 minutes |
| Severity | Medium, if available in the UI |

An initial scheduled execution showed `Done` with zero results. This was expected because the original bypass event was outside the rolling 10-minute window, and a later benign marker command did not match the bypass conditions.

The user then performed a fresh one-time validation:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Write-Output 'EDR_WIN02_BYPASS_ALERT_VALIDATION'"
```

The user subsequently confirmed that the alert was generated. Alert firing is therefore user-confirmed. The exact trigger timestamp and result payload were not supplied for independent inspection and should be retained as supporting evidence.

**Outcome:** alert enabled and actual firing confirmed by the user after fresh controlled test activity.

## 8. Splunk dashboard

Dashboard name:

`EDR - Windows Scenario 2 - PowerShell Execution Monitoring`

Description:

`Monitoring and detection of suspicious PowerShell execution, execution-policy bypass activity, and PowerShell script-block events on the Windows endpoint.`

The user confirmed all six panels were created and populated.

### Panel 1 — PowerShell Execution Events by Type
Visualization: Bar chart.

```spl
index=main
(sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"
 OR sourcetype="XmlWinEventLog:Security")
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| where event_id="4100" OR event_id="4104" OR event_id="4688"
| eval event_type=case(
    event_id="4100","PowerShell Error/Warning",
    event_id="4104","PowerShell Script Block",
    event_id="4688","Process Creation"
)
| stats count by event_type
| sort -count
```

### Panel 2 — PowerShell Activity Over Time
Visualization: Line chart.

```spl
index=main
(sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"
 OR sourcetype="XmlWinEventLog:Security")
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| where event_id="4100" OR event_id="4104" OR event_id="4688"
| timechart span=5m count by event_id
```

### Panel 3 — Execution Policy Bypass Events
Visualization: Table.

```spl
index=main
(sourcetype="XmlWinEventLog:Security"
 OR sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational")
"ExecutionPolicy Bypass"
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| rex field=_raw "<Data Name='NewProcessName'>(?P<process>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?P<cmdline>[^<]*)</Data>"
| rex field=_raw "<Data Name='ScriptBlockText'>(?P<scriptblock>[^<]*)</Data>"
| where event_id="4688" OR event_id="4104"
| eval evidence_type=if(event_id="4688","Process Creation","Script Block")
| table _time host event_id evidence_type process cmdline scriptblock
| sort -_time
```

### Panel 4 — PowerShell Process Execution Details
Visualization: Table.

```spl
index=main sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| rex field=_raw "<Data Name='NewProcessName'>(?P<process>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?P<cmdline>[^<]*)</Data>"
| rex field=_raw "<Data Name='ParentProcessName'>(?P<parent>[^<]+)</Data>"
| rex field=_raw "<Data Name='SubjectUserName'>(?P<account>[^<]+)</Data>"
| where event_id="4688" AND like(lower(process),"%powershell.exe")
| table _time host account process cmdline parent
| sort -_time
```

### Panel 5 — Total PowerShell Detection Events
Visualization: Single value.

```spl
index=main
(sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"
 OR sourcetype="XmlWinEventLog:Security")
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| where event_id="4100" OR event_id="4104" OR event_id="4688"
| stats count AS "Total PowerShell Events"
```

### Panel 6 — PowerShell Detection Timeline
Visualization: Timeline.

```spl
index=main
(sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"
 OR sourcetype="XmlWinEventLog:Security")
| rex field=_raw "<EventID>(?P<event_id>[0-9]+)</EventID>"
| where event_id="4100" OR event_id="4104" OR event_id="4688"
| eval event_type=case(
    event_id="4100","PowerShell Warning/Error",
    event_id="4104","Script Block Logging",
    event_id="4688","Process Creation"
)
| table _time host event_id event_type
| sort _time
```

Dashboard caveat: these are broad event-monitoring panels. Panels 1, 2, 5, and 6 include all Security 4688 events in the selected time scope, not only PowerShell processes. Panel 4 is specifically filtered to PowerShell process names. The dashboard time picker controls the displayed period.

## 9. Forensic evidence and retention

The user confirmed retaining:
- Splunk Security Event ID 4688 CSV export.
- Splunk PowerShell Operational Event IDs 4100 and 4104 CSV export.
- Combined detection search results.
- Triggered Alerts screenshot/export.
- Six-panel dashboard screenshot.
- Velociraptor collection results for the relevant EVTX events.
- Original `win2spl.csv`.

The uploaded `win2spl.csv` was inspected and contained 650 Security process-creation records from the Windows endpoint.

No SHA-256 hashes or evidence manifest were supplied. Hash calculation and chain-of-custody metadata remain outstanding if formal forensic integrity assurance is required.

## 10. Cleanup and recovery

After evidence retention, the user ran:

```powershell
$path = "$env:TEMP\EDR_Phase3_Test2.ps1"

[PSCustomObject]@{
    TestScript = $path
    StillExists = Test-Path -LiteralPath $path
}
```

The user reported:

```text
False
```

This confirms that the specified test script was absent at verification time.

No Windows event logs were deleted or altered. The Splunk alert and dashboard were intentionally retained. No persistent PowerShell execution-policy change was made.

The cleanup check was limited to the named temporary script; it does not prove that every possible temporary artifact from every earlier attempt was independently inventoried.

## 11. Detection validation matrix

| Validation item | Outcome | Qualification |
|---|---|---|
| PowerShell process creation | PASS | Security 4688 CSV includes PowerShell execution |
| Bypass argument | PASS | 4688 command line includes `-ExecutionPolicy Bypass` |
| Script-block logging | PASS | 4104 recovered in Splunk and Velociraptor |
| Warning/error visibility | PASS | 4100 recovered; cause undetermined |
| Success-marker logging | PASS | 4104 marker corroborated across sources |
| Detection search | PASS | Three expected evidence categories returned |
| Alert enabled | PASS | User confirmed |
| Alert firing | PASS | User confirmed fresh controlled test generated alert |
| Velociraptor investigation | PASS | Records 3772, 3779, 3782 recovered |
| Dashboard | PASS | User confirmed all six panels populated |
| Temporary script cleanup | PASS | `Test-Path` returned `False` |
| Evidence retention | User-confirmed | User confirmed checklist complete |
| SHA-256 manifest | NOT COMPLETED | No hashes supplied |
| Full process-level SIEM/EDR linkage | PARTIAL | Timestamp/content correlation; shared process linkage not documented |

## 12. Incident-response interpretation and conclusion

This was an authorized controlled lab exercise. The supplied evidence does not establish an actual compromise; no containment action was warranted. The appropriate outcome was to retain logs and investigation results, verify removal of the temporary script, and keep the alert and dashboard available for monitoring.

WIN-02 demonstrated that Windows telemetry recorded PowerShell process creation, script-block content, and a warning/error event. Splunk searched and classified the supplied 4688 and 4104 evidence. Velociraptor recovered historical PowerShell Operational EVTX records for the bypass command, warning, and separate success marker. The user confirmed the scheduled alert fired after a fresh controlled bypass validation and that all six dashboard panels were created and populated. The temporary test script was absent at the final check.

**Scenario disposition:** Operationally complete, with the stated hash and process-level-correlation limitations.

## 13. GitHub publication checklist

- [x] Document controlled PowerShell activity and purpose.
- [x] Preserve Security 4688 and PowerShell Operational 4100/4104 evidence.
- [x] Review historical PowerShell EVTX with Velociraptor.
- [x] Build and validate the Splunk detection search.
- [x] Configure the scheduled alert.
- [x] Confirm actual alert firing after fresh controlled activity.
- [x] Create six dashboard panels.
- [x] Retain supporting evidence (user-confirmed).
- [x] Verify temporary test script is absent.
- [ ] Add SHA-256 hashes and evidence manifest if formal integrity assurance is required.
- [ ] Attach alert-trigger and dashboard screenshots to the repository.

## 14. References

- MITRE ATT&CK: [T1059 — Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/)
- MITRE ATT&CK: [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- Microsoft: [about_Execution_Policies](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_execution_policies)
- Microsoft: [PowerShell logging](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging)
