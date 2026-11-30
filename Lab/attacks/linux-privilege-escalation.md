# Attack 2 — Linux Privilege Escalation
## SOC Detection, Threat Hunting, Digital Forensics and Incident Response Report

**Project:** Linux Attacks — SOC Detection and Response Platform  
**Scenario:** Linux Privilege Escalation  
**MITRE ATT&CK Technique:** T1548.003 — Sudo and Sudo Caching  
**Target OS:** Ubuntu 26.04.1 LTS ARM64  
**Attacker OS:** Kali Linux ARM64  
**Status:** Investigation lifecycle completed; repository publication pending  
**Report date:** 28 November 2026  
**Timezone:** India Standard Time (IST, UTC+05:30)

---

# 1. Executive Summary

This investigation examined a controlled Linux privilege-escalation scenario involving an intentionally misconfigured sudoers rule on an Ubuntu endpoint.

The objective was to demonstrate how an unprivileged account could execute a root-owned command through an improperly configured sudo permission, detect the activity through Linux audit telemetry, identify the behavior in Splunk, investigate the endpoint using Velociraptor, preserve forensic evidence, and validate remediation.

A temporary sudoers rule was created for the test account `soc_test`:

`soc_test ALL=(root) NOPASSWD: /usr/bin/id`

This permission allowed the account to execute `/usr/bin/id` as root without a password. The controlled test successfully demonstrated the privilege transition: the command initially returned UID 1003, while the sudo-executed command returned UID 0.

The activity was recorded by Linux auditd and forwarded to Splunk. A detection search was developed to identify successful privileged command execution associated with non-system user accounts. A Splunk alert was configured, and a Velociraptor artifact collected the sudoers configuration for forensic examination.

The temporary sudoers rule was subsequently removed. Post-remediation testing confirmed that `soc_test` could still authenticate through SSH but could no longer execute the previously permitted sudo command. The command returned exit code 1, and audit telemetry recorded the sudo invocation without evidence of a subsequent elevated `/usr/bin/id` execution.

**Conclusion:** The controlled sudoers misconfiguration was successfully demonstrated, detected, investigated, documented, and remediated. Post-remediation testing confirmed that the specific privilege-escalation path was blocked.

This was a controlled configuration-abuse simulation, not a kernel exploit or unrestricted root-shell compromise.

# 2. Investigation Objectives

The investigation had the following objectives:

1. Understand Linux privilege escalation through sudoers misconfiguration.
2. Prepare an isolated attacker and target environment.
3. Simulate an improperly configured sudo permission.
4. Verify the resulting privilege transition.
5. Collect Linux authentication and audit telemetry.
6. Forward endpoint telemetry to Splunk Enterprise.
7. Develop and validate an SPL detection.
8. Configure a Splunk alert.
9. Investigate sudoers configuration through Velociraptor.
10. Correlate authentication, audit, and endpoint evidence.
11. Preserve relevant evidence with SHA-256 integrity verification.
12. Document incident response and containment.
13. Remove the misconfiguration and validate remediation.
14. Integrate attack-specific panels into the consolidated dashboard.

# 3. Lab Environment

## 3.1 Attacker System

| Attribute | Value |
|---|---|
| Operating system | Kali Linux Rolling |
| Architecture | ARM64 |
| IP address | 192.168.64.6 |
| Interface | eth0 |
| Role | Controlled attack simulation |

## 3.2 Target System

| Attribute | Value |
|---|---|
| Operating system | Ubuntu 26.04.1 LTS |
| Architecture | ARM64 |
| Kernel | 7.0.0-44-generic |
| Hostname | amit-QEMU-Virtual-Machine |
| IP address | 192.168.64.5 |
| Interface | enp0s1 |
| Gateway | 192.168.64.1 |
| Role | Target endpoint |

## 3.3 Test Accounts

| Account | UID | Purpose |
|---|---:|---|
| victim | 1000 | Administrative lab account |
| labuser | 1002 | Restricted sudo delegation test account |
| soc_test | 1003 | Unprivileged attack simulation account |

The `soc_test` account had no sudo permissions before the controlled misconfiguration was introduced.

The `labuser` account had a separate restricted permission:

`labuser ALL=(root) /usr/bin/systemctl status ssh`

This restricted delegation was not the vulnerability simulated in the main attack.

## 3.4 Security and Monitoring Components

| Component | Function |
|---|---|
| Linux auditd | Command execution and privilege activity auditing |
| `/var/log/auth.log` | Authentication and sudo activity |
| Splunk Universal Forwarder | Endpoint telemetry forwarding |
| Splunk Enterprise | Centralized search, detection, and alerting |
| Velociraptor | Endpoint investigation and artifact collection |
| UFW | Host firewall |
| SSH | Remote access for controlled testing |

Splunk Enterprise was hosted on the macOS Apple Silicon system.

The Ubuntu endpoint forwarded telemetry to the configured Splunk receiver at `10.117.46.12:9997`.

# 4. Attack Classification and Technical Background

## 4.1 MITRE ATT&CK Mapping

**Primary technique:** T1548.003 — Sudo and Sudo Caching.

The technique concerns abuse of sudo permissions or cached authentication to execute commands with elevated privileges.

**Related access method:** T1021.004 — SSH.

SSH was used as the remote access mechanism to reach the Ubuntu endpoint during the controlled exercise. It was not the primary privilege-escalation technique.

## 4.2 Simulated Misconfiguration

The intentionally introduced rule was:

```text
soc_test ALL=(root) NOPASSWD: /usr/bin/id
```

This configuration allowed `soc_test` to run the specified command as root without password authentication.

The permission was deliberately limited to `/usr/bin/id` to demonstrate the privilege transition without granting an unrestricted root shell.

## 4.3 Expected Security Impact

An improperly configured sudoers rule can allow an unprivileged user to execute administrative commands.

Depending on the permitted command, an attacker may be able to:

- Read protected system information.
- Modify privileged configuration.
- Change system services.
- Access sensitive files.
- Execute administrative operations.
- Expand access beyond the original account.

The impact depends on the command permissions and the security context in which they execute.

# 5. Attack Preparation

Before execution, the target environment was checked.

The following conditions were established:

- The Ubuntu endpoint was reachable from Kali.
- SSH was running.
- The `soc_test` account existed.
- The test account did not have sudo permissions before the simulation.
- The administrative account was available for controlled configuration changes.
- auditd was active.
- The privilege-escalation audit rules were loaded.
- Splunk forwarding was operational.
- Velociraptor was enrolled and available for endpoint investigation.

## 5.1 Audit Rules

The investigation used the following audit rules:

```text
-w /usr/lib/cargo/bin/sudo -p x -k edr_priv_esc
-w /usr/bin/sudo.ws -p x -k edr_priv_esc
-w /usr/bin/systemctl -p x -k edr_priv_esc
-w /etc/sudoers -p wa -k edr_sudoers
-w /etc/sudoers.d/ -p wa -k edr_sudoers
```

A direct execution watch was subsequently added for the resolved `id` binary:

```text
-w /usr/lib/cargo/bin/coreutils/id -p x -k edr_priv_esc
```

These rules provided visibility into sudo execution, selected administrative commands, sudoers modifications, and the test command.

The audit key `edr_priv_esc` was used to identify relevant privilege-escalation telemetry.

# 6. Controlled Attack Execution

## 6.1 Temporary Sudoers Rule Creation

The temporary configuration was created on Ubuntu:

```bash
printf '%s\n' \
'soc_test ALL=(root) NOPASSWD: /usr/bin/id' \
| sudo tee /etc/sudoers.d/90-soc-test-lab

sudo chmod 0440 /etc/sudoers.d/90-soc-test-lab

sudo visudo -cf /etc/sudoers

sudo -l -U soc_test
```

The configuration passed sudoers validation.

The permission was confirmed in the account's sudo privileges.

**Rule creation timestamp:** 28 November 2026, 00:05:39 IST.

## 6.2 Remote Access

The controlled test was initiated from Kali:

```bash
ssh soc_test@192.168.64.5
```

The authentication log recorded:

- Time: 00:09:15.048 IST
- Account: `soc_test`
- Source IP: `192.168.64.6`
- Destination IP: `192.168.64.5`
- Authentication result: Accepted password

## 6.3 Privilege Transition

Inside the SSH session, the following commands were executed:

```bash
id
sudo /usr/bin/id
sudo /usr/bin/id -u
```

The first command returned:

```text
uid=1003(soc_test) gid=1003(soc_test)
groups=1003(soc_test),100(users)
```

The sudo-executed command returned:

```text
uid=0(root) gid=0(root) groups=0(root)
```

The UID-only command returned:

```text
0
```

This confirmed successful execution of the permitted command with root privileges.

No unrestricted root shell was obtained or claimed.

# 7. Local Detection and Verification

## 7.1 Authentication Evidence

The authentication log contained the following relevant activity:

| Time (IST) | Event |
|---|---|
| 00:09:15.048 | SSH password accepted for `soc_test` from Kali |
| 00:09:23.638 | Sudo session opened for root |
| 00:09:23.639 | `soc_test` executed `/usr/bin/id` as root |
| 00:09:23.659 | Sudo session opened for another command |
| 00:09:23.660 | `soc_test` executed `/usr/bin/id -u` as root |
| 00:10:24.885 | Session closed |

A second privileged command execution was recorded at approximately 00:15:00 IST.

## 7.2 Auditd Evidence

The audit records confirmed:

- Audit key: `edr_priv_esc`
- Account attribution: `auid=soc_test`
- Account UID: 1003
- Effective UID: 0 for the privileged execution
- Command: `/usr/bin/id`
- Resolved executable: `/usr/lib/cargo/bin/coreutils/id`
- Result: `success=yes`

The most relevant event was recorded at:

**28 November 2026, 00:15:00.966 IST.**

This provided direct audit evidence of the test account's command execution with effective root privileges.

# 8. Splunk Telemetry Integration

## 8.1 Forwarded Data

The Ubuntu endpoint forwarded its audit records to Splunk Enterprise.

The investigation confirmed the following source information:

| Attribute | Value |
|---|---|
| Host | amit-QEMU-Virtual-Machine |
| Source | `/var/log/audit/audit.log` |
| Sourcetype | `linux:audit` |
| Index | `main` |
| Audit key | `edr_priv_esc` |
| Test account | `soc_test` |
| UID | 1003 |

Splunk received the event corresponding to the successful privileged `/usr/bin/id` execution.

## 8.2 SPL Detection Development

The initial investigation used aggregation searches to identify users, commands, and processes associated with the audit key.

An event-level search was then used to validate the actual elevated executions.

### Final Detection SPL

```spl
index=main sourcetype="linux:audit" key="edr_priv_esc" auid=* euid=0
| eval auid_num=tonumber(auid), euid_num=tonumber(euid)
| where auid_num >= 1000 AND auid_num != 4294967295 AND euid_num=0
| search success="yes"
| table _time host auid uid euid comm exe success key
| sort - _time
```

### Detection Logic

The search:

1. Restricts results to Linux audit events.
2. Filters for the privilege-escalation audit key.
3. Requires an originating audit UID.
4. Converts UID fields to numeric values.
5. Excludes system accounts and the unset audit UID.
6. Requires effective UID 0.
7. Requires successful execution.
8. Displays event-level evidence.

The originating audit UID (`auid`) is important because it helps attribute privileged activity to the original login account.

**Important analytical consideration:** Multiple commands can run in the same privileged session. Each event must be reviewed individually. An aggregated list of processes does not prove that every listed process executed with effective UID 0.

## 8.3 Observed Detection Results

The investigation's event-level search returned successful privileged events attributed to `soc_test`, including:

- Sudo execution.
- The controlled `/usr/bin/id` command.
- Other commands observed in the same privileged session.

The direct elevated `id` execution at 00:15:00.966 IST was confirmed.

The detection was therefore validated against the controlled attack activity.

# 9. Splunk Alert Configuration

**Alert name:**

`Linux - Privilege Escalation Detection`

The alert was configured and the user confirmed that it was enabled.

Reported configuration:

| Setting | Value |
|---|---|
| Alert type | Scheduled |
| Schedule interval | Every 5 minutes |
| Search window | Last 5 minutes |
| Trigger condition | More than 0 results |
| Trigger mode | Once |
| Throttle | 10 minutes |

The alert was intended to detect successful privileged command executions associated with non-system accounts.

**Validation status:** The alert was confirmed enabled by the user. Independent alert-trigger evidence or a screenshot of its configuration was not captured in this report. Do not interpret the enabled status as proof that a notification was delivered.

# 10. Velociraptor Endpoint Investigation

## 10.1 Artifact

A custom Velociraptor client artifact was created.

**Artifact name:**

`Custom.Linux.PrivilegeEscalation.Sudoers`

**Purpose:**

Collect sudoers configuration files to investigate potentially unsafe privilege delegation.

## 10.2 VQL Artifact

```yaml
name: Custom.Linux.PrivilegeEscalation.Sudoers
description: |
  SOC lab artifact to collect sudoers configuration files
  for investigation of the controlled privilege escalation test.
type: CLIENT

sources:
  - name: SudoersConfiguration
    query: |
      SELECT
        OSPath,
        Size,
        Mode,
        Mtime,
        read_file(filename=OSPath) AS Content
      FROM glob(globs=[
        "/etc/sudoers",
        "/etc/sudoers.d/*"
      ])
```

## 10.3 Collected Results

The artifact returned the following relevant configuration files:

| File | Size | Mode | Investigation result |
|---|---:|---:|---|
| `/etc/sudoers` | 1800 bytes | 0440 | Included the sudoers.d directory |
| `/etc/sudoers.d/90-soc-test-lab` | 42 bytes | 0440 | Contained the temporary test rule |
| `/etc/sudoers.d/labuser` | 49 bytes | 0440 | Contained restricted systemctl permission |

The temporary file's modification timestamp corresponded to its creation during the test.

This artifact provided endpoint configuration evidence supporting the sudoers misconfiguration finding.

# 11. Digital Forensics and Incident Correlation

The investigation correlated three primary telemetry sources:

1. Linux audit records.
2. Authentication logs.
3. System logs.

The Splunk investigation covered approximately 00:05:39 to 00:15:58 IST on 28 November 2026.

The collected dataset contained:

| Source | Event count |
|---|---:|
| Linux audit | 216 |
| Authentication log | 31 |
| Syslog | 2 |
| **Total** | **249** |

## 11.1 Incident Timeline

| Time (IST) | Event | Interpretation |
|---|---|---|
| 00:05:39 | Temporary sudoers rule created | Misconfiguration introduced |
| 00:09:15 | SSH login accepted for `soc_test` | Remote access from Kali |
| 00:09:23 | `/usr/bin/id` executed through sudo | Successful privileged execution |
| 00:09:23 | `/usr/bin/id -u` executed through sudo | UID 0 confirmed |
| 00:15:00 | Additional privileged `/usr/bin/id` execution | Second recorded privileged test |
| 00:15:13 | SSH session closed | Test session ended |

The incident timeline was supported by audit, authentication, and endpoint configuration evidence.

## 11.2 DFIR Findings

The combined evidence established the following sequence:

1. An administrative account introduced a temporary sudoers permission.
2. The unprivileged test account connected from the Kali endpoint.
3. The account executed the permitted command through sudo.
4. The command ran with effective root privileges.
5. auditd recorded the execution.
6. Splunk received the corresponding audit events.
7. Velociraptor collected the sudoers configuration containing the temporary rule.

This correlation supports the conclusion that the privilege transition was caused by the deliberately introduced sudoers configuration.

# 12. Evidence Preservation and Integrity Verification

## 12.1 Evidence Directory

The evidence was stored on Ubuntu in:

`/home/victim/privilege_escalation_evidence`

Directory permissions:

- Owner: `victim`
- Directory mode: `0700`

## 12.2 Preserved Evidence

The evidence directory contained:

| File | Purpose |
|---|---|
| `sudoers` | Main sudoers configuration |
| `90-soc-test-lab` | Temporary misconfiguration evidence |
| `labuser` | Existing restricted delegation configuration |
| `audit_privilege_escalation.txt` | Auditd event collection |
| `auth_privilege_escalation.txt` | Authentication and sudo activity |
| `sudoers_validation.txt` | Sudoers syntax validation |
| `evidence_metadata.txt` | Evidence metadata |
| `incident_record.txt` | Incident record |
| `SHA256SUMS` | SHA-256 integrity manifest |

The audit evidence was collected using:

```bash
sudo ausearch -k edr_priv_esc \
  -ts 11/28/2026 00:05:00 \
  -te 11/28/2026 00:16:00 -i \
  > audit_privilege_escalation.txt
```

## 12.3 Recorded SHA-256 Values

The following hashes were recorded during evidence preservation:

| Evidence file | SHA-256 |
|---|---|
| `sudoers` | `5bac27ce5ff1a78ace8f3ef81bfd60cbd44810ac3f3d280da9d7649fe90c18f8` |
| `90-soc-test-lab` | `673b493cb68f7c8565e6e20f70823588c093e43f2fc6b665d15a2aaab38a9e21` |
| `labuser` | `95997cf44bb9e6ad039ca4963bff59a35a6eb7789dc4eb5cee994b589f203350` |
| `auth_privilege_escalation.txt` | `d4dda059783559c0b6197bc687926f77e5369e3f53a997789f3f7e1e46893a77` |
| `sudoers_validation.txt` | `8a2227e930a01408cc6238aa8f09c00ed996ad794d47865e1d4d978e1fd81dea` |

The audit file's hash was regenerated after the corrected audit collection. The incident record was also added to the manifest.

The final verification command was:

```bash
cd /home/victim/privilege_escalation_evidence
sha256sum -c SHA256SUMS
```

The user reported that all seven checked evidence files returned `OK`:

- `sudoers`
- `90-soc-test-lab`
- `labuser`
- `audit_privilege_escalation.txt`
- `auth_privilege_escalation.txt`
- `sudoers_validation.txt`
- `incident_record.txt`

The final audit-file and incident-record hash values are intentionally not reproduced here because their exact final values were not retained in the report notes. The actual `SHA256SUMS` file is the authoritative manifest.

# 13. Incident Response

## 13.1 Incident Classification

**Incident:** Controlled Linux privilege escalation through sudoers misconfiguration.

**Primary technique:** MITRE ATT&CK T1548.003.

**Attacker system:** Kali Linux — `192.168.64.6`.

**Target system:** Ubuntu — `192.168.64.5`.

**Originating account:** `soc_test` — UID 1003.

**Privileged command:** `/usr/bin/id`.

**Detection key:** `edr_priv_esc`.

## 13.2 Detection

The activity was identified through Linux audit events and the corresponding Splunk search.

The successful elevated command execution showed:

- Non-system originating UID.
- Effective UID 0.
- Successful execution.
- Relevant executable path.
- Privilege-escalation audit key.

## 13.3 Investigation

The investigation reviewed:

- Authentication events.
- Sudo command execution.
- Audit records.
- Sudoers configuration.
- Splunk telemetry.
- Velociraptor artifact results.
- Incident timeline.

## 13.4 Containment and Eradication

The temporary sudoers permission was removed.

The test account was checked to confirm that it no longer had sudo privileges.

## 13.5 Recovery

The endpoint retained its normal SSH access and restricted administrative configuration.

The `labuser` account retained its separate restricted systemctl permission.

## 13.6 Lessons Learned

- Sudo permissions should follow least-privilege principles.
- Administrative permissions must be reviewed at both user and command levels.
- Sudoers changes should be monitored.
- Audit records should preserve originating-user attribution.
- Successful and denied privilege requests should be investigated separately.
- Configuration collection is valuable during endpoint investigations.

# 14. Remediation and Hardening

## 14.1 Remove the Temporary Rule

The following command was used:

```bash
sudo rm /etc/sudoers.d/90-soc-test-lab
```

## 14.2 Validate Sudoers Syntax

```bash
sudo visudo -c
```

Observed result:

```text
/etc/sudoers: parsed OK
```

## 14.3 Verify Test Account Permissions

```bash
sudo -l -U soc_test
```

Observed result:

```text
User soc_test is not allowed to run sudo
on amit-QEMU-Virtual-Machine.
```

## 14.4 Verify Restricted Account Permissions

```bash
sudo -l -U labuser
```

The output confirmed that `labuser` retained only:

```text
(root) /usr/bin/systemctl status ssh
```

## 14.5 Confirm Temporary Rule Removal

```bash
sudo test ! -e /etc/sudoers.d/90-soc-test-lab \
  && echo "Temporary sudoers rule successfully removed"

sudo grep -R -n 'soc_test.*NOPASSWD' \
  /etc/sudoers /etc/sudoers.d/ 2>/dev/null
```

Observed result:

```text
Temporary sudoers rule successfully removed
```

No remaining matching `soc_test.*NOPASSWD` rule was returned.

**Remediation conclusion:** The intentionally introduced sudoers misconfiguration was removed, and the sudoers configuration passed validation.

# 15. Post-Remediation Validation

The final validation was performed through a new SSH session from Kali.

## 15.1 SSH Access

The test account successfully authenticated from:

`192.168.64.6`

to:

`192.168.64.5`

Authentication was recorded at approximately 00:35:18 IST on 28 November 2026.

This confirmed that the remediation did not disable the account's normal SSH access.

## 15.2 Confirm Account Identity

Command:

```bash
id
```

Observed output:

```text
uid=1003(soc_test) gid=1003(soc_test)
groups=1003(soc_test),100(users)
```

The account remained unprivileged.

## 15.3 Test the Previously Permitted Command

Command:

```bash
sudo -n /usr/bin/id
echo "SUDO_EXIT_CODE=$?"
```

Observed output:

```text
sudo: I'm sorry soc_test. I'm afraid I can't do that
SUDO_EXIT_CODE=1
```

This confirmed that the previously permitted command could no longer be executed through sudo.

## 15.4 Audit Evidence

The post-remediation audit record at approximately 00:35:26.431 IST showed:

- `auid=soc_test`
- `uid=soc_test`
- `comm=sudo`
- Command arguments: `sudo -n /usr/bin/id`
- Audit key: `edr_priv_esc`

The supplied audit output did not show a subsequent elevated `/usr/bin/id` execution for this denied attempt.

The supplied authentication-log excerpt did not contain the explicit sudo policy-denial message. Therefore, the denial is supported by the terminal output and the audit invocation record, not by an explicit denial line in auth.log.

## 15.5 Validation Conclusion

The following conditions were confirmed:

| Validation | Result |
|---|---|
| SSH access remains functional | Passed |
| `soc_test` remains unprivileged | Passed |
| Temporary sudoers rule removed | Passed |
| Sudoers syntax valid | Passed |
| Previously permitted sudo command blocked | Passed |
| Command exit code indicates failure | Passed |
| Audit records capture sudo invocation | Passed |
| Elevated `id` execution after remediation | Not observed in supplied evidence |

**Overall result:** The specific privilege-escalation path was successfully blocked after remediation.

# 16. Splunk Dashboard Integration

**Dashboard name:**

`Linux SOC - Attack Detection & Response`

The existing consolidated dashboard was extended with four privilege-escalation panels.

## Panel 1 — Successful Elevated Commands

**Title:**

`Linux Privilege Escalation — Successful Elevated Commands`

**SPL:**

```spl
index=main sourcetype="linux:audit" key="edr_priv_esc" auid=* euid=0 success="yes"
| eval auid_num=tonumber(auid), euid_num=tonumber(euid)
| where auid_num >= 1000 AND auid_num != 4294967295 AND euid_num=0
| timechart span=1m count AS "Successful Elevated Executions"
```

**Visualization:** Column Chart.

**Purpose:** Display successful elevated executions over time.

## Panel 2 — User and Process Summary

**Title:**

`Linux Privilege Escalation — User and Process Summary`

**SPL:**

```spl
index=main sourcetype="linux:audit" key="edr_priv_esc" auid=* euid=0 success="yes"
| eval auid_num=tonumber(auid)
| where auid_num >= 1000 AND auid_num != 4294967295
| stats count AS event_count
        values(comm) AS processes
        values(exe) AS executables
        values(host) AS hosts
        by auid
| sort - event_count
```

**Visualization:** Statistics Table.

**Purpose:** Summarize observed originating users, processes, executables, and hosts.

## Panel 3 — Command Execution Details

**Title:**

`Linux Privilege Escalation — Command Execution Details`

**SPL:**

```spl
index=main sourcetype="linux:audit" key="edr_priv_esc" auid=* euid=0
| eval auid_num=tonumber(auid)
| where auid_num >= 1000 AND auid_num != 4294967295
| table _time host auid uid euid comm exe success key
| sort - _time
```

**Visualization:** Statistics Table.

**Purpose:** Display event-level privilege-escalation evidence.

## Panel 4 — Detection by Host

**Title:**

`Linux Privilege Escalation — Detection by Host`

**SPL:**

```spl
index=main sourcetype="linux:audit" key="edr_priv_esc" auid=* euid=0 success="yes"
| eval auid_num=tonumber(auid)
| where auid_num >= 1000 AND auid_num != 4294967295
| stats count AS "Elevated Executions"
        dc(auid) AS "Distinct Users"
        values(auid) AS "Originating UIDs"
        by host
| sort - "Elevated Executions"
```

**Visualization:** Statistics Table.

**Purpose:** Summarize successful elevated executions by endpoint.

## Dashboard Status

The user confirmed that all four panels were saved to the existing consolidated dashboard.

The four privilege-escalation panels complement the four existing SSH brute-force panels.

**Panel integration status:** Completed according to user confirmation. Final screenshots and exported dashboard configuration remain to be added to the repository.

# 17. Final Findings

The investigation established the following findings:

1. A temporary sudoers misconfiguration was deliberately introduced.
2. The `soc_test` account successfully executed `/usr/bin/id` with effective root privileges during the controlled test.
3. Linux auditd recorded the privileged execution.
4. Splunk received the relevant audit events.
5. An event-level SPL detection identified successful elevated executions associated with a non-system account.
6. A scheduled Splunk alert was configured and confirmed enabled by the user.
7. A custom Velociraptor artifact collected the sudoers configuration.
8. Authentication, audit, and endpoint configuration evidence were correlated.
9. Evidence was preserved and SHA-256 verification returned `OK` for the seven checked files.
10. The temporary sudoers permission was removed.
11. The account remained able to authenticate through SSH but could no longer execute the previously permitted sudo command.
12. Four privilege-escalation panels were added to the consolidated dashboard.

# 18. Limitations and Outstanding Documentation

The following items must be addressed when publishing the final repository version:

- Capture screenshots of the four saved privilege-escalation dashboard panels.
- Capture the Splunk alert configuration and, if available, its trigger history.
- Export the custom Velociraptor artifact definition.
- Include the final `SHA256SUMS` manifest and actual evidence files or a properly controlled evidence archive.
- Include the final incident timeline and incident record.
- Include screenshots or exported output of the post-remediation validation.
- Record the exact final hashes for every preserved evidence file.
- Publish the report and supporting documentation to the project GitHub repository.

The alert was confirmed enabled, but independent alert-trigger or notification delivery evidence was not recorded here.

The final dashboard panels were confirmed saved by the user, but their screenshots were not included in the supplied evidence.

These are documentation and publication tasks; they do not invalidate the observed controlled attack and remediation results.

# 19. Conclusion

The Linux privilege-escalation exercise successfully demonstrated the security impact of an improperly configured sudoers permission.

The controlled attack established that a non-administrative account could execute a specifically permitted command with effective root privileges. Linux auditd captured the execution, Splunk centralized the relevant telemetry, and Velociraptor provided endpoint configuration evidence for investigation.

The incident was correlated across authentication, audit, and endpoint configuration data. Forensic evidence was preserved with SHA-256 integrity verification.

The temporary sudoers permission was removed, the sudoers configuration passed validation, and post-remediation testing confirmed that the `soc_test` account could no longer execute the previously permitted privileged command.

The attack lifecycle and dashboard integration are complete. Repository publication and supporting screenshot collection remain outstanding.

**Final assessment:** Controlled privilege-escalation simulation successfully detected, investigated, documented, and remediated. The specific attack path was blocked during post-remediation validation.

---

# Appendix A — Key Commands

## Check sudo permissions

```bash
sudo -l -U soc_test
sudo -l -U labuser
```

## Validate sudoers configuration

```bash
sudo visudo -c
```

## Search audit events

```bash
sudo ausearch -k edr_priv_esc -ts recent -i
```

## Search authentication logs

```bash
sudo grep -E 'soc_test|sudo' /var/log/auth.log | tail -50
```

## Check audit rules

```bash
sudo auditctl -l | grep edr_priv
```

## Verify evidence hashes

```bash
cd /home/victim/privilege_escalation_evidence
sha256sum -c SHA256SUMS
```

# Appendix B — Recommended Repository Structure

```text
soc-detection-response-platform/
│
├── README.md
│
├── lab/
│   └── linux-attacks/
│       ├── attack-01-ssh-brute-force/
│       │   ├── report.md
│       │   ├── detection.spl
│       │   ├── evidence/
│       │   └── screenshots/
│       │
│       ├── attack-02-linux-privilege-escalation/
│       │   ├── report.md
│       │   ├── detection.spl
│       │   ├── alert-configuration.md
│       │   ├── velociraptor-artifact.yaml
│       │   ├── incident-timeline.md
│       │   ├── remediation.md
│       │   ├── evidence/
│       │   │   ├── SHA256SUMS
│       │   │   ├── incident_record.txt
│       │   │   ├── audit_privilege_escalation.txt
│       │   │   ├── auth_privilege_escalation.txt
│       │   │   ├── sudoers_validation.txt
│       │   │   └── evidence_metadata.txt
│       │   └── screenshots/
│       │       ├── splunk-detection.png
│       │       ├── splunk-alert.png
│       │       ├── velociraptor-results.png
│       │       ├── dashboard-panels.png
│       │       └── post-remediation-validation.png
│       │
│       └── ...
│
├── splunk/
│   ├── detections/
│   ├── alerts/
│   └── dashboards/
│
└── velociraptor/
    └── artifacts/
```

**Evidence handling:** Review sensitive information before publishing. Do not commit passwords, private keys, access tokens, or unrelated personal data. Preserve original evidence separately and publish only the evidence appropriate for the repository.

---

**Report status:** Ready for repository placement and review.  
**Attack 2 lifecycle:** Completed.  
**Next scenario in the blueprint:** Attack 3 — Linux System and User Discovery.