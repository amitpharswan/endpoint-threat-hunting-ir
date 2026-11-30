# SSH Brute-Force Attack

**Attack:** SSH Brute-Force Attack  
**Target:** Ubuntu Linux  
**Attacker:** Kali Linux  
**SIEM:** Splunk Enterprise  
**Endpoint Investigation:** Velociraptor  
**Audit Framework:** Linux auditd  
**MITRE ATT&CK:** T1110 – Brute Force  
**Sub-technique:** T1110.001 – Password Guessing  
**Related Technique:** T1021.004 – SSH  
**Execution Date:** 27 November 2026  
**Status:** Attack investigation, remediation and post-remediation validation completed. Attack-specific dashboard panels added.

---

# 1. Executive Summary

This investigation demonstrates the complete security operations lifecycle for a controlled SSH brute-force attack against an Ubuntu Linux endpoint.

Kali Linux was used to generate repeated failed SSH authentication attempts against a dedicated Ubuntu test account. Ubuntu authentication logs and auditd recorded the activity, Splunk Enterprise received and indexed the telemetry, and Velociraptor was used to investigate endpoint authentication artifacts.

The investigation established that the controlled activity generated failed authentication events from the Kali attacker at `192.168.64.6` against the Ubuntu target at `192.168.64.5`.

Two initial attack simulations generated five failed password attempts each. Following SSH security hardening, a further controlled test generated three failed password attempts before SSH terminated the connection because the configured authentication limit had been reached.

No successful authentication was established by the reviewed evidence.

The investigation also included evidence preservation, SHA-256 integrity verification, incident response assessment, SSH configuration hardening, firewall restrictions and post-remediation validation.

Four SSH-specific visualization panels were added to the consolidated Linux SOC dashboard.

# 2. Project Environment

## 2.1 Infrastructure

| Component | Configuration |
|---|---|
| Attacker | Kali Linux |
| Attacker IP | `192.168.64.6` |
| Target | Ubuntu Linux |
| Target IP | `192.168.64.5` |
| Target hostname | `amit-QEMU-Virtual-Machine` |
| Target architecture | ARM64 / aarch64 |
| Ubuntu version | Ubuntu 26.04.1 LTS |
| SIEM | Splunk Enterprise |
| Log forwarding | Splunk Universal Forwarder |
| Endpoint investigation | Velociraptor |
| Linux auditing | auditd |
| Authentication telemetry | `/var/log/auth.log` |
| SIEM index | `main` |
| Authentication sourcetype | `auth-3` |

## 2.2 Relevant Services

The following services were verified as active on Ubuntu:

- SSH service
- auditd
- Splunk Universal Forwarder
- Velociraptor client

SSH was listening on TCP port 22.

The Splunk Universal Forwarder was configured to collect authentication, audit and system log telemetry.

The Ubuntu endpoint was enrolled in Velociraptor and available for endpoint investigation.

## 2.3 Test Account

A dedicated test account was used:

| Attribute | Value |
|---|---|
| Username | `soc_test` |
| UID | `1003` |
| GID | `1003` |
| Purpose | Controlled SSH authentication testing |
| Sudo privileges | None |

The account was used to avoid testing against a normal administrative account.

# 3. Attack Overview

## 3.1 What Is an SSH Brute-Force Attack?

An SSH brute-force attack attempts to gain unauthorized access to a Linux system by repeatedly trying passwords against an SSH account.

An attacker may use:

- Password lists
- Automated authentication tools
- Repeated manual login attempts
- Username and password combinations

If weak credentials are used and sufficient authentication protections are absent, the attacker may eventually obtain unauthorized access.

## 3.2 Security Impact

A successful attack could result in:

- Unauthorized access to a Linux endpoint
- Account compromise
- Privilege escalation through compromised credentials
- Access to sensitive files
- Installation of malicious software
- Persistence through SSH keys or scheduled tasks
- Further lateral movement

## 3.3 MITRE ATT&CK Mapping

| Technique ID | Technique | Relevance |
|---|---|---|
| T1110 | Brute Force | Repeated authentication attempts |
| T1110.001 | Password Guessing | Repeated password guesses |
| T1021.004 | SSH | Remote access using SSH |

# 4. Attack Preparation

Before executing the attack, the following components were checked:

- Kali-to-Ubuntu network connectivity
- Ubuntu SSH service
- Linux authentication logging
- auditd service and audit rules
- Splunk Universal Forwarder
- Splunk receiving connectivity
- Velociraptor client enrollment
- Dedicated test account

The initial SSH configuration permitted password authentication and had the following relevant settings:

| Setting | Initial value |
|---|---|
| `MaxAuthTries` | `6` |
| `LoginGraceTime` | `120` |
| `MaxStartups` | `10:30:100` |

Fail2ban was not active during the initial test.

# 5. Controlled Attack Execution

## 5.1 Attacker and Target

The controlled attack originated from:

- Kali attacker: `192.168.64.6`
- Ubuntu target: `192.168.64.5`
- Target account: `soc_test`
- SSH port: `22`

## 5.2 Attack Execution

The controlled test used the SSH client with password authentication explicitly selected and public-key authentication disabled.

Representative command:

```bash
ssh -o PreferredAuthentications=password \
    -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=3 \
    soc_test@192.168.64.5
```

Incorrect passwords were entered during the controlled tests.

## 5.3 Attack Execution Timeline

| Test | Time (IST) | Attempts | Result |
|---|---|---:|---|
| Initial simulation 1 | 22:22–22:23 | 5 | Failed authentication |
| Initial simulation 2 | 22:40–22:41 | 5 | Failed authentication |
| Post-remediation validation | 23:22–23:23 | 3 | Authentication limit enforced |

**Total documented failed password attempts: 13.**

The post-remediation test was performed from Kali, after confirming its identity and source IP.

An earlier test performed from an Ubuntu shell was excluded from the Kali attacker validation because its source address was the Ubuntu endpoint itself.

# 6. Verification of Attack Effects on Ubuntu

The primary authentication log was:

```text
/var/log/auth.log
```

The logs recorded failed password authentication attempts against `soc_test` from `192.168.64.6`.

During the post-remediation validation, Ubuntu recorded these three failed authentication events:

| Timestamp (IST) | Source IP | Account | Result |
|---|---|---|---|
| 23:22:52.163159 | 192.168.64.6 | soc_test | Failed |
| 23:22:58.021644 | 192.168.64.6 | soc_test | Failed |
| 23:23:02.398204 | 192.168.64.6 | soc_test | Failed |

At `23:23:03.518679`, Ubuntu recorded:

```text
maximum authentication attempts exceeded for soc_test from 192.168.64.6
```

At `23:23:03.519200`, Ubuntu recorded a disconnect associated with:

```text
Too many authentication failures
```

The Kali SSH client also reported:

```text
Permission denied, please try again.
Permission denied, please try again.
Received disconnect from 192.168.64.5 port 22:2: Too many authentication failures
Disconnected from 192.168.64.5 port 22
```

These results demonstrate that the configured SSH authentication limit was enforced during the validation test.

# 7. Splunk Monitoring and Investigation

## 7.1 Log Collection

Splunk Universal Forwarder collected Ubuntu authentication logs.

Relevant telemetry:

| Attribute | Value |
|---|---|
| Index | `main` |
| Host | `amit-QEMU-Virtual-Machine` |
| Source | `/var/log/auth.log` |
| Sourcetype | `auth-3` |

Splunk successfully received the initial attack events and the post-remediation validation events.

## 7.2 Authentication Event Search

The following SPL can be used to identify failed SSH password attempts:

```spl
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="auth-3"
"Failed password"
| rex "Failed password for (?:invalid user )?(?<target_user>\S+) from (?<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count AS failed_attempts by source_ip target_user
| sort - failed_attempts
```

## 7.3 Post-Remediation Search

```spl
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="auth-3"
"Failed password"
earliest="11/27/2026:23:22:00"
latest="11/27/2026:23:24:00"
| rex "Failed password for (?:invalid user )?(?<target_user>\S+) from (?<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count AS failed_attempts by source_ip target_user
```

Expected current-run result:

- Source IP: `192.168.64.6`
- Target account: `soc_test`
- Failed password events: `3`

## 7.4 SSH Enforcement Search

```spl
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="auth-3"
("maximum authentication attempts exceeded" OR "Too many authentication failures")
earliest="11/27/2026:23:22:00"
latest="11/27/2026:23:24:00"
| table _time _raw
| sort _time
```

The search identified the SSH authentication-limit and connection-disconnect messages.

# 8. Detection Engineering

The detection objective was to identify repeated SSH authentication failures from the same source against a target account.

The investigation considered:

- Source IP address
- Target username
- Number of failed authentication attempts
- Event timestamps
- Repeated attempts within a short time window
- Authentication-limit enforcement messages

The investigation also considered the limitations of fixed time buckets. Attempts that cross a bucket boundary may not be grouped together by a simple time-based threshold. A rolling-window approach is therefore useful for production-oriented detection engineering.

## 8.1 Detection Validation

The detection was tested against fresh controlled attack activity.

The recorded test activity included:

- Five failures during the first simulation
- Five failures during the second simulation
- Three failures during post-remediation validation

The current-run events were identifiable using the attacker IP, target account, host and timestamps.

## 8.2 Detection Limitations

Potential limitations include:

- Legitimate users mistyping passwords
- Distributed attacks using multiple source IPs
- Attempts spread across longer time intervals
- Attempts against multiple usernames
- Log ingestion delays
- Differences in authentication log message formats

The detection should therefore be evaluated using source, account, target and time-window correlation rather than a raw event count alone.

# 9. Splunk Alert Configuration and Validation

An attack-specific Splunk alert was created:

**Alert name:** `Linux - SSH Brute Force Detection`

The alert was configured with the trigger option:

```text
Every time
```

A subsequent controlled test was performed, and the alert triggered.

This demonstrated that the alert could respond to the controlled SSH brute-force activity.

The alert's exact scheduling interval, search period, notification actions and other advanced settings should be recorded from the saved Splunk alert configuration.

# 10. Velociraptor Threat Hunting

Velociraptor was used to investigate authentication activity on the Ubuntu endpoint.

The endpoint was enrolled with the Velociraptor server:

| Attribute | Value |
|---|---|
| Client ID | `C.612ec3e21b1c77b2` |
| Agent version | `0.77.4` |
| Operating system | Ubuntu Linux |
| Architecture | ARM64 |
| Hostname | `amit-QEMU-Virtual-Machine` |

A custom artifact was created:

```text
Custom.Linux.SSH.BruteForce.AuthLog
```

The artifact was executed against the Ubuntu endpoint.

## 10.1 Hunting Findings

The artifact returned ten failed authentication records from the two initial controlled attack simulations.

The findings included:

- Five failed authentication records from the first simulation
- Five failed authentication records from the second simulation
- Source IP `192.168.64.6`
- Target account `soc_test`

These records corroborated the initial attack activity.

The exact VQL source should be retained from the custom artifact in Velociraptor and included in the repository alongside this report.

# 11. Digital Forensics and Incident Response

## 11.1 Investigation Scope

The investigation focused on determining whether the repeated SSH authentication failures resulted in successful unauthorized access.

The following evidence sources were examined:

- Ubuntu authentication logs
- Linux auditd records
- Splunk authentication telemetry
- Velociraptor authentication artifact results
- Test account configuration
- SSH configuration
- Account and persistence-related artifacts

## 11.2 auditd Findings

Auditd recorded authentication-related events associated with the initial attack simulations.

The investigation identified:

- Ten `USER_AUTH` records associated with the failed authentication activity
- Ten `USER_LOGIN` records associated with the failed authentication activity
- Source address `192.168.64.6`
- Failed authentication outcomes

No successful authentication was established by the reviewed records.

## 11.3 Account Investigation

The dedicated account `soc_test` was examined.

The investigation found:

- The account was a dedicated test account.
- It did not have sudo privileges.
- No unauthorized active processes were identified during the recorded checks.
- No `.ssh` directory or `authorized_keys` file was identified during the recorded account checks.
- No crontab persistence was identified during the recorded checks.

## 11.4 Incident Assessment

The controlled activity demonstrated repeated unauthorized authentication attempts.

The available evidence did not establish a successful login or compromise of the test account.

The incident was therefore assessed as a **controlled SSH brute-force attempt without confirmed account compromise**.

This conclusion is limited to the artifacts and checks performed during this investigation.

# 12. Evidence Preservation and SHA-256 Verification

A dedicated evidence directory was created on Ubuntu:

```text
~/ssh_bruteforce_evidence
```

The following files were preserved:

| Evidence file | Description |
|---|---|
| `auth.log` | Authentication log evidence |
| `audit.log` | Linux audit evidence |
| `ssh_attack_audit.txt` | Attack-related audit output |
| `SHA256SUMS.txt` | SHA-256 integrity manifest |

## 12.1 SHA-256 Hashes

| Evidence file | SHA-256 |
|---|---|
| `auth.log` | `d439b87cfd3f5a603ce325123d588a46b25a16a7ddf6abde759b8612a9bbacb6` |
| `audit.log` | `ccb4ebac972765f960ee602272031f0990af46ac2f60e363799043c0530d81ce` |
| `ssh_attack_audit.txt` | `dc001037ecf06f24ac960f1f3ea437245083ec357e882753e20a03d7ccda7986` |

All three preserved evidence files were checked against their recorded SHA-256 values and returned:

```text
OK
```

This verified that the files matched their recorded hashes at the time of verification.

# 13. Incident Response

The investigation did not establish a successful compromise of `soc_test`.

The response assessment included:

1. Identifying the source of the repeated authentication failures.
2. Confirming the targeted Ubuntu account.
3. Reviewing authentication and audit evidence.
4. Checking the account's privileges.
5. Reviewing relevant process and persistence artifacts.
6. Preserving the investigation evidence.
7. Applying SSH hardening and network access restrictions.

No account deletion or evidence removal was performed as part of the response because the investigation did not establish a compromised account.

The dedicated test account was retained for controlled post-remediation validation.

# 14. Remediation and Security Hardening

## 14.1 SSH Configuration

A dedicated SSH configuration file was created:

```text
/etc/ssh/sshd_config.d/00-soc-lab-hardening.conf
```

Configuration:

```text
# SOC Detection and Response Lab - SSH Hardening
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 3:30:10
```

The settings provide:

| Setting | Value | Purpose |
|---|---|---|
| `MaxAuthTries` | `3` | Limits authentication attempts per connection |
| `LoginGraceTime` | `30` | Limits the time available to complete authentication |
| `MaxStartups` | `3:30:10` | Controls unauthenticated concurrent SSH connections |

The SSH configuration was syntax-checked using:

```bash
sudo sshd -t
```

The syntax check passed.

The effective SSH configuration was verified, and the SSH service was reloaded.

## 14.2 Firewall Hardening

UFW was enabled with:

- Default incoming policy: deny
- Default outgoing policy: allow
- SSH access permitted from the Kali attacker IP `192.168.64.6`
- SSH access permitted from the Mac host IP `192.168.64.1`

The required Splunk and Velociraptor connectivity was also checked following firewall configuration.

The Ubuntu endpoint retained active SSH, Splunk Forwarder, auditd and Velociraptor services.

# 15. Post-Remediation Validation

Post-remediation validation was performed on 27 November 2026.

## 15.1 SSH Configuration Verification

The effective SSH settings were verified:

| Setting | Effective value |
|---|---|
| `LoginGraceTime` | `30` |
| `MaxAuthTries` | `3` |
| `PermitRootLogin` | `prohibit-password` |
| `PasswordAuthentication` | `yes` |
| `MaxStartups` | `3:30:10` |

## 15.2 Firewall Verification

UFW was confirmed active with:

- Incoming traffic denied by default
- Outgoing traffic allowed by default
- SSH access restricted to the approved Kali and Mac host addresses

## 15.3 Fresh Kali Validation

The validation was executed from Kali, not from the Ubuntu target itself.

Kali identity:

```text
Hostname: kali
Interface: eth0
IP address: 192.168.64.6/24
Target: 192.168.64.5
```

Three incorrect password attempts were performed against `soc_test`.

Ubuntu recorded exactly three failed password events from `192.168.64.6`.

SSH then recorded:

```text
maximum authentication attempts exceeded
```

and:

```text
Too many authentication failures
```

The Kali SSH client received a disconnect after the configured authentication limit was reached.

## 15.4 Splunk Validation

Splunk received the three fresh failed password events from:

- Host: `amit-QEMU-Virtual-Machine`
- Source: `/var/log/auth.log`
- Sourcetype: `auth-3`
- Source IP: `192.168.64.6`
- Account: `soc_test`

The enforcement messages were also present in Splunk.

## 15.5 Validation Conclusion

The post-remediation test confirmed that:

- The configured `MaxAuthTries 3` setting was effective.
- SSH terminated the connection after the authentication limit was reached.
- Ubuntu recorded the failed attempts and enforcement messages.
- Splunk successfully received the relevant authentication telemetry.
- SSH and the supporting monitoring services remained operational.

The post-remediation validation was successful.

# 16. Splunk SOC Dashboard

The consolidated dashboard was created with the title:

```text
Linux SOC - Attack Detection & Response
```

Description:

```text
Consolidated security monitoring dashboard for six controlled Linux attack simulations, including attack activity, Splunk detections, authentication, process, persistence and network telemetry, and post-remediation validation.
```

The dashboard uses a Grid layout.

## 16.1 Attack 1 Dashboard Panels

The following four SSH-specific panels were added.

### Panel 1: SSH Failed Authentication Attempts Over Time

**Visualization:** Column Chart

**Purpose:** Display failed SSH authentication attempts over time.

```spl
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="auth-3"
"Failed password"
earliest="11/27/2026:22:20:00"
latest="11/27/2026:23:24:00"
| rex "Failed password for (?:invalid user )?(?<target_user>\S+) from (?<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
| timechart span=1m count AS failed_attempts
```

### Panel 2: SSH Brute-Force — Attacker and Target Summary

**Visualization:** Table

**Purpose:** Display source IP addresses, targeted accounts and failed authentication counts.

```spl
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="auth-3"
"Failed password"
earliest="11/27/2026:22:20:00"
latest="11/27/2026:23:24:00"
| rex "Failed password for (?:invalid user )?(?<target_user>\S+) from (?<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
| where target_user="soc_test"
| stats count AS failed_attempts by source_ip target_user
| sort - failed_attempts
```

### Panel 3: SSH Authentication Outcomes

**Visualization:** Column Chart

**Purpose:** Compare failed and successful SSH authentication attempts from the controlled Kali attacker against the Ubuntu test account.

```spl
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="auth-3"
("Failed password" OR "Accepted")
earliest="11/27/2026:22:20:00"
latest="11/27/2026:23:24:00"
| rex "(?:Failed password for|Accepted \S+ for) (?<target_user>\S+) from (?<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
| where target_user="soc_test" AND source_ip="192.168.64.6"
| eval outcome=if(match(_raw,"Failed password"),"Failed","Successful")
| stats count AS events by outcome
| append [ | makeresults | eval outcome="Failed", events=0 ]
| append [ | makeresults | eval outcome="Successful", events=0 ]
| stats max(events) AS events by outcome
| sort outcome
```

### Panel 4: SSH Brute-Force — Security Enforcement

**Visualization:** Table

**Purpose:** Display SSH authentication-limit enforcement and connection termination events during post-remediation validation.

```spl
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="auth-3"
("maximum authentication attempts exceeded" OR "Too many authentication failures")
earliest="11/27/2026:23:22:00"
latest="11/27/2026:23:24:00"
| rex "from (?<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
| eval enforcement_event=case(
    match(_raw,"maximum authentication attempts exceeded"),"Maximum authentication attempts exceeded",
    match(_raw,"Too many authentication failures"),"Connection disconnected after too many failures",
    true(),"Other"
)
| stats count AS event_count by source_ip enforcement_event
| sort enforcement_event
```

## 16.2 Dashboard Status

Attack 1 contributes four panels to the consolidated Linux SOC dashboard.

The dashboard is intended to receive additional attack-specific panels as the remaining five attack scenarios complete their lifecycles.

The overall consolidated dashboard is not considered final until all six attack scenarios have been integrated.

# 17. Lessons Learned

The investigation demonstrated the importance of correlating multiple sources of security telemetry.

Key findings:

1. Authentication logs provide direct visibility into SSH login failures.
2. auditd adds additional authentication-related audit evidence.
3. Splunk centralizes endpoint telemetry and supports attack-specific detection.
4. Velociraptor provides endpoint investigation capabilities.
5. Dedicated test accounts reduce the risk of disrupting normal administrative access.
6. SSH authentication limits help restrict repeated password attempts.
7. Firewall restrictions reduce unnecessary remote access exposure.
8. Evidence preservation and SHA-256 verification support forensic integrity.
9. Post-remediation testing is necessary to establish that security controls are effective.
10. A consolidated SOC dashboard provides centralized visibility across multiple attack scenarios.

# 18. Final Assessment

| Lifecycle stage | Result |
|---|---|
| 1. Understand the Attack | Completed |
| 2. Prepare the Environment | Completed |
| 3. Execute the Attack | Completed |
| 4. Verify Attack Effects | Completed |
| 5. Monitor in Splunk | Completed |
| 6. Develop and Validate Detection | Completed |
| 7. Create and Validate Splunk Alerts | Completed |
| 8. Velociraptor Threat Hunting | Completed |
| 9. DFIR Investigation | Completed |
| 10. Evidence Preservation | Completed |
| 11. Incident Response | Completed |
| 12. Remediation and Security Hardening | Completed |
| 13. Post-Remediation Validation | Completed |
| 14. Splunk SOC Dashboard Contribution | Completed |
| 15. Final Reporting and Documentation | Report prepared; repository publication and screenshot attachment remain |

## Final Conclusion

The SSH brute-force scenario demonstrated a complete controlled attack investigation against an Ubuntu Linux endpoint.

The attack activity was generated from Kali Linux, recorded by Ubuntu authentication logging and auditd, ingested into Splunk Enterprise, and investigated using Velociraptor.

The evidence established repeated failed SSH authentication attempts from the Kali attacker against the dedicated `soc_test` account.

SSH hardening and firewall restrictions were applied. A fresh post-remediation test confirmed that the configured authentication limit terminated the SSH connection after three failed password attempts. The corresponding authentication and enforcement events were received by Splunk.

Forensic evidence was preserved and its SHA-256 integrity verified. Four attack-specific visualization panels were added to the consolidated Linux SOC dashboard.

**Attack 1 — SSH Brute-Force Attack: Lifecycle work completed.**

