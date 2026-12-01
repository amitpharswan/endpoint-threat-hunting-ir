## SSH Brute-Force Attack
An SSH brute-force attack attempts to gain unauthorized access to a Linux system by repeatedly trying passwords against an SSH account.


**An attacker may use:**

  - Password lists
  
  - Automated authentication tools
  
  - Repeated manual login attempts
  
  - Username and password combinations

**Security Impact**

  - Unauthorized access to a Linux endpoint
  
  - Account compromise
  
  - Privilege escalation through compromised credentials
  
  - Access to sensitive files
  
  - Installation of malicious software
  
  - Persistence through SSH keys or scheduled tasks
  
  - Further lateral movement


## 01.  Summary

This investigation demonstrates the end-to-end security operations lifecycle for a controlled SSH brute-force attack against an Ubuntu Linux endpoint.

Kali Linux was used to generate repeated failed SSH authentication attempts against a dedicated Ubuntu test account. 

Ubuntu authentication logs and auditd captured the activity.

Splunk received and indexed the resulting telemetry. 

Velociraptor was used to investigate endpoint authentication artifacts.

The investigation confirmed that the controlled attack originated from the **Kali Linux attacker (`192.168.64.6`)** and targeted the **Ubuntu endpoint (`192.168.64.5`)**.

Two initial attack simulations each generated five failed password attempts. 

Following SSH security hardening, a subsequent controlled validation test generated three failed password attempts before SSH terminated the connection after reaching the configured authentication limit.

No successful authentication was identified in the reviewed evidence.

The investigation also covered evidence preservation, SHA-256 integrity verification, incident response assessment, SSH configuration hardening, firewall restrictions, and post-remediation validation.

Four SSH-specific visualization panels were incorporated into the consolidated Linux SOC dashboard to support authentication monitoring and investigation.

## 02. Environment

**Attack:** SSH Brute-Force Attack  

**Target:** Ubuntu Linux(`192.168.64.5`)  

**Attacker:** Kali Linux(`192.168.64.6`)  

**Target hostname:**  `amit-QEMU-Virtual-Machine`

**SIEM:** Splunk Enterprise

**Endpoint Investigation:** Velociraptor  

**Audit Framework:** Linux auditd  

**Authentication telemetry:** `/var/log/auth.log` 

**MITRE ATT&CK:** T1110 – Brute Force  

**Sub-technique:** T1110.001 – Password Guessing  

**Related Technique:** T1021.004 – SSH  

---
### Test Account
A dedicated test account was used to avoid testing against a normal administrative account.

**Username:** `soc_test`

**UID:** `1003` 

**GID:** `1003` 

**Sudo privileges:**  `None` 



### 2.1 Attack Preparation

Before executing the attack the following components were checked:

- Kali-to-Ubuntu network connectivity
- Ubuntu SSH service
- Linux authentication logging
- auditd service and audit rules
- Splunk Universal Forwarder
- Splunk receiving connectivity
- Velociraptor client enrollment
- Dedicated test account

The initial SSH configuration permitted password authentication and had the following relevant settings:
```
MaxAuthTries: 6 
LoginGraceTime: 120 
MaxStartups: 10:30:100 
```
*Fail2ban was not active during the initial test.*


### 2.2 Attack Execution
Kali attacker: `192.168.64.6`

Ubuntu target: `192.168.64.5`

Target account: `soc_test`

SSH port: `22`

*command:*

```bash
ssh -o PreferredAuthentications=password \
    -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=3 \
    soc_test@192.168.64.5
```
The controlled test used the SSH client with password authentication explicitly selected and public-key authentication disabled.

Incorrect passwords were entered during the controlled tests.


**Attack Execution Timeline**

| Test | Time (IST) | Attempts | Result |
|:---|:---:|:---:|:---|
| Initial simulation 1 | 22:22–22:23 | 5 | Failed authentication |
| Initial simulation 2 | 22:40–22:41 | 5 | Failed authentication |


## 03. Splunk Monitoring and Investigation

Splunk Universal Forwarder collected Ubuntu authentication logs.

**Index:** `main` 

**Host:** `amit-QEMU-Virtual-Machine`

**Source:**  `/var/log/auth.log` 

**Sourcetype:** `auth-3` 

### 3.1 Authentication Event Search

 Identify failed SSH authentication attempts and determine the attacker IP and targeted account

```spl

index=main host="amit-QEMU-Virtual-Machine"
sourcetype="auth-3"
"Failed password"
| rex "Failed password for (?:invalid user )?(?<target_user>\S+) from (?<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count AS failed_attempts by source_ip target_user
| sort - failed_attempts

```


### 3.2 SSH Enforcement Search

Investigate SSH authentication-limit and connection-disconnect messages.*

```spl

index=main host="amit-QEMU-Virtual-Machine"
sourcetype="auth-3"
("maximum authentication attempts exceeded" OR "Too many authentication failures")
earliest="11/27/2026:23:22:00"
latest="11/27/2026:23:24:00"
| table _time _raw
| sort _time

```


## 04. Detection Engineering

The objective was to develop an SPL-based detection to identify repeated SSH password authentication failures originating from the same source IP address against a targeted user account within a defined time window.

- **Source IP Address:** Identify the origin of authentication attempts.

- **Target Username:** Identify the account targeted by the attempts.

- **Failed Authentication Count:** Measure repeated password authentication failures.

- **Event Timestamps:** Establish the timing and sequence of authentication attempts.

- **Time-Window Correlation:** Group repeated failures within a defined time window.

- **SSH Enforcement Events:** Provide additional context regarding SSH authentication-limit enforcement and connection termination.

---

### Detection Limitations

The detection has the following considerations and potential limitations:

- **Legitimate Authentication Failures:** Repeated incorrect password entries by legitimate users may generate false positives.

- **Distributed Attack Sources:** Attempts originating from multiple source IP addresses may not meet the per-source threshold.

- **Extended Attack Duration:** Attempts distributed across longer periods may fall outside the configured detection window.

- **Multiple Target Accounts:** Attempts distributed across multiple usernames may not meet the per-account threshold.

- **Log Ingestion Delays:** Delayed telemetry ingestion may affect detection timing and search results.

- **Authentication Log Variations:** Differences in SSH authentication message formats may affect field extraction and detection accuracy.

---

### Detection Validation

The detection was tested against fresh controlled attack activity.

The recorded test activity included:

- Five failures during the first simulation
- Five failures during the second simulation
- Three failures during post-remediation validation

The current-run events were identifiable using the attacker IP, target account, host and timestamps.

```
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="auth-3"
"Failed password"
| rex "Failed password for (?:invalid user )?(?<target_user>\S+) from (?<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
| bin _time span=5m
| stats count AS failed_attempts
        values(target_user) AS target_users
        BY _time source_ip
| where failed_attempts >= 5
```


## 05. Splunk Alert 
| Setting | Configured value |
|:---|:---|
| Alert name | `Linux - SSH Brute Force Detection` |
| Alert type | Scheduled |
| Schedule | Every five minutes (`*/5 * * * *`) |
| Time range in alert editor | Last 15 minutes |
| SPL search window | Last 10 minutes (`earliest=-10m`) |
| Trigger condition | Number of results greater than 0 |
| Trigger setting | Once |
| Throttling | 10 minutes |
| Action | Add to Triggered Alerts |
| Permissions | Private |
| Configured severity | Medium |
| Expiration | 24 hours |


## 06. Velociraptor Threat Hunting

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

## 6.1 Hunting Findings

The artifact returned ten failed authentication records from the two initial controlled attack simulations.

The findings included:

- Five failed authentication records from the first simulation
- Five failed authentication records from the second simulation
- Source IP `192.168.64.6`
- Target account `soc_test`

These records corroborated the initial attack activity.

The exact VQL source should be retained from the custom artifact in Velociraptor and included in the repository alongside this report.


## 07. Digital Forensics and Incident Response

The investigation focused on determining whether the repeated SSH authentication failures resulted in successful unauthorized access.


**The following evidence sources were examined:**


- Ubuntu authentication logs(`/var/log/auth.log`)
- Linux auditd records(`/var/log/audit/audit.log`)
- Splunk authentication telemetry
- Velociraptor authentication artifact results
- Test account configuration
- SSH configuration
- Account and persistence-related artifacts


## 7.1 auditd Findings

Auditd recorded authentication-related events associated with the initial attack simulations.

The investigation identified:

- 10 `USER_AUTH` records associated with the failed authentication activity
- 10 `USER_LOGIN` records associated with the failed authentication activity
- Source address `192.168.64.6`
- Failed authentication outcomes

**No successful authentication was established by the reviewed records.**


## 7.2 Account Investigation

The dedicated account `soc_test` was examined

- It did not have sudo privileges.
- No unauthorized active processes identified.
- No `.ssh` directory or `authorized_keys` file was identified during investigation.
- No crontab persistence was identified during the investigation.



## 08. Evidence Preservation and SHA-256 Verification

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


## 8.1 SHA-256 Hashes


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


## 09. Incident Response

The investigation did not establish a successful compromise of `soc_test`.

The **response assessment** included:

1. Identifying the source of the repeated authentication failures.
2. Confirming the targeted Ubuntu account.
3. Reviewing authentication and audit evidence.
4. Checking the account's privileges.
5. Reviewing relevant process and persistence artifacts.
6. Preserving the investigation evidence.
7. Applying SSH hardening and network access restrictions.


## 10. Remediation and Security Hardening

### SSH Configuration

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
```
MaxAuthTries - 3(Limits authentication attempts per connection )
LoginGraceTime - 30(Limits the time available to complete authentication)
MaxStartups - 3:30:10(Controls unauthenticated concurrent SSH connections)
```
The SSH configuration was syntax-checked using:

```bash
sudo sshd -t
```

The syntax check passed.

The effective SSH configuration was verified, and the SSH service was reloaded.

---
### Firewall Hardening

UFW was enabled with:

- Default incoming policy: deny
- Default outgoing policy: allow
- SSH access permitted from the Kali attacker IP `192.168.64.6`
- SSH access permitted from the Mac host IP `192.168.64.1`

The required Splunk and Velociraptor connectivity was also checked following firewall configuration.

The Ubuntu endpoint retained active SSH, Splunk Forwarder, auditd and Velociraptor services.


## 11. Post Remediation Validation

### a. SSH Configuration Verification

The effective SSH settings were verified:

```
LoginGraceTime - 30 
MaxAuthTries - 3
PermitRootLogin - prohibit-password
PasswordAuthentication - yes
MaxStartups - 3:30:10
```

### b. Firewall Verification

UFW was confirmed active with:

- Incoming traffic denied by default
- Outgoing traffic allowed by default
- SSH access restricted to the approved Kali and Mac host addresses

### c. Fresh Kali Attack

- Three incorrect password attempts were performed against `soc_test`.

- Ubuntu recorded exactly three failed password events from `192.168.64.6`.

SSH then recorded:

```text
maximum authentication attempts exceeded
```

and:

```text
Too many authentication failures
```

**The Kali SSH client received a disconnect after the configured authentication limit was reached.**

### d. Splunk Validation

Splunk received the three fresh failed password events from:

- Host: `amit-QEMU-Virtual-Machine`
- Source: `/var/log/auth.log`
- Sourcetype: `auth-3`
- Source IP: `192.168.64.6`
- Account: `soc_test`


### e. Validation Conclusion

The post-remediation test confirmed that:

- The configured `MaxAuthTries 3` setting was effective.
- SSH terminated the connection after the authentication limit was reached.
- Ubuntu recorded the failed attempts and enforcement messages.
- Splunk successfully received the relevant authentication telemetry.
- SSH and the supporting monitoring services remained operational.

## 12. Dashboard

**Panel 1: SSH Failed Authentication Attempts Over Time**

Display failed SSH authentication attempts over time.

```spl
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="auth-3"
"Failed password"
earliest="11/27/2026:22:20:00"
latest="11/27/2026:23:24:00"
| rex "Failed password for (?:invalid user )?(?<target_user>\S+) from (?<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
| timechart span=1m count AS failed_attempts
```

**Panel 2: SSH Brute-Force — Attacker and Target Summary**

Display source IP addresses, targeted accounts and failed authentication counts.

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

**Panel 3: SSH Authentication Outcomes**

Compare failed and successful SSH authentication attempts from the controlled Kali attacker against the Ubuntu test account.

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

Display SSH authentication-limit enforcement and connection termination events during post-remediation validation.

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



