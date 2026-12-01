## Linux System and User Discovery
A Linux System and User Discovery attack involves an attacker executing commands on a compromised or accessible Linux system to gather information about the operating system, user accounts, group memberships, running processes, system privileges and network configuration.

 **Security Impact**

- Exposure of sensitive system and configuration information

- Identification of privileged accounts and administrative users

- Discovery of potential privilege escalation opportunities

- Identification of security tools and running services

- Exposure of network architecture and connected resources

- Identification of sensitive files and directories

- Improved attacker ability to plan subsequent attacks

- Increased risk of privilege escalation, persistence and lateral movement

---
**MITRE ATT&CK Mapping**

- T1082 — System Information Discovery

- T1033 — System Owner/User Discovery

- T1087.001 — Account Discovery: Local Account

- T1057 — Process Discovery

- T1007 — System Service Discovery

- T1016 — System Network Configuration Discovery

   

## 1. Summary

Kali Linux was used to execute a series of Linux discovery commands against the Ubuntu endpoint to enumerate system information, user accounts, group memberships, running processes, services and network configuration.

Ubuntu auditd captured the relevant command execution activity and system events.

Splunk received and indexed the resulting telemetry, enabling centralized monitoring, detection and investigation of the discovery activity.

Velociraptor was used to investigate endpoint artifacts and validate the observed system and user discovery activity.

The investigation confirmed that the controlled discovery activity originated from the **Kali Linux (`192.168.64.6`)** and targeted the **Ubuntu endpoint (`192.168.64.5`)** using the unprivileged `soc_test` account.

The investigation confirmed discovery activity involving system information, local user accounts, group memberships, running processes, services, and network configuration.

Splunk generated a scheduled detection alert during the controlled validation exercise, demonstrating the successful identification of the simulated discovery activity.

The investigation also covered telemetry analysis, detection validation, endpoint investigation, evidence preservation and incident assessment.


## 2. Environment

**Attack:** Linux System and User Discovery  

**Target:** Ubuntu Linux(`192.168.64.5`)  

**Attacker:** Kali Linux(`192.168.64.6`)  

**Target hostname:**  `amit-QEMU-Virtual-Machine`

**SIEM:** Splunk Enterprise

**Endpoint Investigation:** Velociraptor  

**Audit Framework:** Linux auditd  

**Authentication telemetry:** `/var/log/auth.log` 

**Test account:** soc_test

---
### 2.1 Attack Preparation

- Kali-to-Ubuntu network connectivity
- Ubuntu endpoint availability
- Dedicated `soc_test` user account
- User account permissions and group memberships
- Linux auditd service and audit rules
- Linux command execution auditing
- Splunk and Splunk UF configuration
- Velociraptor client enrollment and connectivity

---
### 2.2 Attack Execution

Kali attacker: `192.168.64.6`

Ubuntu target: `192.168.64.5`

Target account: `soc_test`

Access method: SSH

SSH port: `22`

**Discovery commands:**
```bash
date --iso-8601=seconds
whoami
id
hostname
uname -a
cat /etc/os-release
getent passwd
getent group
who
w
ps -eo pid,ppid,user,comm --sort=pid
systemctl list-units --type=service --state=running --no-pager
ip -brief address
ip route
ss -tuln
```

## 3. Splunk Detection

```spl
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="linux:audit"
earliest="11/28/2026:00:58:00"
latest="11/28/2026:01:00:00"
type=SYSCALL
auid=1003
success="yes"
| eval command=lower(coalesce(comm, exe))
| where in(command,
    "whoami",
    "id",
    "uname",
    "hostname",
    "getent",
    "who",
    "w",
    "ps",
    "systemctl",
    "ip",
    "ss",
    "cat")
| stats count as execution_count
        values(exe) as executables
        values(euid) as effective_uids
        earliest(_time) as first_seen
        latest(_time) as last_seen
        by host auid command
| convert ctime(first_seen) ctime(last_seen)
| sort - execution_count
```

## 4. Detection Engineering

The objective was to develop an SPL-based detection to identify Linux system and user discovery activity by monitoring the execution of reconnaissance commands on the Ubuntu endpoint.

- **Discovery Commands:** Identify commands used to collect Linux system and user information.
- **User Information:** Detect commands used to identify users and group memberships.
- **System Information:** Identify commands used to retrieve operating system and kernel details.
- **Process and Service Discovery:** Detect commands used to enumerate running processes and services.
- **Network Discovery:** Identify commands used to retrieve network configuration.
- **Event Timestamps:** Establish when discovery commands were executed.

---

### Detection Limitations

The detection has the following considerations and potential limitations:

- **Legitimate Administrative Activity:** Normal system administration may generate similar events.
- **Alternative Commands:** Attackers may use different commands to collect the same information.
- **Missing Audit Events:** Incomplete auditd configuration may prevent some command executions from being recorded.
- **Log Ingestion Delays:** Delayed telemetry may affect detection timing.
- **Command Variations:** Different command formats may affect detection accuracy.

---

### Detection Validation

The detection was tested against fresh controlled Linux system and user discovery activity.

The validation covered:

- System and operating system information discovery.
- User account and group enumeration.
- Running process and service discovery.
- Network configuration discovery.

The resulting auditd events were forwarded to Splunk and examined using the developed SPL detection.


### 5. Splunk Alert 
| Setting | Configured value |
|:---|:---|
| Alert name | `Linux System and User Discovery` |
| Alert type | Scheduled |
| Schedule | Every five minutes (`*/5 * * * *`) |
| Time range in alert editor | Last 15 minutes |
| SPL search window | Last 10 minutes (`earliest=-10m`) |
| Trigger condition | Number of results greater than 0 |
| Trigger setting | Once |
| Throttling | 10 minutes |
| Action | Add to Triggered Alerts |
| Permissions | Private |
| severity | High |
| Expiration | 24 hours |


## 6. Incident Response

The objective is to investigate the detected Linux discovery activity and determine whether it was performed by an authorized user or an attacker.

- **Identify the User:** Check which Linux user account executed the discovery commands.
- **Identify Executed Commands:** Review commands such as `whoami`, `id`, `uname`, `hostname`, and `ps`.
- **Review User Activity:** Check the user's login history and activities before and after the detection.
- **Check for Suspicious Activity:** Look for unauthorized account creation, privilege escalation, or unexpected system changes.
- **Assess the Impact:** Determine what system information was accessed and whether the activity led to further malicious actions.

- The detailed Splunk audit export contained 117 audit records, including 107 SYSCALL records.

- The records included successful discovery-related activity attributed to audit login UID 1003 and permission-denied operations involving `who`.

- Root-context SYSCALL records associated with SSH session initialization were distinguished from subsequent user-context activity. 

| Time (IST) | Event |
|:---:|:---|
| 00:59:03–00:59:04 | Initial controlled discovery execution |
| 01:13:19 | First SSH session initialization and user session |
| 01:13:34 | First session ended |
| 01:13:56 | Second SSH session initialization and user session |
| 01:14 | Controlled discovery validation activity |
| 01:15:00 | Scheduled Splunk alert triggered |

## 7. Digital Forensics and Incident Response (DFIR)

The objective is to collect and analyze evidence to understand what happened, when it happened, and whether the system was compromised.


### 7.1 Velociraptor Investigation

- **Artifact: Linux.Sys.Users**

    - Returned 52 local account records.
    - Confirmed `soc_test` with UID 1003.
    - Also identified the `victim`, `labuser`, and `splunkfwd` accounts.

- **Artifact: Linux.Sys.Pslist**

    - Returned 238 process records.
    - Included operating-system, auditd, SSH, Splunk, and Velociraptor processes.
    - Included processes associated with the `soc_test` SSH sessions.
    - The process collection was a point-in-time snapshot, not a complete record of previously terminated discovery commands.

*The process collection used `processRegex=.` to match all processes.*


### 7.2 Linux Audit Logs

Review recorded system activity and command execution.

```bash
sudo ausearch -m SYSCALL -ts recent
```

### 7.3 Authentication Logs

Review successful and failed login attempts.

```bash
sudo tail -n 100 /var/log/auth.log
```

### 7.4 Process Investigation

Review running processes and identify unexpected activity.

```bash
ps auxf
```

### 7.5 User Investigation

Review local users and group memberships.

```bash
cat /etc/passwd
getent group sudo
last -a
```

### 7.6 Persistence Investigation

Check for suspicious scheduled tasks and system services.

```bash
# Review scheduled tasks
sudo crontab -l
ls -la /etc/cron.d/

# Review running services
systemctl list-units --type=service --state=running

# Review enabled services
systemctl list-unit-files --type=service --state=enabled
```

### 7.7 Evidence Preservation

Preserve relevant logs for further investigation.

```bash
# Create an evidence directory
sudo mkdir -p /root/incident-evidence

# Preserve audit logs
sudo cp -a /var/log/audit/audit.log /root/incident-evidence/

# Preserve authentication logs
sudo cp -a /var/log/auth.log /root/incident-evidence/

# Record evidence file hashes
sudo sha256sum /root/incident-evidence/*
```

### 8. Evidence Preservation and SHA-256

Four exported evidence files were hashed and independently verified against the values generated on the MacBook.

| Evidence file | SHA-256 |
|:---|:---|
| Linux.Sys.Users.csv | `40f1aa5de8a64dac07c2fd74d324e97e366d2dc77e869f287e97f5833a884f32` |
| Linux.Sys.Pslist.csv | `3168d80b1908c04ce7c941c714b052ac6f08076412f41203629a790754fa30fb` |
| attack3_audit_detail.csv | `8b950ea3aeb464ac5adafd4ae23dcd11408db65d1fb681cb2dddd6581bf776e4` |


## 9. Remediation

The objective is to stop confirmed malicious activity and secure the affected Linux system.

> **The following actions should only be performed if unauthorized or malicious activity is confirmed.**

- **Terminate Suspicious Processes**

Identify and stop confirmed malicious processes.

```bash
# Identify the suspicious process
ps aux | grep <process_name>

# Check process details
ps -fp <PID>

# Stop the process gracefully
sudo kill -TERM <PID>

# Force termination if it does not stop
sudo kill -KILL <PID>
```

- **Disable Compromised User Accounts**

Lock a compromised account to prevent further logins.

```bash
# Lock the compromised account
sudo usermod -L <username>

# Verify account status
sudo passwd -S <username>
```

- **Secure SSH Access**

Remove unauthorized SSH public keys from the compromised account.

```bash
# Review authorized SSH keys
sudo cat /home/<username>/.ssh/authorized_keys

# Edit the file and remove unauthorized keys
sudo nano /home/<username>/.ssh/authorized_keys
```

- **Remove Unauthorized User Accounts**

If an account was created without authorization, remove it after confirming it is not required.

```bash
# Review the account
id <username>

# Remove the unauthorized account
sudo userdel -r <username>
```

- **Review Sudo Privileges**

Check for unauthorized administrative privileges.

```bash
# Review sudo group members
getent group sudo

# Review sudo permissions
sudo visudo -c

# Review sudo configuration
sudo cat /etc/sudoers
```

Remove unauthorized entries using `sudo visudo`.

- **Update the Linux System**

Install available security updates.

```bash
# Update package information
sudo apt update

# Install available updates
sudo apt upgrade -y
```



### 10. Post Remediation Validation

The following controls were verified:

- auditd enabled with zero lost events and an empty backlog
- SSH active
- Velociraptor client active
- Splunk Forwarder active
- UFW active
- Splunk Forwarder active destination: `192.168.64.1:9997`


### 11. Dashboard

1. Linux System and User Discovery — Activity Over Time
2. Linux System and User Discovery — Discovered Commands
3. Linux System and User Discovery — Account Attribution
4. Linux System and User Discovery — Discovery by Host





