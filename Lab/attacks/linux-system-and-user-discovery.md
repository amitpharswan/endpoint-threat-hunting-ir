# Attack 3 — Linux System and User Discovery
## Incident Investigation and Detection Report

**Project:** Linux Attacks — SOC Detection and Response Lab  
**Scenario:** Linux System and User Discovery  
**Date:** 28 November 2026  
**Status:** Investigation and validation completed; final publication evidence pending

### 1. Executive Summary

A controlled Linux system and user discovery simulation was performed against an Ubuntu endpoint using the unprivileged `soc_test` account.

The activity was initiated from Kali Linux and investigated using Linux auditd, Splunk Enterprise, and Velociraptor.

The investigation confirmed discovery activity involving system information, account information, running processes, services, and network configuration. Splunk generated a scheduled alert during the controlled validation exercise.

The available evidence does not demonstrate privilege escalation or unauthorized configuration changes.

**Incident classification:** Authorized security simulation.

### 2. Environment

| Component | Details |
|---|---|
| Attacker | Kali Linux ARM64 |
| Attacker IP | 192.168.64.6 |
| Target | Ubuntu 26.04.1 LTS ARM64 |
| Target hostname | amit-QEMU-Virtual-Machine |
| Target IP | 192.168.64.5 |
| Test account | soc_test |
| Test account UID | 1003 |
| SIEM | Splunk Enterprise |
| Endpoint investigation | Velociraptor |
| Audit telemetry | Linux auditd |

### 3. MITRE ATT&CK Mapping

- T1082 — System Information Discovery
- T1033 — System Owner/User Discovery
- T1087.001 — Account Discovery: Local Account
- T1057 — Process Discovery
- T1007 — System Service Discovery
- T1016 — System Network Configuration Discovery

### 4. Attack Methodology

An SSH session was established from Kali Linux to Ubuntu using `soc_test`.

The following read-only discovery commands were executed:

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

The initial discovery execution was recorded between:

- Start: 2026-11-28 00:59:03 IST
- End: 2026-11-28 00:59:04 IST

A separate controlled validation session was performed around 01:13–01:15 IST.

No destructive commands or privilege escalation were performed.

### 5. Splunk Detection

The attack-specific detection search was developed using Linux audit telemetry.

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

The detection identifies successful discovery-related command audit records associated with the non-system audit login UID.

**Detection limitations:** The results count audit records rather than unique command invocations. Not every command from the original execution list was confirmed by the supplied audit exports. The search is a discovery heuristic, not a definitive malicious-activity classifier.

### 6. Splunk Alert Validation

The alert was configured as a scheduled search with:

- Schedule: Every 5 minutes
- Search window: Last 5 minutes
- Trigger condition: Number of results greater than zero
- Trigger mode: Once
- Throttling: 10 minutes, if configured
- Severity: High, as shown in the triggered-alert record

A triggered-alert record was observed at:

**2026-11-28 01:15:00 IST**

The triggered-alert display showed `System and User Discovery Detection`; its linked saved-search identifier referenced `System and User Discovery Detection2`. The exact saved-search naming discrepancy must be reconciled before final publication.

### 7. Velociraptor Investigation

Two client artifacts were collected from the Ubuntu endpoint.

**Artifact: Linux.Sys.Users**

- Returned 52 local account records.
- Confirmed `soc_test` with UID 1003.
- Also identified the `victim`, `labuser`, and `splunkfwd` accounts.

**Artifact: Linux.Sys.Pslist**

- Returned 238 process records.
- Included operating-system, auditd, SSH, Splunk, and Velociraptor processes.
- Included processes associated with the `soc_test` SSH sessions.
- The process collection was a point-in-time snapshot, not a complete record of previously terminated discovery commands.

The process collection used `processRegex=.` to match all processes.

### 8. Forensic Investigation and Timeline

The detailed Splunk audit export contained 117 audit records, including 107 SYSCALL records.

The records included successful discovery-related activity attributed to audit login UID 1003 and permission-denied operations involving `who`.

Root-context SYSCALL records associated with SSH session initialization were distinguished from subsequent user-context activity. The evidence does not demonstrate that `soc_test` obtained root privileges.

| Time (IST) | Event |
|---|---|
| 00:59:03–00:59:04 | Initial controlled discovery execution |
| 01:13:19 | First SSH session initialization and user session |
| 01:13:34 | First session ended |
| 01:13:56 | Second SSH session initialization and user session |
| 01:14 | Controlled discovery validation activity |
| 01:15:00 | Scheduled Splunk alert triggered |

### 9. Evidence Preservation and SHA-256

Four exported evidence files were hashed and independently verified against the values generated on the MacBook.

| Evidence file | SHA-256 |
|---|---|
| Linux.Sys.Users.csv | `40f1aa5de8a64dac07c2fd74d324e97e366d2dc77e869f287e97f5833a884f32` |
| Linux.Sys.Pslist.csv | `3168d80b1908c04ce7c941c714b052ac6f08076412f41203629a790754fa30fb` |
| spl5.csv | `a1c6320a6d68cceaac72970113b48047deb5de0706eca857de9324d1b39963a2` |
| attack3_audit_detail.csv | `8b950ea3aeb464ac5adafd4ae23dcd11408db65d1fb681cb2dddd6581bf776e4` |

All four uploaded evidence copies matched the SHA-256 values calculated on the MacBook.

### 10. Incident Response

The activity was classified as an authorized security simulation.

The investigation found no demonstrated privilege escalation, unauthorized account creation, unauthorized sudo permission changes, firewall weakening, or monitoring-agent shutdown.

No containment or eradication action was necessary for this controlled exercise.

### 11. Remediation and Security Hardening

No remediation was required because the endpoint remained in its intended security configuration.

The `soc_test` account remained UID 1003 and was not permitted to use sudo.

The firewall remained active with default-deny incoming policy and SSH access restricted to the Kali and Mac addresses.

### 12. Post-Remediation Validation

The following controls were verified:

- auditd enabled, with zero lost events and an empty backlog
- SSH active
- Velociraptor client active
- Splunk Forwarder active
- UFW active
- Splunk Forwarder active destination: `192.168.64.1:9997`

A secondary forwarding destination, `10.117.46.12:9997`, remained configured but inactive.

### 13. Splunk Dashboard

Four Attack 3 panels were reported saved in the consolidated dashboard `Linux SOC - Attack Detection & Response`:

1. Linux System and User Discovery — Activity Over Time
2. Linux System and User Discovery — Discovered Commands
3. Linux System and User Discovery — Account Attribution
4. Linux System and User Discovery — Discovery by Host

Dashboard screenshots should be attached before final publication.

### 14. Limitations and Outstanding Publication Items

- The exact saved-search name discrepancy must be resolved.
- Dashboard screenshots have not yet been attached to this report.
- The literal VQL source queries were not preserved in the available evidence; the collected artifact names and parameters are documented.
- The repository update and Git commit have not yet been verified.

### 15. Conclusion

The controlled Linux system and user discovery activity was successfully investigated through endpoint audit telemetry, centralized Splunk monitoring, scheduled alert validation, and Velociraptor artifact collection.

The evidence supports attribution to the unprivileged `soc_test` account. No privilege escalation or unauthorized system modification was demonstrated.

The scenario is ready for final documentation and repository publication once the outstanding publication items have been addressed.