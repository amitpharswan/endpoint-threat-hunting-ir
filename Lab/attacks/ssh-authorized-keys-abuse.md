# Attack 5 — SSH Authorized Keys Abuse
## Final Incident Investigation and Response Report

**Project:** Linux Attacks — SOC Detection and Response Platform  
**Attack Number:** 5 of 6  
**Investigation Date:** 28 November 2026  
**MITRE ATT&CK:** T1098.004 — Account Manipulation: SSH Authorized Keys  
**Status:** Technical lifecycle completed (Stages 1–14); final repository publication pending

---

## 1. Executive Summary

A controlled SSH Authorized Keys Abuse simulation was performed against an Ubuntu Linux endpoint using Kali Linux as the attacker environment.

A dedicated ED25519 SSH key pair was generated on Kali Linux. The public key was installed in the `authorized_keys` file of the designated Ubuntu test account, `soc_test`. The SSH service subsequently accepted authentication using that key, demonstrating password-independent access to the test account.

The activity was monitored through Linux auditd, SSH authentication logs, Splunk Enterprise and Velociraptor. Audit records confirmed creation and permission changes to the authorized-keys file. SSH authentication logs confirmed successful public-key authentication. Velociraptor provided endpoint account and authorized-keys findings.

The lab-generated public key was removed after evidence preservation. A subsequent SSH test from Kali confirmed that the same key was rejected. Auditd recorded successful deletion of the authorized-keys file.

The Splunk detection alert was configured and the user confirmed that it triggered successfully. Four attack-specific dashboard panels were added to the consolidated Linux SOC dashboard.

**Final assessment:** The controlled simulation successfully demonstrated SSH authorized-key persistence and its detection. The lab key was removed, and the old key could no longer authenticate.

## 2. Environment and Scope

| Component | Details |
|---|---|
| Attacker | Kali Linux ARM64 |
| Attacker IP | `192.168.64.6` |
| Target | Ubuntu Linux ARM64 |
| Target hostname | `amit-QEMU-Virtual-Machine` |
| Target IP | `192.168.64.5` |
| Affected account | `soc_test` |
| Account UID | `1003` |
| SIEM | Splunk Enterprise |
| Endpoint investigation | Velociraptor |
| System auditing | Linux auditd |
| Authentication monitoring | SSH and `/var/log/auth.log` |
| Splunk index | `main` |
| Audit sourcetype | `linux:audit` |
| Authentication sourcetype | `auth-3` |

The activity was restricted to the designated lab account and controlled virtual machines.

## 3. Attack Description and MITRE ATT&CK Mapping

**Technique:** T1098.004 — Account Manipulation: SSH Authorized Keys.

SSH authorized-key abuse occurs when an additional public key is placed in a user's `authorized_keys` file. If the SSH server accepts that key, its corresponding private-key holder can authenticate as that account without using the account password.

The persistence mechanism investigated in this exercise was:

`/home/soc_test/.ssh/authorized_keys`

The simulation demonstrated:

1. Generation of a dedicated ED25519 key pair.
2. Installation of the public key in the target account.
3. Appropriate SSH directory and file permissions.
4. Successful authentication using the new key.
5. Detection and investigation of the file and authentication activity.
6. Removal of the lab-generated key and verification that it was rejected.

**Potential security impact:** Unauthorized SSH access to the affected account, persistence across password changes, and potential further access depending on the privileges of the compromised account.

No privilege escalation or access to another account was demonstrated in this exercise.

## 4. Attack Execution and Verification

A dedicated ED25519 key pair was generated on Kali Linux.

- Key generation time: `12:19:49 IST`
- Private key: `/home/kali/.ssh/attack5_soc_test_ed25519`
- Public key: `/home/kali/.ssh/attack5_soc_test_ed25519.pub`
- Key comment: `attack5-authorized-keys-lab`
- Fingerprint:

`SHA256:ziQyMjpwmIA+p9Xr+QYY9QtDfojruy6L7jfYo8AzCao`

The public key was installed in the target account's authorized-keys file.

The resulting file had these observed properties:

| Property | Observed value |
|---|---|
| Path | `/home/soc_test/.ssh/authorized_keys` |
| Size | 109 bytes |
| Inode | 1048330 |
| Owner | `soc_test` (UID 1003) |
| Group | `soc_test` |
| File permissions | `0600` |
| `.ssh` directory permissions | `0700` |
| Home directory permissions | `0750` |

The key fingerprint calculated on Ubuntu matched the fingerprint generated on Kali.

SSH authentication was successfully tested with public-key authentication. The target accepted the key for `soc_test` from `192.168.64.6`.

This confirmed that the simulated persistence mechanism worked.

## 5. Attack Timeline

All timestamps below are in IST (UTC+05:30).

| Timestamp | Event |
|---|---|
| 12:19:49 | ED25519 lab key pair generated on Kali |
| 12:20:42.228 | First password authentication accepted for `soc_test` |
| 12:21:30.976 | Second password authentication accepted |
| 12:21:31.241 | `.ssh` directory permissions changed to `0700` |
| 12:21:31.242 | `authorized_keys` created through `openat` |
| 12:21:31.249 | `authorized_keys` permissions changed to `0600` |
| 12:22:50.919 | SSH accepted public-key authentication for `soc_test` |
| 12:22:51 | SSH test session closed |
| 12:59:06.161 | Lab `authorized_keys` file deleted |
| 13:00:15 | Post-remediation SSH authentication connection closed during pre-authentication |
| 13:02:56 | Password authentication for the separate `victim` account succeeded |

The successful public-key authentication was recorded in `/var/log/auth.log` with the expected source IP, account, key type and fingerprint.

## 6. Splunk Monitoring and Detection Engineering

### 6.1 Telemetry sources

The following telemetry was used:

- Linux auditd records from `/var/log/audit/audit.log`.
- SSH authentication records from `/var/log/auth.log`.
- SSH service journal records.
- Audit events associated with the `edr_ssh_keys` key.

Splunk received the relevant audit and authentication events in index `main`.

### 6.2 Audit-based detection SPL

The following search identifies successful audit operations associated with the SSH authorized-keys monitoring rule:

```spl
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="linux:audit"
key="edr_ssh_keys"
type="SYSCALL"
success="yes"
| eval actor_uid=coalesce(uid,euid)
| eval operation=case(
    syscall="53","Permission change",
    syscall="56","File open/create",
    syscall="257","File openat/create",
    syscall="263","File unlink",
    true(),"Other"
)
| stats
    count AS audit_events
    values(operation) AS operations
    values(comm) AS processes
    values(exe) AS executables
    values(actor_uid) AS actor_uids
    values(auid) AS login_uids
    values(host) AS hosts
    min(_time) AS first_seen
    max(_time) AS last_seen
    BY key
| convert ctime(first_seen) ctime(last_seen)
```

The installation activity produced three successful audit SYSCALL events:

- Permission change.
- Authorized-keys file open/create through `bash`.
- Permission change.

The associated audit PATH records identified the actual file path.

### 6.3 Authentication detection SPL

The following search identifies successful and failed public-key authentication events for the affected account:

```spl
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="auth-3"
("Accepted publickey" OR "Failed publickey")
| rex field=_raw "(?<auth_outcome>Accepted|Failed) publickey"
| rex field=_raw "publickey for (?<target_user>\S+)"
| rex field=_raw "from (?<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count AS authentication_attempts
    BY auth_outcome target_user source_ip
```

The successful authentication was confirmed for:

- User: `soc_test`
- Source: `192.168.64.6`
- Key type: ED25519
- Fingerprint: `SHA256:ziQyMjpwmIA+p9Xr+QYY9QtDfojruy6L7jfYo8AzCao`

**Detection limitation:** The server journal recorded the post-remediation connection closing during pre-authentication, and the Kali client transcript explicitly showed the key being offered and rejected. An explicit `Failed publickey` message was not observed in the supplied `auth.log` output. Therefore, the post-remediation rejection should not be represented as an independently ingested failed-public-key event in Splunk.

## 7. Splunk Alert Configuration and Validation

**Alert name:** `Linux - SSH Authorized Keys Abuse Detection`

| Setting | Configuration |
|---|---|
| Alert type | Scheduled |
| Schedule | Every 5 minutes |
| Search time range | Earliest `-5m`, latest `now` |
| Trigger condition | Result count greater than 0 |
| Trigger mode | Once |
| Throttling | 10 minutes |
| Throttle grouping | Host |

**Validation result:** The alert was created and the user confirmed that it triggered successfully.

This confirms the alert trigger validation requirement for this attack.

## 8. Velociraptor Threat Hunting

Velociraptor was used to investigate the target account and the SSH authorized-keys artifact.

### Account enumeration

The `Linux.Sys.Users` artifact returned 52 user records.

The relevant account was:

- Username: `soc_test`
- UID: `1003`
- Home directory: `/home/soc_test`
- Shell: `/bin/bash`

### Authorized-keys investigation

The authorized-keys collection identified:

- File: `/home/soc_test/.ssh/authorized_keys`
- Key type: `ssh-ed25519`
- Comment: `attack5-authorized-keys-lab`
- Matching ED25519 fingerprint.
- File owner and permissions consistent with the target account.

The endpoint metadata and key fingerprint corroborated the installation observed in auditd.

**Collection limitation:** The Velociraptor findings were reviewed, but a separate raw Velociraptor export was not confirmed in the final nine-file DFIR package.

## 9. DFIR Investigation Findings

The investigation correlated:

1. SSH password authentication records.
2. Auditd file creation and permission-change records.
3. Authorized-keys file metadata.
4. ED25519 key fingerprint.
5. Successful SSH public-key authentication.
6. Kali SSH client debug output.
7. Post-remediation deletion and authentication testing.

### Audit findings

At `12:21:31.242`, auditd recorded the authorized-keys creation operation.

The PATH record identified:

`/home/soc_test/.ssh/authorized_keys`

The operation used `openat` with write, create and append flags.

At `12:21:31.249`, auditd recorded the permission change to `0600`.

At `12:59:06.161`, auditd recorded the removal operation:

- Command: `rm -- /home/soc_test/.ssh/authorized_keys`
- System call: `unlinkat`
- Result: `success=yes`
- Exit code: `0`
- PATH record: `nametype=DELETE`
- Audit key: `edr_ssh_keys`

### Scope and impact

The demonstrated effect was password-independent SSH access to the designated `soc_test` account.

The available evidence does not demonstrate:

- Privilege escalation.
- Access to another user account.
- Unauthorized root shell access.
- Lateral movement to another system.
- Further persistence mechanisms beyond the lab authorized key.

## 10. Evidence Preservation and Integrity

**Evidence directory:**

`/home/victim/attack5_dfir`

The core evidence package contained nine files:

| Evidence file | Purpose |
|---|---|
| `audit.log` | Linux audit records |
| `auth.log` | SSH authentication records |
| `ssh_journal.txt` | SSH service journal |
| `authorized_keys_audit.txt` | Relevant authorized-keys audit events |
| `authorized_keys_state.txt` | Account, file metadata and fingerprint findings |
| `attack5_timeline.txt` | Chronological attack timeline |
| `incident_response_assessment.txt` | Incident response assessment |
| `KaliRes.txt` | Original Kali SSH execution transcript |
| `attack5_post_remediation_key_test.txt` | Post-remediation SSH test transcript |

The Kali execution transcript had SHA-256:

`c1f23182fd673287ae04655c5ed9cda68a8f67e7d3cdbe6534f4faee01e074dc`

The SHA-256 manifest was updated after adding the post-remediation transcript.

**Integrity validation:** The user ran:

```bash
sudo sha256sum -c SHA256SUMS
```

All nine listed files returned `OK`.

The manifest therefore passed the reported integrity check. Individual digest values for the other eight files should be taken directly from the preserved `SHA256SUMS` file rather than reconstructed in this report.

## 11. Incident Response

The incident was identified as a controlled SSH authorized-key persistence simulation.

Response actions:

1. Confirmed the affected account and public-key fingerprint.
2. Preserved audit, authentication, journal and execution evidence.
3. Preserved the authorized-keys state and audit records.
4. Removed only the lab-generated authorized key.
5. Retained the `.ssh` directory and existing `known_hosts` files.
6. Verified the authorized-keys file was absent.

No broad account deletion, SSH service shutdown or unrelated key removal was necessary.

## 12. Remediation and Security Hardening

The root cause simulated in this exercise was the ability to add an SSH public key to an account's authorized-keys file.

The lab-generated key was removed using:

```bash
sudo rm -- /home/soc_test/.ssh/authorized_keys
```

The removal was restricted to the lab-generated file.

The `.ssh` directory remained present with mode `0700` and owner `soc_test`.

The existing `known_hosts` and `known_hosts.old` files were preserved.

Recommended preventive controls:

- Restrict write access to users' SSH directories and authorized-keys files.
- Monitor changes to authorized-keys files using auditd.
- Alert on unexpected public-key additions.
- Review SSH public keys periodically.
- Remove stale or unauthorized public keys.
- Restrict SSH access through network controls.
- Correlate public-key authentication with file modification events.
- Investigate unexpected changes to privileged accounts' SSH keys.

## 13. Post-Remediation Validation

### 13.1 File removal

The target confirmed:

`PASS: Lab authorized_keys file removed`

Auditd corroborated deletion at `12:59:06.161 IST` with a successful `unlinkat` operation and `nametype=DELETE`.

### 13.2 Old key rejection

The same ED25519 key was tested again from Kali with:

- Public-key authentication preferred.
- Password authentication disabled.
- Keyboard-interactive authentication disabled.
- Batch mode enabled.

The Kali transcript showed:

- The SSH connection was established.
- The lab public key was offered.
- The server did not accept the key.
- SSH reported `Permission denied (publickey,password)`.
- Exit code: `255`.

No remote `id` output was produced.

The SSH journal recorded the connection closing during authentication for `soc_test` from Kali at `13:00:15`.

### 13.3 Legitimate SSH functionality

At `13:02:56`, the server recorded successful password authentication for the separate `victim` account from Kali.

This confirms that the SSH service remained available for that account. It does not independently establish post-remediation password authentication for `soc_test`.

**Post-remediation result:** The lab key was removed and the same key could no longer authenticate to the designated test account.

## 14. Splunk SOC Dashboard

The existing consolidated dashboard was:

`Linux SOC - Attack Detection & Response`

Four Attack 5 panels were added:

1. **SSH Authorized Keys — File Changes Over Time**  
   Column chart displaying authorized-keys file activity.

2. **SSH Authorized Keys — File and Account Attribution**  
   Statistics table showing processes, actor UIDs, login UIDs and audit operations.

3. **SSH Public-Key Authentication Outcomes**  
   Column chart showing accepted and failed public-key authentication events where available.

4. **SSH Authorized Keys — Key Fingerprint and Access Details**  
   Statistics table correlating successful public-key authentication with authorized-keys audit activity.

The fourth panel was refined to exclude unrelated historical `sudo` events that matched broad raw-text searches.

## 15. Final Assessment

| Requirement | Result |
|---|---|
| Attack understood and MITRE mapped | Complete |
| Environment prepared | Complete |
| Controlled attack executed | Complete |
| Attack effects verified | Complete |
| Splunk monitoring validated | Complete |
| Detection search developed and validated | Complete |
| Splunk alert created and triggered | Complete |
| Velociraptor hunting performed | Complete |
| DFIR investigation performed | Complete |
| Evidence preserved and hashes verified | Complete |
| Incident response documented | Complete |
| Lab key removed and remediation applied | Complete |
| Post-remediation validation performed | Complete |
| Four dashboard panels added | Complete |
| Final report prepared | Complete |
| GitHub repository publication | Pending verification |

### Conclusion

Attack 5 successfully demonstrated SSH authorized-key persistence against a controlled Ubuntu test account.

The activity was detected through Linux auditd and SSH authentication telemetry, monitored in Splunk, investigated using Velociraptor and correlated through a DFIR timeline.

The lab-generated public key was removed after evidence preservation. The deletion was confirmed by auditd, and a subsequent key-only SSH test demonstrated that the same key was rejected.

The Splunk alert was confirmed triggered, all four dashboard panels were added, and the nine-file evidence manifest passed SHA-256 verification.

**Attack 5 technical lifecycle: COMPLETE — Stages 1–14 validated and Stage 15 report prepared.**

**Outstanding publication task:** Add this report, relevant screenshots, detection documentation and any available supplementary exports to the project GitHub repository, then verify the commit and repository contents.

---

**Evidence location:** `/home/victim/attack5_dfir`  
**Primary timeline:** `attack5_timeline.txt`  
**Integrity manifest:** `SHA256SUMS`  
**Alert:** `Linux - SSH Authorized Keys Abuse Detection`  
**Dashboard:** `Linux SOC - Attack Detection & Response`