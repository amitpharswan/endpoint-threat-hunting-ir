# SSH Authorized Keys Abuse

SSH authorized-keys abuse occurs when an additional public key is added to a user's `authorized_keys` file. If the SSH server accepts that key, its corresponding private-key holder can authenticate as the account without entering the account password.

## 1. MITRE ATT&CK mapping

| Technique | ID | Observed relevance |
|:---|:---|:---|
| Account Manipulation: SSH Authorized Keys | T1098.004 | A public key was added to the target account's `authorized_keys` file to enable password-independent SSH access. |

**Potential impact:** An unauthorized key can provide continued SSH access to the affected account, including after its password is changed. Further access depends on the privileges and permissions of that account.

---

## 2. Summary

A controlled SSH authorized-keys abuse simulation was conducted against an Ubuntu Linux endpoint from Kali Linux.

An ED25519 key pair was generated on Kali, and its public key was added to the `authorized_keys` file for the Ubuntu test account `soc_test`. The SSH server accepted the key, confirming that the key holder could authenticate to the account without using its password.

The activity was investigated using Linux auditd, SSH authentication logs, Splunk Enterprise and Velociraptor. Audit records documented creation and permission changes to the authorized-keys file, while SSH logs confirmed successful public-key authentication. Velociraptor findings corroborated the affected account and key artifact.

After evidence collection, the lab-generated key was removed. A subsequent key-only SSH test from Kali showed that the same key was rejected. Auditd recorded successful deletion of the authorized-keys file.

The Splunk detection alert was confirmed to have triggered, and four attack-specific panels were added to the consolidated Linux SOC dashboard. The nine-file evidence package passed its recorded SHA-256 manifest check.

**Outcome:** The simulation demonstrated SSH authorized-key persistence and successful password-independent access to `soc_test`. The lab key was removed, and the same key could no longer authenticate.

## 3. Environment and Telemetry

### 3.1 Laboratory environment

| Component | Details |
|:---|:---|
| Attacker | Kali Linux ARM64 |
| Attacker IP | `192.168.64.6` |
| Target | Ubuntu Linux ARM64 |
| Target hostname | `amit-QEMU-Virtual-Machine` |
| Target IP | `192.168.64.5` |
| Affected account | `soc_test` |
| Account UID | `1003` |
| SIEM | Splunk Enterprise |
| Splunk index | `main` |
| Audit sourcetype | `linux:audit` |
| Authentication sourcetype | `auth-3` |
| Endpoint investigation | Velociraptor |
| System auditing | Linux auditd |
| Authentication log | `/var/log/auth.log` |

The activity was restricted to the designated test account and controlled virtual machines.

### 3.2 Telemetry sources

| Source | Investigation use |
|:---|:---|
| `/var/log/audit/audit.log` | Authorized-keys file creation, permission changes and deletion |
| `/var/log/auth.log` | SSH password and public-key authentication |
| SSH service journal | SSH connection and authentication activity |
| Splunk | Centralized event searches, detection and alert validation |
| Velociraptor | Account and authorized-keys artifact investigation |

The audit rule key used in the investigation was `edr_ssh_keys`.

## 4. Attack Preparation

*The file examined in this simulation was: `/home/soc_test/.ssh/authorized_keys`*
1. Generate a dedicated ED25519 key pair on Kali.
2. Add the public key to the target account's `authorized_keys` file.
3. Set the SSH directory and file permissions.
4. Authenticate to the target using the corresponding private key.
5. Detect and investigate the file and authentication activity.
6. Remove the lab-generated key and test whether it is still accepted.


| Item | Recorded value |
|:---|:---|
| Key generation time | `12:19:49 IST` |
| Private key | `/home/kali/.ssh/attack5_soc_test_ed25519` |
| Public key | `/home/kali/.ssh/attack5_soc_test_ed25519.pub` |
| Key comment | `attack5-authorized-keys-lab` |
| Key fingerprint | `SHA256:ziQyMjpwmIA+p9Xr+QYY9QtDfojruy6L7jfYo8AzCao` |

The public key was installed in the target account's authorized-keys file. The resulting file properties were:

| Property | Observed value |
|:---|:---|
| Path | `/home/soc_test/.ssh/authorized_keys` |
| Size | 109 bytes |
| Inode | `1048330` |
| Owner | `soc_test` (UID `1003`) |
| Group | `soc_test` |
| File permissions | `0600` |
| `.ssh` directory permissions | `0700` |
| Home directory permissions | `0750` |

The fingerprint calculated on Ubuntu matched the fingerprint generated on Kali. This confirmed that the public key installed on the target corresponded to the generated key pair.

## 5. Attack Execution and Verification

The SSH service accepted public-key authentication from Kali (`192.168.64.6`) for the Ubuntu account `soc_test`.

The successful authentication record contained the expected source IP, account, ED25519 key type and key fingerprint.

**Execution result:** Successful SSH authentication using the lab-generated ED25519 key. This demonstrated password-independent access to the designated test account.

## 6. Attack Timeline

All timestamps are in IST (UTC+05:30).

| Timestamp | Event |
|:---|:---|
| 12:19:49 | ED25519 lab key pair generated on Kali |
| 12:20:42.228 | First password authentication accepted for `soc_test` |
| 12:21:30.976 | Second password authentication accepted |
| 12:21:31.241 | `.ssh` directory permissions changed to `0700` |
| 12:21:31.242 | `authorized_keys` created through `openat` |
| 12:21:31.249 | `authorized_keys` permissions changed to `0600` |
| 12:22:50.919 | SSH accepted public-key authentication for `soc_test` |
| 12:22:51 | SSH test session closed |
| 12:59:06.161 | Lab `authorized_keys` file deleted |
| 13:00:15 | Post-remediation SSH connection closed during pre-authentication |
| 13:02:56 | Password authentication succeeded for the separate `victim` account |

The successful public-key authentication was recorded in `/var/log/auth.log`, including the expected source IP, account, key type and fingerprint.

## 7. Splunk Monitoring and Detection Engineering

### 7.1 Audit-based detection

The following SPL search identifies successful audit operations associated with the `edr_ssh_keys` audit rule:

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

The installation activity produced three successful audit `SYSCALL` events:

- Permission change.
- Authorized-keys file open/create through `bash`.
- Permission change.

The associated audit `PATH` records identified the affected file.

### 7.2 Public-key authentication search

The following search identifies accepted and failed public-key authentication messages present in the authentication telemetry:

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

| Field | Observed value |
|:---|:---|
| User | `soc_test` |
| Source IP | `192.168.64.6` |
| Key type | ED25519 |
| Fingerprint | `SHA256:ziQyMjpwmIA+p9Xr+QYY9QtDfojruy6L7jfYo8AzCao` |

**Detection limitation:** The post-remediation SSH journal recorded the connection closing during pre-authentication, and the Kali client transcript showed that the key was offered but not accepted. An explicit `Failed publickey` message was not present in the supplied `auth.log` output. Therefore, the key rejection should not be described as a failed-public-key event independently confirmed in Splunk.

### 7.3 Detection scope

The investigation correlated authorized-keys file activity with SSH public-key authentication. This helped distinguish the file modification from the subsequent use of the key.

## 8. Splunk Alert Configuration and Validation

| Setting | Configured value |
|:---|:---|
| Alert name | `Linux - SSH Authorized Keys Abuse Detection` |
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

**Validation result:** The alert was created and its trigger was confirmed during the exercise.

## 9. Velociraptor Investigation

Velociraptor was used to examine the target account and the SSH authorized-keys artifact.

### 9.1 Account enumeration

The `Linux.Sys.Users` artifact returned 52 user records. The relevant account was:

| Field | Finding |
|:---|:---|
| Username | `soc_test` |
| UID | `1003` |
| Home directory | `/home/soc_test` |
| Shell | `/bin/bash` |

### 9.2 Authorized-keys findings

The authorized-keys collection identified:

- File: `/home/soc_test/.ssh/authorized_keys`
- Key type: `ssh-ed25519`
- Comment: `attack5-authorized-keys-lab`
- Fingerprint: matched the generated ED25519 key.
- Ownership and permissions: consistent with the target account.

These findings corroborated the authorized-keys installation recorded by auditd.

**Collection limitation:** The Velociraptor findings were reviewed, but a separate raw Velociraptor export was not confirmed in the final nine-file DFIR package.

## 10. DFIR Findings and Impact Assessment

### 10.1 Evidence correlation

The investigation correlated:

1. SSH password authentication records.
2. Auditd file creation and permission-change records.
3. Authorized-keys file metadata.
4. ED25519 key fingerprint.
5. Successful SSH public-key authentication.
6. Kali SSH client debug output.
7. Post-remediation deletion and authentication testing.

### 10.2 Audit findings

At `12:21:31.242 IST`, auditd recorded the authorized-keys creation operation.

The PATH record identified:

`/home/soc_test/.ssh/authorized_keys`

The operation used `openat` with write, create and append flags.

At `12:21:31.249 IST`, auditd recorded the permission change to `0600`.

At `12:59:06.161 IST`, auditd recorded the file removal:

| Field | Recorded value |
|:---|:---|
| Command | `rm -- /home/soc_test/.ssh/authorized_keys` |
| System call | `unlinkat` |
| Result | `success=yes` |
| Exit code | `0` |
| PATH record | `nametype=DELETE` |
| Audit key | `edr_ssh_keys` |

### 10.3 Scope and impact

The demonstrated impact was password-independent SSH access to the designated `soc_test` account.

The available evidence did not demonstrate:

- Privilege escalation.
- Access to another user account through the lab key.
- Unauthorized root shell access.
- Lateral movement to another system.
- Persistence mechanisms beyond the lab-generated authorized key.

These findings are limited to the evidence collected and activity examined during the exercise.

## 11. Evidence Preservation and Integrity Verification

**Evidence directory:** `/home/victim/attack5_dfir`

The core evidence package contained nine files:

| Evidence file | Purpose |
|:---|:---|
| `audit.log` | Linux audit records |
| `auth.log` | SSH authentication records |
| `ssh_journal.txt` | SSH service journal |
| `authorized_keys_audit.txt` | Relevant authorized-keys audit events |
| `authorized_keys_state.txt` | Account, file metadata and fingerprint findings |
| `attack5_timeline.txt` | Chronological attack timeline |
| `incident_response_assessment.txt` | Incident response assessment |
| `KaliRes.txt` | Original Kali SSH execution transcript |
| `attack5_post_remediation_key_test.txt` | Post-remediation SSH test transcript |

The Kali execution transcript had the following SHA-256 hash:

`c1f23182fd673287ae04655c5ed9cda68a8f67e7d3cdbe6534f4faee01e074dc`

The SHA-256 manifest was updated after the post-remediation transcript was added.

Integrity was checked using:

```bash
sudo sha256sum -c SHA256SUMS
```

All nine listed files returned `OK`.

The manifest therefore passed the recorded integrity check. Individual hashes for the other eight files are retained in `SHA256SUMS` and are not reconstructed in this report.

## 12. Incident Response

The activity was identified as a controlled SSH authorized-key persistence simulation. Response actions focused on confirming the affected account and key, preserving evidence, removing the lab-generated key and validating the result.

Actions taken:

1. Confirmed the affected account and public-key fingerprint.
2. Preserved audit, authentication, journal and execution evidence.
3. Preserved the authorized-keys state and related audit records.
4. Removed only the lab-generated authorized key.
5. Retained the `.ssh` directory and existing `known_hosts` files.
6. Verified that the authorized-keys file was absent.

The response did not require broad account deletion, SSH service shutdown or removal of unrelated keys.

## 13. Remediation and Security Hardening

### 13.1 Applied remediation

The simulated persistence mechanism was removed by deleting the lab-generated authorized-keys file:

```bash
sudo rm -- /home/soc_test/.ssh/authorized_keys
```

The removal was limited to `/home/soc_test/.ssh/authorized_keys`.

The `.ssh` directory remained present with mode `0700` and owner `soc_test`. The existing `known_hosts` and `known_hosts.old` files were retained.

### 13.2 Recommended preventive controls

- Restrict write access to users' SSH directories and authorized-keys files.
- Monitor authorized-keys file changes with auditd.
- Alert on unexpected public-key additions.
- Review SSH public keys periodically.
- Remove stale or unauthorized public keys.
- Restrict SSH access through network controls.
- Correlate public-key authentication with authorized-keys file modifications.
- Investigate unexpected SSH key changes on privileged accounts.

These are preventive recommendations; they are not additional controls claimed as implemented in this exercise.

## 14. Post-Remediation Validation

### 14.1 Authorized-keys file removal

The target confirmed:

`PASS: Lab authorized_keys file removed`

Auditd corroborated the deletion at `12:59:06.161 IST` with a successful `unlinkat` operation and `nametype=DELETE`.

### 14.2 Re-test using the original key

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

### 14.3 SSH service availability

At `13:02:56`, the server recorded successful password authentication for the separate `victim` account from Kali.

This confirms that SSH remained available for that account. It does not independently establish post-remediation password authentication for `soc_test`.

### 14.4 Validation result

**The lab-generated key was removed, and the same key could no longer authenticate to the designated test account.** Auditd confirmed the deletion, while the Kali client transcript showed that the server rejected the key.

## 15. Splunk Dashboard 

**Dashboard name:** `Linux SOC - Attack Detection & Response`

| Dashboard panel | Purpose |
|:---|:---|
| SSH Authorized Keys — File Changes Over Time | Column chart showing authorized-keys file activity |
| SSH Authorized Keys — File and Account Attribution | Statistics table showing processes, actor UIDs, login UIDs and audit operations |
| SSH Public-Key Authentication Outcomes | Column chart showing accepted and failed public-key authentication events where available |
| SSH Authorized Keys — Key Fingerprint and Access Details | Statistics table correlating successful public-key authentication with authorized-keys audit activity |

The fourth panel was refined to exclude unrelated historical `sudo` events that matched broad raw-text searches.

