# Attack 4 — Linux Cron Job Persistence
## Security Monitoring, Detection, Threat Hunting and DFIR Report

**Project:** Linux Attacks  
**Attack:** Linux Cron Job Persistence  
**MITRE ATT&CK:** T1053.003 — Scheduled Task/Job: Cron  
**Target:** Ubuntu — `amit-QEMU-Virtual-Machine`  
**Target IP:** `192.168.64.5`  
**Attacker environment:** Kali Linux — `192.168.64.6`  
**Test account:** `soc_test` (UID 1003)  
**SIEM:** Splunk Enterprise  
**Endpoint investigation:** Velociraptor  
**Incident date:** 28 November 2026  
**Classification:** Controlled user-level persistence simulation

---

## 1. Executive Summary

A controlled cron persistence simulation was performed on the Ubuntu target using the unprivileged account `soc_test`.

A per-user cron entry was installed to execute `/usr/bin/logger` every minute and write a distinctive marker:

`SOC_ATTACK4_CRON_EXECUTED user=soc_test`

The activity was identified through Linux auditd, cron journal records, syslog, Splunk, and Velociraptor.

The cron entry was subsequently removed. Auditd recorded the successful deletion, and post-remediation validation confirmed that the user crontab no longer existed and that no marker executions occurred after removal.

The simulation demonstrated the monitoring and investigation of user-level cron persistence without deploying a malicious payload or obtaining elevated privileges.

## 2. Attack Objective and Methodology

The objective was to simulate a persistence mechanism using a Linux per-user cron job and evaluate the SOC detection and DFIR workflow.

The controlled cron entry was:

`* * * * * /usr/bin/logger -t SOC_ATTACK4_CRON "SOC_ATTACK4_CRON_EXECUTED user=soc_test"`

The job was installed under `soc_test`, not as a system-wide root cron job.

The simulation used a benign logger command. No reverse shell, destructive command, or privileged scheduled task was deployed.

## 3. Environment and Preparation

- Kali Linux attacker: `192.168.64.6`
- Ubuntu target: `192.168.64.5`
- Target account: `soc_test`, UID 1003
- Cron service: active and enabled
- Linux auditd: active
- Splunk Universal Forwarder: active
- Velociraptor client: active
- Splunk receiving endpoint: `192.168.64.1:9997`
- Splunk index: `main`

Persistent audit rules monitored cron configuration locations, including `/etc/crontab`, `/etc/cron.d/`, periodic cron directories, and `/var/spool/cron/crontabs/`.

## 4. Attack Execution and Verification

The cron entry was installed at approximately:

**2026-11-28 02:03:47 IST**

Auditd recorded successful crontab operations:

- `openat` — temporary crontab file creation
- `fchmod` — crontab permissions set
- `renameat` — installation of the user's crontab

The resulting crontab file was:

`/var/spool/cron/crontabs/soc_test`

Its recorded owner was UID 1003 (`soc_test`), with mode `0600`.

Cron journal and syslog records confirmed scheduled executions. Splunk independently returned cron command invocation and logger marker events.

## 5. Splunk Detection Engineering

**Index:** `main`  
**Audit sourcetype:** `linux:audit`  
**Syslog sourcetype:** `syslog`  
**Audit key:** `edr_cron`

### 5.1 Crontab modification detection SPL

```spl
index=main host="amit-QEMU-Virtual-Machine"
sourcetype="linux:audit"
key="edr_cron"
type="SYSCALL"
comm="crontab"
success="yes"
| eval actor_uid=coalesce(uid,euid)
| eval original_login_uid=auid
| stats
    count AS syscall_events
    values(syscall) AS syscalls
    values(exe) AS executables
    values(actor_uid) AS actor_uids
    values(original_login_uid) AS login_uids
    values(host) AS hosts
    min(_time) AS first_seen
    max(_time) AS last_seen
    BY comm key
| convert ctime(first_seen) ctime(last_seen)
```

The search identified three successful installation-related syscall records. The effective account was `soc_test` (UID 1003), while the original login audit identity was `victim` (UID 1000).

### 5.2 Splunk alert

**Alert name:** `Linux - Cron Job Persistence Detection`

Configured conditions:
- Scheduled execution every five minutes
- Search window: previous five minutes
- Trigger when result count is greater than zero
- Trigger once
- Throttle: ten minutes
- Grouping by host and UID where configured

The alert was created. Independent alert-trigger evidence should be retained with the final report.

### 5.3 Execution monitoring

The Splunk search for `SOC_ATTACK4_CRON` returned cron invocation and logger output events for the target host. These events corroborated scheduled execution.

## 6. Velociraptor Threat Hunting

**Artifact:** `Linux.Sys.Crontab`

The artifact identified the per-user crontab at:

`/var/spool/cron/crontabs/soc_test`

The expected wildcard schedule and logger marker were present.

**Parser limitation:** The exported CSV contained inconsistent `User` and `Command` column placement. The per-user crontab syntax does not include a username field. Attribution was therefore established using the file path, ownership, and auditd records rather than relying on the parser's inconsistent columns.

## 7. DFIR Findings

The investigation correlated:

- Auditd records for crontab creation, permission setting, installation, and deletion
- Cron journal records for scheduled execution
- Syslog marker events
- Splunk events from audit and syslog sources
- Velociraptor crontab artifact results
- Crontab file metadata and account information

The investigation established user-level persistence under `soc_test`.

No privilege escalation or malicious payload execution was established by the evidence reviewed for this simulation.

Some journal extraction was incomplete, and one syslog extraction attempt returned a binary-file matching message. These limitations were documented; other independent sources corroborated the activity.

## 8. Attack Timeline

All times are India Standard Time (IST), 28 November 2026.

| Time | Event |
|---|---|
| 02:02:53 | Baseline recorded; no existing `soc_test` crontab |
| 02:03:47.609 | Temporary crontab file opened/created |
| 02:03:47.615 | Crontab permissions set and file installed |
| 02:04 onward | Scheduled logger executions observed |
| 02:27:01 | Cron marker execution observed |
| 02:28:01 | Cron marker execution observed |
| 02:28:52.710 | Crontab removal recorded by auditd |
| 02:29:33 | Post-remediation check confirmed no user crontab |
| After removal | Subsequent check found no marker execution |

## 9. Evidence Preservation and Integrity

**Evidence directory:**

`/home/victim/cron_persistence_evidence`

The following files were preserved. All nine entries passed `sha256sum -c SHA256SUMS`.

| Evidence file | SHA-256 |
|---|---|
| `audit.log` | `de4e0512d2ee07a56820d7cb036f347f9b83e9aa9df29fe2a0b20326ad11363f` |
| `cron_journal.txt` | `e036c3761caec72fd1c9b1812473d399bcbd5dc050c0b4cf92e427ee47dd7da0` |
| `cron_service_status.txt` | `50436e312283e495a83df71b9fb756e76f0f870131749bcb9c2ada86597ff4d9` |
| `crontab_file_metadata.txt` | `99aa8e9ddf6db81995da3c3bde344914c2ca15aa5127845dd30f3efeeb8c4cc6` |
| `edr.rules` | `352ee42869ce36b3b306ef34d7c52b0b0eb59d157f4b634ee2dcdb1a0c112692` |
| `soc_test_account.txt` | `4e307f775c0b9b929eb15f5811b55f7a3e91f75a9cdb4055310fc7ac28d9503c` |
| `soc_test_crontab.original` | `bf2c48614b3d0f2fe589d805c3b5c2bcd38339c25c866bb1598d6174b1985410` |
| `soc_test_crontab.txt` | `7ef256c1cfbb159733b18cab5b57f2a1c78f823c92854ef84d28d3c5d7a616cf` |
| `syslog` | `dcb77effab15cee51a7641587ee80948a8c68b396e1a803ef8d8f17f0049bc0d` |

**Integrity verification:** Nine of nine evidence files passed SHA-256 verification. The manifest is preserved as `SHA256SUMS`.

The Velociraptor CSV export should also be retained and hashed if it is not already preserved separately.

## 10. Incident Response

The activity was classified as a controlled persistence simulation.

The observed scheduled command was benign and ran under an unprivileged account. The investigation did not establish privilege escalation or a broader compromise.

The evidence was preserved before removing the simulated persistence mechanism.

## 11. Remediation and Security Hardening

The simulated cron entry was removed using:

`sudo crontab -r -u soc_test`

The removal was verified by:

`sudo crontab -u soc_test -l`

Output:

`no crontab for soc_test`

Auditd recorded the removal with:

- Operation: `unlinkat`
- Result: `success=yes`
- Exit status: `0`
- Audit key: `edr_cron`
- Time: `02:28:52.710`

Legitimate system-wide cron jobs and audit rules were not removed.

## 12. Post-Remediation Validation

Validation established:

- The `soc_test` crontab was absent.
- No `SOC_ATTACK4_CRON` execution was found after removal in the subsequent journal check.
- The cron service remained active.
- The cron service remained enabled.
- Auditd recorded the successful crontab deletion.

**Result:** Post-remediation validation passed.

## 13. Splunk SOC Dashboard

Four panels were added to:

`Linux SOC - Attack Detection & Response`

1. Cron Persistence — Changes Over Time
2. Cron Persistence — Modified Crontab Operations
3. Cron Persistence — User and Process Attribution
4. Cron Persistence — Scheduled Job Execution

All four panels were confirmed saved by the operator.

Screenshots of the panels should be included in the project documentation or evidence folder.

## 14. Limitations and Outstanding Validation

- Velociraptor CSV parser column placement was inconsistent; attribution was corroborated through auditd and file metadata.
- Some journal extraction was incomplete.
- The alert configuration was created, but independent alert-trigger evidence should be attached before claiming full trigger validation.
- GitHub repository publication and commit status remain to be verified.

## 15. Conclusion

The controlled Linux cron persistence simulation was successfully executed, detected, investigated, documented, and remediated.

Auditd, cron journal, syslog, Splunk, and Velociraptor provided complementary evidence. The simulated persistence mechanism was removed, and post-remediation validation confirmed that the marker no longer executed.

The Attack 4 technical lifecycle has completed its operational stages. Final report completion, evidence packaging, alert validation evidence, screenshots, and repository publication remain part of the final documentation workflow.
