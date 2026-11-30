# Endpoint Threat Hunting & Incident Response Lab
A multi-endpoint SOC lab demonstrating centralized security monitoring, detection engineering, threat hunting, digital forensics and incident response across Windows and Linux environments.

The lab integrates **Splunk** for security telemetry collection, analysis and detection and **Velociraptor** for endpoint investigation and forensic evidence collection.

Controlled adversary techniques are simulated from Kali Linux against Windows 11 and Ubuntu Linux endpoints. 

The resulting telemetry supports detection development, threat hunting and investigation through an end-to-end SOC workflow covering evidence preservation, response, recovery and incident reporting.


## Architecture 
The architecture integrates Splunk and Velociraptor to provide complementary security monitoring and endpoint investigation capabilities across Windows and Ubuntu systems.

The Lab consists of four machines:

**MacBook Air (macOS):** Central security server.

**Windows 11 (ARM64):** Monitored Windows endpoint.

**Ubuntu Linux (ARM64):** Monitored Linux endpoint.

**Kali Linux (ARM64):** Controlled adversary simulation machine.

```
                                                
                      ┌───────────────────────────────────────────┐
                      │                                           │
                      │            MacBook Air(macOS)             │
                      │                                           │
                      └─────────────────────┬─────────────────────┘
                                            │
            ┌───────────────────────────────┼────────────────────────────────┐
            │                               │                                │
            ▼                               ▼                                ▼
┌───────────────────────┐       ┌───────────────────────┐       ┌───────────────────────┐
│                       │       │                       │       │                       │
│   Kali Linux VM       │       │  Windows 11 VM        │       │  Ubuntu Linux VM      │
│   (ARM64)             │       │  (ARM64)              │       │  (ARM64)              │
│                       │       │                       │       │                       │
│  • Attacker Machine   │       │ • Splunk UF           │       │ • Splunk UF           │
│                       │       │ • Sysmon              │       │ • Linux auditd        │
│                       │       │ • Velociraptor Client │       │ • Velociraptor Client │
│                       │       │                       │       │                       │
│                       │       │                       │       │                       │
│                       │       │                       │       │                       │
└───────────────────────┘       └───────────────────────┘       └───────────────────────┘
                  
```

## System Components

#### 1. Macbook Air - Central Security Host
- **Splunk** : Receives and indexes endpoint telemetry; supports SPL-based security analysis, detection, and alerting.

- **Velociraptor Server** : Manages endpoint clients and coordinates artifact collection and endpoint investigations. 

#### 2. Windows 11 — Monitored Endpoint
- **Sysmon** : Captures configured process, network, file, and registry activity.

- **Windows Security Auditing** : Records configured security events, authentication activity, and process creation.

- **PowerShell Logging** : Captures configured PowerShell script and command activity.

- **Splunk Universal Forwarder** : Collects and forwards configured Windows event logs to Splunk Enterprise.

- **Velociraptor Client** : Enables remote endpoint investigation and forensic artifact collection.

#### 3. Ubuntu Linux — Monitored Endpoint

- **Linux auditd** : Records configured security-relevant system activity and audit events. 

- **Linux System Logs** : Provide system, authentication, and operational event information. 

- **Splunk Universal Forwarder** : Collects and forwards configured Linux logs to Splunk Enterprise. 

- **Velociraptor Client** : Enables endpoint investigation and artifact collection. 

  
## Operations Workflow
- Kali initiates controlled attack simulations against Windows and Ubuntu.
- Windows and Ubuntu forward configured telemetry to Splunk on the Mac.
- The Mac's Velociraptor Server communicates with the Velociraptor Clients on both endpoints.
```
                  ┌──────────────────────────────────────┐
                  │                 KALI                 │
                  │          (Controlled Attack)         |
                  │                                      │
                  └──────────────────┬───────────────────┘
                                     │                                      
                                     ▼                                           
                  ┌──────────────────────────────────────┐
                  │                                      │
                  │           ENDPOINT ACTIVITY          |
                  │                                      │
                  └──────────────────┬───────────────────┘
                                     │
               ┌─────────────────────┴─────────────────────┐
               │                                           │
               ▼                                           ▼
┌──────────────────────────────┐          ┌──────────────────────────────┐
│  WINDOWS ENDPOINT            │          │  UBUNTU ENDPOINT             │
│  • Sysmon                    │          │  • Linux auditd              │
│  • Windows Event Logs        │          │  • Linux System Logs         │
│  • Security Auditing         │          │  • Authentication Logs       │
│  • PowerShell Logging        │          │  • Audit Events              │
│                              │          │                              │
└──────────────┬───────────────┘          └───────────────┬──────────────┘
               │                                          |
               ▼                                          ▼
┌──────────────────────────────┐          ┌──────────────────────────────┐
│                              │          │                              │
│  SPLUNK UNIVERSAL FORWARDER  │          │  SPLUNK UNIVERSAL FORWARDER  │
│                              │          │                              │
└──────────────┬───────────────┘          └────────────────┬─────────────┘
               │                                           |
               └─────────────────────┬─────────────────────┘
                                     │
                                     ▼
                  ┌──────────────────────────────────────┐
                  │                                      │
                  │              SPLUNK                  │
                  │                                      │
                  │(Security Analysis & Threat Detection)│
                  │                                      │
                  │                                      │
                  │       • Receive and Index Logs       │
                  │       • SPL Searches                 │
                  │       • Detection and Alerting       │
                  │                                      │
                  └──────────────────┬───────────────────┘
                                     │
                         (Investigation required)
                                     │     
                                     ▼
       ┌───────────────────────────────────────────────────────────┐
       │                                                           │
       │                    VELOCIRAPTOR SERVER                    │
       │                                                           │
       │        (Endpoint Investigation & Digital Forensics)       │
       │                                                           │
       │                                                           │
       └─────────────────────────────┬─────────────────────────────┘
                                     │
                ┌────────────────────┴──────────────────┐
                │                                       │
                ▼                                       ▼
┌──────────────────────────────┐          ┌──────────────────────────────┐
│                              │          │                              │
│     WINDOWS CLIENT           │          │     UBUNTU CLIENT            │
│                              │          │                              │
│     Investigate Endpoint     │          │     Investigate Endpoint     │
│                              │          │                              │
└──────────────┬───────────────┘          └───────────────┬──────────────┘
               │                                          │
               └─────────────────────┬────────────────────┘
                                     │
                                     ▼
                   ┌──────────────────────────────────┐
                   │      Investigation Results       │
                   └─────────────────┬────────────────┘
                                     │
                                     ▼ 
                   ┌──────────────────────────────────┐
                   │     Correlation and Timeline     │
                   └─────────────────┬────────────────┘
                                     │ 
                                     ▼ 
                   ┌──────────────────────────────────┐
                   │       Evidence Preservation      │
                   └─────────────────┬────────────────┘
                                     │
                                     ▼ 
                   ┌──────────────────────────────────┐
                   │      Response and Recovery       │
                   └─────────────────┬────────────────┘
                                     │ 
                                     ▼  
                   ┌──────────────────────────────────┐
                   │         Incident Report          │
                   └──────────────────────────────────┘


```
## Attack Scenarios

The following controlled attack scenarios are performed against Windows and Linux endpoints to validate security telemetry collection, detection capabilities, and endpoint investigation workflows.
| Attack Scenario | Key Telemetry | MITRE ATT&CK |
|:---|:---|:---|
| Encoded PowerShell Execution | PowerShell Event ID 4104; Process Creation Event ID 4688 | [T1059.001 – PowerShell](https://attack.mitre.org/techniques/T1059/001/) |
| System and User Discovery | Windows Security Event ID 4688; Sysmon Event ID 1 | [T1082 – System Information Discovery](https://attack.mitre.org/techniques/T1082/) |
| Scheduled Task Persistence | Windows Security Event ID 4698; Task Scheduler Operational Logs | [T1053.005 – Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) |
| Registry Run Key Persistence | Sysmon Registry Events (12, 13, 14) | [T1547.001 – Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) |
| Controlled C2 Communication | Sysmon Event ID 3 – Network Connection; Event ID 22 – DNS Query | [T1071.001 – Web Protocols](https://attack.mitre.org/techniques/T1071/001/) |
| SSH Authentication Brute-Force Simulation | Authentication Logs (`auth.log`); Failed SSH Login Events | [T1110.001 – Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| Controlled Shell Execution and Callback | auditd Execution Events; Relevant System Logs | [T1059.004 – Unix Shell](https://attack.mitre.org/techniques/T1059/004/) |
| Cron-Based Persistence | Cron Logs; auditd File and Execution Events | [T1053.003 – Cron](https://attack.mitre.org/techniques/T1053/003/) |
| SSH Authorized Keys Modification | auditd File Modification Events; SSH Authentication Logs | [T1098.004 – SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/) |
## Detection Engineering and Monitoring
SPL-based detections are developed and validated against telemetry generated by controlled attack scenarios.
- **Windows:** Process execution, PowerShell activity, and persistence mechanisms.
- **Linux:** Authentication failures, cron modifications, and SSH authorized-key changes.
- **Network:** Suspicious process activity and network connections.
- **Detection Validation:** Testing against simulated malicious and benign activity, false-positive tuning, and documented limitations.
- **Dashboards:** Splunk dashboards for endpoint activity, security events, and detection visibility.
- **Alerting:** Configured alerts for validated scenarios, with documented SPL logic, trigger conditions, and test results.

## Investigation and Incident Response
1. **Attack Understanding** — Analyze the attack technique, execution method, and potential impact.
2. **Environment Preparation** — Identify the attacker, target, prerequisites, and expected telemetry.
3. **Attack Execution** — Perform the controlled simulation from Kali Linux.
4. **Attack Verification** — Confirm the activity and its effects on the target endpoint.
5. **SIEM Investigation** — Examine generated telemetry and identify suspicious activity in Splunk.
6. **Endpoint Investigation** — Use Velociraptor artifacts and VQL to investigate suspicious endpoint activity.
7. **Event Correlation** — Correlate SIEM and endpoint findings to establish an investigation timeline.
8. **Evidence Preservation** — Collect relevant forensic artifacts and preserve their integrity using SHA-256 hashes.
9. **Containment and Response** — Perform appropriate response actions and remove simulated attack artifacts.
10. **Recovery** — Verify endpoint functionality and security monitoring.
11. **Incident Reporting** — Document investigation findings, evidence, and response actions.

## Official References
- [Splunk Documentation](https://docs.splunk.com/Documentation/Splunk/latest)
- [Splunk Help](https://help.splunk.com/)
- [Velociraptor Documentation](https://docs.velociraptor.app/)
- [Velociraptor GitHub](https://github.com/Velocidex/velociraptor)
- [Microsoft Sysmon Documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Linux auditd Manual](https://man7.org/linux/man-pages/man8/auditd.8.html)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [Kali Linux Documentation](https://www.kali.org/docs/)

