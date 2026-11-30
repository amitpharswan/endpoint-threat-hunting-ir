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
