# Windows Registry Change Monitoring System

> A Python-based defensive security tool for monitoring Windows Registry changes, detecting suspicious or unauthorized modifications, verifying registry integrity, generating security alerts, and producing structured security reports.

**Project Type:** Cybersecurity / Blue Team / Windows Security  
**Language:** Python  
**Platform:** Windows  
**Monitoring Method:** Polling-based registry monitoring  
**Dependencies:** Python standard library only

---

## Table of Contents

- [Project Overview](#1-project-overview)
- [Project Objectives](#2-project-objectives)
- [Practical Motivation](#3-practical-motivation)
- [Monitored Registry Locations](#4-monitored-registry-locations)
- [Detection Capabilities](#5-detection-capabilities)
- [Risk Scoring](#6-risk-scoring)
- [Registry Baseline](#7-registry-baseline)
- [Registry Integrity Monitoring](#8-registry-integrity-monitoring)
- [SHA-256 Baseline Integrity Verification](#9-sha-256-baseline-integrity-verification)
- [Continuous Monitoring](#10-continuous-monitoring)
- [Logging](#11-logging)
- [Security Alerts](#12-security-alerts)
- [Security Report](#13-security-report)
- [Project Architecture](#14-project-architecture)
- [Project Structure](#15-project-structure)
- [Technologies Used](#16-technologies-used)
- [Installation](#17-installation)
- [Initial Baseline Creation](#18-initial-baseline-creation)
- [Running the Monitor](#19-running-the-monitor)
- [Testing](#20-testing)
- [Security Rule Testing](#21-security-rule-testing)
- [Baseline Integrity Testing](#22-baseline-integrity-testing)
- [Expected Practical Output](#23-expected-practical-output)
- [Blue Team Techniques Demonstrated](#24-blue-team-techniques-demonstrated)
- [Learning Outcomes](#25-learning-outcomes)
- [Limitations](#26-limitations)
- [Future Improvements](#27-future-improvements)
- [Project Alignment With Internship Requirements](#28-project-alignment-with-internship-requirements)
- [Conclusion](#29-conclusion)

---

## 1. Project Overview




The Windows Registry stores critical Windows configuration information, application settings, startup locations, security configurations, and system behavior settings.



Because malware frequently modifies registry locations to establish persistence, alter system behavior, or interfere with security controls, monitoring registry changes can provide an important defensive security capability.



This project implements a polling-based Windows Registry Change Monitoring System that:



\- Monitors sensitive Windows autorun registry locations.

\- Detects added, modified, and deleted registry values.

\- Identifies suspicious executable and script references.

\- Detects suspicious paths such as AppData, Temp, and Downloads.

\- Detects command interpreters such as CMD and PowerShell.

\- Detects security-related registry modifications.

\- Detects Windows shell replacement attempts.

\- Uses trusted application rules to reduce false positives.

\- Maintains a registry baseline for integrity comparison.

\- Protects the baseline using SHA-256 integrity verification.

\- Logs registry changes with timestamps and old/new values.

\- Generates security alerts.

\- Produces a consolidated JSON security report.

\- Continuously monitors the registry at a configurable interval.
---
## # 2. Project Objectives




The main objectives of this project are:



1\. Monitor Windows Registry autorun locations for persistence mechanisms.

2\. Detect suspicious or unauthorized registry modifications.

3\. Identify malware-like registry behavior.

4\. Detect possible security configuration tampering.

5\. Create a registry integrity checker using baseline comparison.

6\. Detect additions, modifications, and deletions.

7\. Provide risk scoring and severity classification.

8\. Generate timestamped security logs and alerts.

9\. Generate structured security reports.

10\. Verify the integrity of the trusted registry baseline using SHA-256.
---
## # 3. Practical Motivation




The Windows Registry is a high-value target for attackers because it can be used for:



\- Malware persistence

\- Unauthorized startup entries

\- Security configuration changes

\- System behavior modification

\- Privilege-related attacks

\- Security tool tampering



A registry monitoring system can help defenders identify suspicious changes that may indicate unauthorized activity.
---
## # 4. Monitored Registry Locations




The system currently monitors the following autorun locations:



\### User-level startup locations



\`\`\`text

`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`



`HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`

### System-level startup locations

`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`



`HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`

These locations are monitored because applications launched from them can execute automatically during user login or system startup.

---

## 5. Detection Capabilities

### 5.1 Autorun Persistence Detection

Registry modifications affecting `Run` and `RunOnce` locations receive an autorun detection indicator.

Example:

`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

Detection reason:

Registry modification affects an automatic startup location.

---

### 5.2 Suspicious Path Detection

The detection engine checks registry values for suspicious path patterns including:

\AppData\\

\Temp\\

\Downloads\\

These locations may be abused by malicious software to execute files from user-writable directories.

---

### 5.3 Suspicious Extension Detection

The system checks registry values for executable and script extensions including:
- `.exe`
- `.scr`
- `.bat`
- `.cmd`
- `.ps1`
- `.vbs`
- `.vbe`
- `.js`
- `.jse`
---

### 5.4 Command Interpreter Detection

The system detects registry values that launch command interpreters such as:
- `cmd.exe`
- `powershell.exe`
- `pwsh.exe`
- `wscript.exe`
- `cscript.exe`
These interpreters can be legitimate but may also be abused by malicious software.

---

### 5.5 Security Configuration Detection

The detection engine checks registry changes for security-related components including:
- `Windows Defender`
- `Windows Defender Firewall`
- `Firewall`
- `UAC`
- `SecurityHealth`
Such modifications may indicate attempts to alter or weaken security controls.

---

### 5.6 Shell Replacement Detection

The system can identify registry changes associated with Windows shell or user initialization locations.

Example:

Winlogon\Shell

This helps identify suspicious modifications that may attempt to replace or alter the normal Windows shell.

---

### 5.7 Trusted Application Handling

The detection engine includes a list of trusted applications to reduce unnecessary alerts for known legitimate startup programs.

Examples include:

OneDrive.exe

lync.exe

msedge.exe

chrome.exe

SecurityHealthSystray.exe

RtkAudUService64.exe

WavesSvc64.exe

Trusted application handling does not mean that the applications are inherently safe. It is used as a configurable rule to reduce false positives in the monitoring environment.

---

## 6. Risk Scoring

Each detection rule contributes a score.

Example scoring:

| **Detection**                 | **Score** |
| ----------------------------- | --------- |
| Autorun Registry Location     | 1         |
| Suspicious Path               | 3         |
| Suspicious Extension          | 1         |
| Command Interpreter           | 3         |
| Security Configuration Change | 3         |
| Shell Replacement             | 3         |

The total risk score determines the severity.

0       = NONE

1-2     = LOW

3-4     = MEDIUM

5+      = HIGH

Example:

Autorun Registry Location       1

Suspicious Path                 3

Suspicious Extension            1

\--------------------------------

Total Risk Score                5



Severity: HIGH

---

## 7. Registry Baseline

The system captures a trusted snapshot of monitored registry values.

The baseline contains:

- Registry key paths
- Registry value names
- Registry data
- Registry value types
- Baseline creation timestamp
- SHA-256 integrity hash

The baseline is stored in:

data/baseline.json

---

## 8. Registry Integrity Monitoring

The system compares registry states to identify:

### Added values

A value exists in the current registry state but not in the previous state.

### Modified values

A registry value exists in both states but its data or type has changed.

### Deleted values

A value existed in the previous state but is no longer present.

Example:

ADDED

`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

or:

MODIFIED

`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

or:

DELETED

`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

---

## 9. SHA-256 Baseline Integrity Verification

The trusted baseline is protected using a SHA-256 hash.

The hash is calculated from the registry snapshot using deterministic JSON serialization.

During startup:

Load baseline

     ↓

Calculate SHA-256

     ↓

Compare with stored hash

     ↓

      ┌───────────────┐

      │               │

    MATCH          MISMATCH

      │               │

      ↓               ↓

Continue          Reject baseline

monitoring

If the stored and calculated hashes do not match, the system refuses to use the baseline.

Example detection:

WARNING: Baseline integrity verification failed.



Stored hash    : \<stored SHA-256>

Calculated hash: \<calculated SHA-256>



ERROR: Baseline could not be loaded.

This helps protect the monitoring system against unauthorized modification of its trusted baseline.

---

## 10. Continuous Monitoring

The system uses polling-based monitoring.

The monitoring interval is configured in:

config/monitor_config.json

Current configuration:

{

    "monitor_interval": 10

}

The monitor checks the registry every 10 seconds.

The monitoring process can be stopped using:

CTRL+C

---

## 11. Logging

The system maintains timestamped registry change logs.

The main change log is:

data/registry_changes.log

Example:

\============================================================

REGISTRY CHANGE

\============================================================

Timestamp   : 2026-08-13 07:14:44

Change Type : ADDED

Registry Key: HKCU\Software\Microsoft\Windows\CurrentVersion\Run

Value Name  : RegistryChangeLoggerTest

Old Value   : \<NOT PRESENT>

New Value   : TestValue

The log records:

- Timestamp
- Change type
- Registry key
- Value name
- Previous value
- New value

---

## 12. Security Alerts

Security detections are stored in:

data/alerts.log

The alert system records suspicious registry activity identified by the detection engine.

---

## 13. Security Report

The system generates a structured JSON security report:

data/registry_report.json

The report contains:

- Report generation timestamp
- Total historical detections
- High-risk count
- Medium-risk count
- Low-risk count
- Detection rule statistics
- Registry change type
- Registry key
- Value name
- Detection indicators
- Risk score
- Severity

Example:

{

    "total_detections": 1,

    "summary": {

        "high": 1,

        "medium": 0,

        "low": 0

    }

}

---

## 14. Project Architecture

                        ┌─────────────────────┐

                         │       main.py       │

                         └──────────┬──────────┘

                                    │

                                    ▼

                         ┌─────────────────────┐

                         │      monitor.py     │

                         └──────────┬──────────┘

                                    │

                    ┌───────────────┼────────────────┐

                    │               │                │

                    ▼               ▼                ▼

          ┌────────────────┐ ┌──────────────┐ ┌───────────────┐

          │ registry_monitor│ │   Baseline   │ │   Detection   │

          │                │ │   Manager    │ │    Engine     │

          └───────┬────────┘ └──────┬───────┘ └───────┬───────┘

                  │                 │                  │

                  │                 ▼                  │

                  │          SHA-256 Check             │

                  │                                    │

                  └────────────────┬───────────────────┘

                                   │

                                   ▼

                         ┌─────────────────────┐

                         │ Integrity Checker   │

                         └──────────┬──────────┘

                                    │

                                    ▼

                         ┌─────────────────────┐

                         │ Alert Manager       │

                         └──────────┬──────────┘

                                    │

                    ┌───────────────┴───────────────┐

                    ▼                               ▼

          ┌─────────────────────┐        ┌─────────────────────┐

          │ Change Logger       │        │ Report Generator    │

          └─────────────────────┘        └─────────────────────┘

---

## 15. Project Structure

Registry-Change-Monitor/

│

├── main.py

├── README.md

├── requirements.txt

├── .gitignore

│

├── config/

│   ├── detection_rules.json

│   ├── monitor_config.json

│   └── registry_paths.json

│

├── data/

│   ├── alerts.log

│   ├── baseline.json

│   ├── monitor_state.json

│   ├── registry_changes.log

│   └── registry_report.json

│

└── modules/

    ├── __init__.py

    ├── alert_manager.py

    ├── baseline_manager.py

    ├── change_logger.py

    ├── detection_engine.py

    ├── integrity_checker.py

    ├── monitor.py

    ├── registry_monitor.py

    └── report_generator.py

---

## 16. Technologies Used

## Programming Language

- Python

## Windows Technologies

- Windows Registry
- Python `winreg`
- Windows `HKCU`
- Windows `HKLM`

## Python Standard Library

The project currently uses Python standard-library modules including:

-

```
winreg
```

1.

```
json
```

1.

```
pathlib
```

1.

```
datetime
```

1.

```
time
```

1.

```
hashlib
```

No third-party Python packages are required.

---

## 17. Installation

Clone or copy the project:

git clone \<repository-url>

Navigate into the project:

cd Registry-Change-Monitor

Create a virtual environment:

python -m venv venv

Activate it:

.\venv\Scripts\Activate.ps1

No external packages are currently required.

---

## 18. Initial Baseline Creation

Before monitoring, create a trusted registry baseline.

From the project root:

python -c "from modules.registry_monitor import load_registry_configuration, collect_registry_data; from modules.baseline_manager import create_baseline; config=load_registry_configuration(); registry=collect_registry_data(config); create_baseline(registry)"

The baseline will be stored in:

data/baseline.json

A SHA-256 integrity hash will also be generated.

---

## 19. Running the Monitor

Start the monitoring system from the project root:

python main.py

Expected startup:

\========================================

WINDOWS REGISTRY CONTINUOUS MONITOR

\========================================



Monitoring interval: 10 seconds

Baseline integrity verified.



Baseline loaded successfully.

Detection rules loaded successfully.

Initial registry state captured.



Monitoring started.



Press CTRL+C to stop monitoring.

---

## 20. Testing

The system has been tested using controlled registry modifications.

Example autorun test:

reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v TestEntry /t REG_SZ /d "C:\Users\User\AppData\Roaming\test.exe" /f

The monitor should identify:

Autorun Registry Location

Suspicious Path

Suspicious Extension

and calculate the appropriate risk score.

The test entry can then be removed:

reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v TestEntry /f

The system should detect both the addition and deletion.

---

## 21. Security Rule Testing

Additional controlled tests have been performed for:

- Windows Defender references
- UAC references
- Shell replacement
- CMD interpreter
- PowerShell interpreter
- Suspicious AppData paths
- Executable references
- Autorun registry locations
- Trusted applications

The project also includes dedicated test scripts for detection functionality.

---

## 22. Baseline Integrity Testing

The SHA-256 protection was tested by modifying registry data stored inside the baseline without modifying the actual Windows Registry.

The system detected the mismatch:

WARNING: Baseline integrity verification failed.



Stored hash    : \<original hash>

Calculated hash: \<different hash>



ERROR: Baseline could not be loaded.

After restoring the trusted baseline:

Baseline integrity verified.

This confirms that the integrity verification mechanism is functioning as intended.

---

## 23. Expected Practical Output

The monitoring system can identify events such as:

Registry change detected

        ↓

Change classification

        ↓

Security analysis

        ↓

Risk score calculation

        ↓

Severity classification

        ↓

Alert generation

        ↓

Change logging

        ↓

Security report

Example:

Change Type : ADDED

Key         : HKCU\Software\Microsoft\Windows\CurrentVersion\Run

Value Name  : SuspiciousEntry

Severity    : HIGH

Risk Score  : 5

---

## 24. Blue Team Techniques Demonstrated

This project demonstrates practical defensive security techniques including:

- Registry monitoring
- Persistence detection
- Baseline comparison
- Integrity verification
- Security configuration monitoring
- Malware behavior pattern recognition
- Risk scoring
- Alert generation
- Registry forensic logging
- Security reporting

---

## 25. Learning Outcomes

This project provides practical experience with:

- Windows Registry structure
- Windows startup persistence mechanisms
- Python Windows registry access
- Registry integrity monitoring
- Baseline-based detection
- SHA-256 integrity verification
- Security rule design
- Risk scoring
- Suspicious behavior detection
- Security logging
- Defensive monitoring
- Basic registry forensics

---

## 26. Limitations

This project is a practical registry monitoring prototype and is not intended to replace a full Endpoint Detection and Response (EDR) platform.

Current limitations include:

- Polling-based monitoring rather than event-driven monitoring.
- Monitoring is limited to configured registry locations.
- Detection rules are configuration-based.
- Trusted application decisions depend on configured application names.
- The system does not automatically determine whether a detected executable is malicious.
- The system does not provide automatic remediation.

These limitations provide opportunities for future development.

---

## 27. Future Improvements

Possible future enhancements include:

- Windows Event Log integration
- Event-driven registry monitoring
- Digital signature verification
- File hash reputation checking
- Process correlation
- Parent-child process analysis
- Email or desktop notifications
- Automated quarantine workflows
- Web-based security dashboard
- SQLite-based event storage
- Scheduled monitoring through Windows Task Scheduler
- Advanced malware behavior correlation

---

## 28. Project Alignment With Internship Requirements

The implementation aligns with the practical project requirements by providing:

| **Requirement**                   | **Implementation**                                              |
| --------------------------------- | --------------------------------------------------------------- |
| Autorun monitoring                | Run and RunOnce monitoring in HKCU and HKLM                     |
| Malware-like detection            | Suspicious paths, extensions, interpreters and security changes |
| Security configuration monitoring | Defender, Firewall, UAC and SecurityHealth rules                |
| Shell replacement detection       | Winlogon shell monitoring                                       |
| Baseline creation                 | Registry snapshot stored in `baseline.json`                     |
| Integrity checking                | Added, modified and deleted value detection                     |
| Integrity protection              | SHA-256 baseline verification                                   |
| Alerting                          | alerts.log                                                      |
| Change logging                    | registry_changes.log                                           |
| Reporting                         | registry_report.json                                           |
| Continuous monitoring             | Configurable polling interval                                   |
| Blue Team techniques              | Persistence, integrity and configuration monitoring             |

---

## 29. Conclusion

The Windows Registry Change Monitoring System provides a practical defensive security toolkit for identifying suspicious registry activity.

By combining continuous monitoring, baseline comparison, SHA-256 integrity verification, behavior-based detection rules, risk scoring, alerting, logging, and structured reporting, the project demonstrates how registry monitoring can support endpoint security and basic malware persistence detection.
