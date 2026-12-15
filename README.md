# SOC-Detection-Engine
A Python-based SOC Detection and Alert Monitoring Engine that analyzes simulated security events, detects brute-force login attempts, classifies alert severity, and escalates high-priority security alerts.



-------------------------------------------------------------------------------------------------------------------------------------------------------------

# SOC Detection and Alert Monitoring Engine

A Python-based SOC detection engine designed to monitor simulated security events, identify suspicious activities, classify alert severity, and escalate high-priority security alerts.

## Features

- Brute Force Attack Detection
- Suspicious PowerShell Event Classification
- Malware Event Classification
- Severity-Based Alert Classification
- Alert Deduplication
- JSON-Based Alert Persistence
- MITRE ATT&CK Mapping
- Automatic Alert Escalation
- Continuous Event Monitoring

## Technologies Used

- Python
- JSON
- Python Logging
- Dataclasses
- MITRE ATT&CK Framework

## Detection Scenarios

| Security Event | Severity |
|---|---|
| Failed Login | Medium |
| Brute Force Attack | High |
| Suspicious PowerShell | High |
| Malware Detected | Critical |
| Port Scan | Low |

## Project Architecture

Security Events → Detection Engine → Detection Rules → Alert Classification → Alert Escalation

## Installation

Python 3 is required.

Clone the repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

Navigate to the project directory:

```bash
cd SOC-Detection-Engine
```

Run the project:

```bash
python soc_detection.py
```

## Current Implementation

This project currently uses simulated security events to demonstrate detection logic and alert processing.

The architecture can be extended to support external security datasets and SIEM integrations such as Wazuh and Splunk.

## Future Enhancements

- CSV and JSON security dataset integration
- Windows Security Event Log analysis
- Additional detection playbooks
- Wazuh and Splunk integration
- External notification integration
- Improved MITRE ATT&CK mapping

## Disclaimer

This is an educational SOC monitoring project. It uses simulated security events and does not currently perform live SIEM monitoring or automated incident containment.
