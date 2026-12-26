# Windows Security Monitoring & Threat Detection Using Splunk

## Project Overview

This project demonstrates a Windows security monitoring and threat detection environment using Splunk Enterprise and Sysmon.

The objective is to collect Windows event logs, investigate authentication failures, monitor process execution, build security dashboards, and configure alerts for repeated failed login attempts.

## Objectives

- Collect Windows Security and System event logs.
- Monitor Sysmon process creation events.
- Investigate failed login attempts.
- Analyse process execution activity.
- Create a security monitoring dashboard.
- Configure an alert for repeated failed logins.

## Tools & Technologies

- Windows 11
- Splunk Enterprise
- Sysmon v15.31
- Windows Event Viewer
- Splunk Processing Language (SPL)

## Architecture

Windows 11 Endpoint  
↓  
Windows Security / System / Sysmon Logs  
↓  
Splunk Event Log Inputs  
↓  
Splunk Enterprise (`main` index)  
↓  
SPL Investigation and Analysis  
↓  
Security Dashboard and Alerting

## Monitoring Dashboard

Final dashboard: `windows_security_monitoring_dashboard_v5`

The dashboard contains six panels:

1. Failed Login Attempts Over Time
2. Top Failed Login Accounts
3. Top Process Executions
4. Windows Security Events by Event ID
5. Top Sysmon Process Activity
6. Failed Login Attempts by Source IP

## Security Investigations

### Failed Login Investigation

- Event ID: 4625
- Account: guest
- Observed source IP: `10.170.184.191`
- Observed failed attempts in the latest 24-hour search: 4
- Failure reason: Account currently disabled.

The investigation identified failed authentication attempts involving a disabled Guest account. Malicious intent was not confirmed.

### Process Investigation

Sysmon Event ID 1 was used to investigate process creation activity.

The process `splunk-optimize.exe` was observed under the Splunk installation directory, with `splunkd.exe` as its parent process. The available evidence was consistent with normal Splunk internal activity.

## Detection Alert

Alert name: `SOC - Multiple Failed Login Attempts`

Detection logic:

- Monitor Windows Event ID 4625.
- Group failed attempts by account and source IP.
- Detect five or more failed attempts within ten minutes.

Configuration:

- Schedule: Every five minutes.
- Trigger condition: Number of results greater than zero.
- Severity: Medium.
- Throttle: Ten minutes.
- Status: Enabled.

Note: The alert was configured and enabled; an actual trigger has not been verified.

## Sample SPL Queries

### Failed Login Monitoring

```spl
index=main source="WinEventLog:Security" EventCode=4625
| rex field=_raw "Account For Which Logon Failed:[\s\S]*?Account Name:\s*(?<failed_account>[^\r\n]+)"
| rex field=_raw "Source Network Address:\s*(?<source_ip>[^\r\n]+)"
| stats count as failed_attempts by failed_account source_ip
| sort - failed_attempts
```

### Sysmon Process Monitoring

```spl
index=main source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| table _time host EventCode Image CommandLine User
| sort -_time
| head 20
```

## Skills Demonstrated

- SIEM Monitoring
- Splunk SPL
- Windows Event Log Analysis
- Sysmon Process Investigation
- Authentication Event Investigation
- Security Dashboard Development
- Alert Configuration
- Initial SOC Alert Triage

## Project Status

Core technical implementation completed. Documentation and evidence organisation are in progress.

## Disclaimer

This project was developed for educational and defensive cybersecurity learning purposes in a controlled environment.

## Project Screenshots

The following screenshots provide visual evidence of the project implementation.

### Screenshot 1
![Project Screenshot 1](Screenshot%202026-12-26%20120208.png)

### Screenshot 2
![Project Screenshot 2](Screenshot%202026-12-26%20120134.png)

### Screenshot 3
![Project Screenshot 3](Screenshot%202026-12-26%20120104.png)

### Screenshot 4
![Project Screenshot 4](Screenshot%202026-12-26%20120026.png)

### Screenshot 5
![Project Screenshot 5](Screenshot%202026-12-26%20115950.png)
