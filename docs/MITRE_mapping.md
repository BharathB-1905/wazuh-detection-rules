# MITRE ATT&CK® Mapping — Wazuh Custom Detection Ruleset

> Rule IDs `200100–200813` | 80 rules | Wazuh v4.14.5 | Windows 11 endpoint  
> Framework: [MITRE ATT&CK® Enterprise v14](https://attack.mitre.org/)  
> This file is generated from the `<mitre>` tags in `rules/*.xml`, so the rule IDs below match the shipped rules.

---

## Tactic → Technique → Rule Cross-Reference

### TA0001 — Initial Access

| Technique | Name | Rule IDs |
|-----------|------|----------|
| T1078 | Valid Accounts | 200801 |
| T1091 | Replication Through Removable Media | 200707, 200710, 200711 |
| T1133 | External Remote Services | 200802 |
| T1190 | Exploit Public-Facing Application | 200800 |
| T1200 | Hardware Additions | 200709 |
| T1566 | Phishing | 200202 |
| T1566.001 | Phishing: Spearphishing Attachment | 200105 |

---

### TA0002 — Execution

| Technique | Name | Rule IDs |
|-----------|------|----------|
| T1059 | Command and Scripting Interpreter | 200201, 200610, 200711, 200714 |
| T1059.001 | Command and Scripting Interpreter: PowerShell | 200100–200107 |
| T1204.002 | User Execution: Malicious File | 200710 |

---

### TA0003 — Persistence

| Technique | Name | Rule IDs |
|-----------|------|----------|
| T1053.005 | Scheduled Task/Job: Scheduled Task | 200107, 200300–200304, 200309 |
| T1133 | External Remote Services | 200802 |
| T1215 | Kernel Modules and Extensions (legacy ID; see T1543.003) | 200307 |
| T1543.003 | Create or Modify System Process: Windows Service | 200305–200308 |
| T1546.013 | Event Triggered Execution: PowerShell Profile | 200616 |
| T1547 | Boot or Logon Autostart Execution | 200712 |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | 200609 |

---

### TA0004 — Privilege Escalation

| Technique | Name | Rule IDs |
|-----------|------|----------|
| T1055 | Process Injection | 200803, 200804 |
| T1068 | Exploitation for Privilege Escalation | 200712–200714 |
| T1078.003 | Valid Accounts: Local Accounts | 200309, 200706 |
| T1134 | Access Token Manipulation | 200805 |

---

### TA0005 — Defense Evasion

| Technique | Name | Rule IDs |
|-----------|------|----------|
| T1027 | Obfuscated Files or Information | 200101 |
| T1036 | Masquerading | 200304, 200306, 200607, 200608 |
| T1055 | Process Injection | 200803, 200804 |
| T1070.001 | Indicator Removal: Clear Windows Event Logs | 200108 |
| T1070.004 | Indicator Removal: File Deletion | 200618 |
| T1218 | System Binary Proxy Execution | 200203, 200804 |
| T1562.001 | Impair Defenses: Disable or Modify Tools | 200108, 200617 |
| T1562.004 | Impair Defenses: Disable or Modify System Firewall | 200602–200604 |
| T1574.001 | Hijack Execution Flow: DLL Search Order Hijacking | 200611 |
| T1620 | Reflective Code Loading | 200103 |

---

### TA0006 — Credential Access

| Technique | Name | Rule IDs |
|-----------|------|----------|
| T1003 | OS Credential Dumping | 200106 |
| T1003.001 | LSASS Memory | 200109 |
| T1003.002 | Security Account Manager | 200615 |
| T1110 | Brute Force | 200701 |

---

### TA0007 — Discovery

| Technique | Name | Rule IDs |
|-----------|------|----------|
| T1016 | System Network Configuration Discovery | 200806 |
| T1049 | System Network Connections Discovery | 200209, 200806 |
| T1057 | Process Discovery | 200806 |
| T1082 | System Information Discovery | 200104 |
| T1083 | File and Directory Discovery | 200807 |

---

### TA0008 — Lateral Movement

| Technique | Name | Rule IDs |
|-----------|------|----------|
| T1021 | Remote Services | 200206 |
| T1021.001 | Remote Desktop Protocol | 200700, 200701, 200703, 200704, 200706 |
| T1021.004 | SSH | 200400 |
| T1091 | Replication Through Removable Media | 200707, 200710, 200711 |

---

### TA0009 — Collection

| Technique | Name | Rule IDs |
|-----------|------|----------|
| T1113 | Screen Capture | 200809 |
| T1560 | Archive Collected Data | 200808 |

---

### TA0010 — Exfiltration

| Technique | Name | Rule IDs |
|-----------|------|----------|
| T1041 | Exfiltration Over C2 Channel | 200810 |
| T1048 | Exfiltration Over Alternative Protocol | 200207, 200810 |
| T1052.001 | Exfiltration Over Physical Medium: Exfiltration over USB | 200707, 200708 |
| T1567 | Exfiltration Over Web Service | 200811 |

---

### TA0011 — Command and Control

| Technique | Name | Rule IDs |
|-----------|------|----------|
| T1071 | Application Layer Protocol | 200201, 200202, 200401, 200402, 200600, 200601 |
| T1090 | Proxy | 200208 |
| T1095 | Non-Application Layer Protocol | 200204 |
| T1105 | Ingress Tool Transfer | 200102, 200200, 200606–200608, 200614 |

---

### TA0040 — Impact

| Technique | Name | Rule IDs |
|-----------|------|----------|
| T1486 | Data Encrypted for Impact | 200619 |
| T1489 | Service Stop | 200109, 200812 |
| T1490 | Inhibit System Recovery | 200813 |
| T1496 | Resource Hijacking | 200205 |
| T1565.001 | Data Manipulation: Stored Data Manipulation | 200600, 200601, 200605, 200612, 200613 |

---

## Flat Technique Index

| MITRE ID | Technique Name | Rules | Rule IDs |
|----------|----------------|-------|----------|
| T1003 | OS Credential Dumping | 1 | 200106 |
| T1003.001 | LSASS Memory | 1 | 200109 |
| T1003.002 | Security Account Manager | 1 | 200615 |
| T1016 | System Network Configuration Discovery | 1 | 200806 |
| T1021 | Remote Services | 1 | 200206 |
| T1021.001 | Remote Desktop Protocol | 5 | 200700, 200701, 200703, 200704, 200706 |
| T1021.004 | SSH | 1 | 200400 |
| T1027 | Obfuscated Files or Information | 1 | 200101 |
| T1036 | Masquerading | 4 | 200304, 200306, 200607, 200608 |
| T1041 | Exfiltration Over C2 Channel | 1 | 200810 |
| T1048 | Exfiltration Over Alternative Protocol | 2 | 200207, 200810 |
| T1049 | System Network Connections Discovery | 2 | 200209, 200806 |
| T1052.001 | Exfiltration Over Physical Medium: Exfiltration over USB | 2 | 200707, 200708 |
| T1053.005 | Scheduled Task/Job: Scheduled Task | 7 | 200107, 200300–200304, 200309 |
| T1055 | Process Injection | 2 | 200803, 200804 |
| T1057 | Process Discovery | 1 | 200806 |
| T1059 | Command and Scripting Interpreter | 4 | 200201, 200610, 200711, 200714 |
| T1059.001 | Command and Scripting Interpreter: PowerShell | 8 | 200100–200107 |
| T1068 | Exploitation for Privilege Escalation | 3 | 200712–200714 |
| T1070.001 | Indicator Removal: Clear Windows Event Logs | 1 | 200108 |
| T1070.004 | Indicator Removal: File Deletion | 1 | 200618 |
| T1071 | Application Layer Protocol | 6 | 200201, 200202, 200401, 200402, 200600, 200601 |
| T1078 | Valid Accounts | 1 | 200801 |
| T1078.003 | Valid Accounts: Local Accounts | 2 | 200309, 200706 |
| T1082 | System Information Discovery | 1 | 200104 |
| T1083 | File and Directory Discovery | 1 | 200807 |
| T1090 | Proxy | 1 | 200208 |
| T1091 | Replication Through Removable Media | 3 | 200707, 200710, 200711 |
| T1095 | Non-Application Layer Protocol | 1 | 200204 |
| T1105 | Ingress Tool Transfer | 6 | 200102, 200200, 200606–200608, 200614 |
| T1110 | Brute Force | 1 | 200701 |
| T1113 | Screen Capture | 1 | 200809 |
| T1133 | External Remote Services | 1 | 200802 |
| T1134 | Access Token Manipulation | 1 | 200805 |
| T1190 | Exploit Public-Facing Application | 1 | 200800 |
| T1200 | Hardware Additions | 1 | 200709 |
| T1204.002 | User Execution: Malicious File | 1 | 200710 |
| T1215 | Kernel Modules and Extensions (legacy ID; see T1543.003) | 1 | 200307 |
| T1218 | System Binary Proxy Execution | 2 | 200203, 200804 |
| T1486 | Data Encrypted for Impact | 1 | 200619 |
| T1489 | Service Stop | 2 | 200109, 200812 |
| T1490 | Inhibit System Recovery | 1 | 200813 |
| T1496 | Resource Hijacking | 1 | 200205 |
| T1543.003 | Create or Modify System Process: Windows Service | 4 | 200305–200308 |
| T1546.013 | Event Triggered Execution: PowerShell Profile | 1 | 200616 |
| T1547 | Boot or Logon Autostart Execution | 1 | 200712 |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | 1 | 200609 |
| T1560 | Archive Collected Data | 1 | 200808 |
| T1562.001 | Impair Defenses: Disable or Modify Tools | 2 | 200108, 200617 |
| T1562.004 | Impair Defenses: Disable or Modify System Firewall | 3 | 200602–200604 |
| T1565.001 | Data Manipulation: Stored Data Manipulation | 5 | 200600, 200601, 200605, 200612, 200613 |
| T1566 | Phishing | 1 | 200202 |
| T1566.001 | Phishing: Spearphishing Attachment | 1 | 200105 |
| T1567 | Exfiltration Over Web Service | 1 | 200811 |
| T1574.001 | Hijack Execution Flow: DLL Search Order Hijacking | 1 | 200611 |
| T1620 | Reflective Code Loading | 1 | 200103 |

**Total: 56 unique ATT&CK technique/sub-technique IDs across 46 base techniques.**

> Note: a technique appears under more than one tactic where ATT&CK lists it for several tactics (for example T1055, T1078, T1091 and T1133).

---

## References

- [MITRE ATT&CK® Enterprise Matrix](https://attack.mitre.org/matrices/enterprise/)
- [Wazuh Rule Syntax Documentation](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Sysmon Event ID Reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
