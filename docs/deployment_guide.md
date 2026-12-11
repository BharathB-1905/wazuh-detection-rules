# Deployment Guide — Wazuh Custom Detection Ruleset

> Covers deployment on a Wazuh v4.14.x cluster (single-node or multi-node).  
> Developed in a lab on a 3-node Wazuh v4.14.5 cluster with a Windows 11 endpoint running Sysmon. See the validation table in the README for what has been confirmed firing.

---

## Prerequisites

### On the Wazuh manager
- Wazuh Manager v4.7+ (rules use PCRE2)
- SSH access and `sudo`

### On the Windows endpoint (agent)
- Wazuh agent installed and enrolled
- **Sysmon** installed with a config that enables:
  - Event ID 1: Process Create
  - Event ID 3: Network Connect (network rules 200200–200209, 200400–200402)
  - Event ID 8: CreateRemoteThread (gap rules 200803–200804)
- Windows audit policy for logon, task scheduler, firewall policy change and special logon events (Step 7)

---

## Step 1 — Get the rule files

```bash
git clone https://github.com/BharathB-1905/wazuh-detection-rules.git
cd wazuh-detection-rules/rules
ls
```

You should see these 7 files:

```
powershell_rules.xml
network_rules.xml
network_traffic.xml
task_service_rules.xml
fim_firewall_rules.xml
rdp_usb_print_rules.xml
mitre_gap_rules.xml
```

> **Remove older copies first.** If the manager already has earlier versions of these rules under other file names (for example `kcfs_*.xml`), delete them. Two files defining the same rule ID make Wazuh print `Rule ID '2001xx' is duplicated. Only the first occurrence will be considered.`

```bash
grep -l 'rule id="200' /var/ossec/etc/rules/*.xml
```

## Step 2 — Copy the rules to the manager

```bash
scp rules/*.xml <user>@<wazuh-manager-ip>:/tmp/
ssh <user>@<wazuh-manager-ip>
sudo mv /tmp/powershell_rules.xml /tmp/network_rules.xml /tmp/network_traffic.xml \
        /tmp/task_service_rules.xml /tmp/fim_firewall_rules.xml \
        /tmp/rdp_usb_print_rules.xml /tmp/mitre_gap_rules.xml /var/ossec/etc/rules/
```

> SSH as root is usually disabled. Use a normal user and `sudo`.

## Step 3 — Ownership and permissions

Match the owner of the existing custom rules file (usually `wazuh:wazuh` on 4.x):

```bash
ls -l /var/ossec/etc/rules/local_rules.xml
cd /var/ossec/etc/rules
sudo chown wazuh:wazuh powershell_rules.xml network_rules.xml network_traffic.xml \
     task_service_rules.xml fim_firewall_rules.xml rdp_usb_print_rules.xml mitre_gap_rules.xml
sudo chmod 660 powershell_rules.xml network_rules.xml network_traffic.xml \
     task_service_rules.xml fim_firewall_rules.xml rdp_usb_print_rules.xml mitre_gap_rules.xml
```

## Step 4 — Validate before restarting

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
```

- **No output means the rules loaded cleanly.**
- Any `ERROR` / `CRITICAL` line names the file and rule to fix. Do not restart until it is clean.
- `wazuh-logtest` is an interactive log tester, **not** a config validator. Paste log events into it, never rule XML.

Optional check that the Sysmon group names used by 200803/200804 exist on your version:

```bash
grep -rn "sysmon_event8\|sysmon_event_8" /var/ossec/ruleset/rules/ | head -3
```

If it prints `sysmon_event_8`, change `sysmon_event8` to `sysmon_event_8` in `mitre_gap_rules.xml`.

## Step 5 — Restart and check

```bash
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager
```

## Step 6 — Verify the rules are loaded

Rule IDs are not printed to `ossec.log` on load. Use either:

- **Dashboard:** Server management → Rules → search `200100`, or filter by group `powershell_detection`.
- **Replay a log through the tester:**

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Paste a Sysmon Event 1 JSON event for `powershell.exe` and confirm rule 200100 matches.

Watch all custom alerts live:

```bash
sudo tail -f /var/ossec/logs/alerts/alerts.log | grep -E "Rule: 2[0-9]{5}"
```

## Step 7 — Windows endpoint audit policy

Run as Administrator:

```powershell
# Logon events (RDP rules 4624/4625)
auditpol /set /subcategory:"Logon" /success:enable /failure:enable

# Special privileges assigned (rule 200805, event 4672)
auditpol /set /subcategory:"Special Logon" /success:enable /failure:enable

# Scheduled tasks 4698/4699/4700/4702 (task rules)
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable

# Firewall changes 4946/4947/4950
auditpol /set /subcategory:"MPSSVC Rule-Level Policy Change" /success:enable /failure:enable
```

Service events 7040/7045 come from the **System** channel and need no audit policy.

## Step 8 — Sysmon configuration

Verify the service and what it is actually logging:

```powershell
Get-Service Sysmon64
sysmon64 -c
```

`sysmon64 -c` should show `Network connection: enabled`. A minimal lab config that logs every process, network connection and remote thread (high volume, tune before production use):

```xml
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <RuleGroup name="" groupRelation="or"><ProcessCreate onmatch="exclude" /></RuleGroup>
    <RuleGroup name="" groupRelation="or"><NetworkConnect onmatch="exclude" /></RuleGroup>
    <RuleGroup name="" groupRelation="or"><CreateRemoteThread onmatch="exclude" /></RuleGroup>
  </EventFiltering>
</Sysmon>
```

Apply it and confirm events appear:

```powershell
sysmon64 -c C:\sysmon.xml
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 200 | Where-Object { $_.Id -in 1,3,8 } | Group-Object Id
```

The agent reads this channel only if `ossec.conf` has:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

> If a filter combines several different fields, Sysmon ANDs them unless `groupRelation="or"` is set. A config that never matches produces no Event 3 and every network rule stays silent.

## Step 9 — File Integrity Monitoring on the agent

The FIM rules (200600–200619) need syscheck paths in `C:\Program Files (x86)\ossec-agent\ossec.conf`:

```xml
<syscheck>
  <frequency>300</frequency>

  <directories check_all="yes" realtime="yes">C:\Windows\System32\drivers\etc</directories>
  <directories check_all="yes" realtime="yes">C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup</directories>
  <directories check_all="yes" realtime="yes">C:\Windows\System32\config</directories>

  <!-- Use the real user profile path. %USERNAME% is not usable here because the agent runs as SYSTEM. -->
  <directories check_all="yes" realtime="yes">C:\Users\<your-user>\Downloads</directories>
  <directories check_all="yes" realtime="yes">C:\Users\<your-user>\AppData\Local\Temp</directories>

  <!-- Custom monitored folder (adjust) -->
  <directories check_all="yes" realtime="yes">D:\PRIVATE\DOCS</directories>

  <!-- Agent config anti-tampering: only the config file, not the whole agent folder -->
  <directories check_all="yes" realtime="yes" restrict="ossec\.conf$">C:\Program Files (x86)\ossec-agent</directories>
</syscheck>
```

`C:\Windows\System32` and `SysWOW64` can be watched with `recursion_level="0"` and a `restrict` filter for executables; recursive real-time monitoring of these folders is noisy.

Restart the agent:

```powershell
Restart-Service -Name WazuhSvc
```

## Step 10 — Test that rules fire

Run on the Windows endpoint, with the live `tail` from Step 6 open on the manager.

```powershell
# 200101 - suspicious PowerShell flags
powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Write-Host test"

# 200102 - download cradle
powershell.exe -Command "(New-Object Net.WebClient).DownloadString('http://example.com')"

# 200300 / 200302 - scheduled task created / deleted
schtasks /create /tn "TestTask" /tr "notepad.exe" /sc once /st 00:00 /f
schtasks /delete /tn "TestTask" /f

# 200305 - service installed
sc.exe create TestSvc binPath= "C:\Windows\System32\notepad.exe"
sc.exe delete TestSvc

# 200806 / 200807 - discovery
tasklist
dir C:\Users /s
```

Some rules cannot be triggered from the endpoint alone: RDP rules need a second machine, USB rules need a physical device, PrintNightmare rules need a real exploit attempt, and 200800 needs web server logs.

---

## Multi-node cluster notes

Deploy rules on the **master** node; the cluster daemon syncs them to workers.

```bash
sudo /var/ossec/bin/cluster_control -i
# on a worker, after ~60 seconds
ls /var/ossec/etc/rules/ | grep -E "powershell|network|task|fim|rdp|mitre"
```

---

## Troubleshooting

| Issue | Fix |
|-------|-----|
| `Rule ID ... is duplicated` | An older copy of the same rule exists. Find it with `grep -l 'rule id="200' /var/ossec/etc/rules/*.xml` and remove it |
| `Invalid option '...' for rule` | The option is not valid in that context (for example `timeframe` needs `frequency` in a frequency rule). Fix the named rule |
| Rules loaded but nothing alerts | Replay a sample event through `wazuh-logtest` and compare field names with the rule |
| FIM alerts not firing | Check `<syscheck>` paths in the agent `ossec.conf` and restart `WazuhSvc` |
| No Sysmon Event 3 | Run `sysmon64 -c`; confirm `Network connection: enabled` and a `NetworkConnect` filter that actually matches |
| Rule fires on Wazuh's own PowerShell | Add `<field name="win.eventdata.parentImage" type="pcre2" negate="yes">(?i)wazuh-agent\.exe$</field>` to the rule |
| Alerts in `alerts.log` but not in the dashboard | Indexing problem (Filebeat or the indexer), not a rules problem |
| PCRE2 error on an older Wazuh | Upgrade to v4.7+ |

---

## Support

Open a GitHub Issue with the Wazuh version (`/var/ossec/bin/wazuh-control info`), the rule ID, and a sanitized sample event.
