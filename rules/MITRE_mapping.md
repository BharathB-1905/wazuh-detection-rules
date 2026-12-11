  <rule id="200800" level="9">
    <if_group>web</if_group>
    <match>JNDI|${jndi|class.module.classLoader|/vpn/../|%{(#</match>
    <description>Initial Access: Exploit attempt against public-facing application | URL: $(url)</description>
    <group>initial_access,t1190,</group>
    <mitre><id>T1190</id></mitre>
  </rule>

  <rule id="200801" level="9">
    <if_sid>60106</if_sid>
    <field name="win.system.eventID">^4624$</field>
    <field name="win.eventdata.logonType">^3$</field>
    <field name="win.eventdata.ipAddress" type="pcre2" negate="yes">^(127\.0\.0\.1|::1|-)$</field>
    <description>Initial Access: Network logon from external source | User: $(win.eventdata.targetUserName) | From: $(win.eventdata.ipAddress)</description>
    <group>initial_access,t1078,</group>
    <mitre><id>T1078</id></mitre>
  </rule>

  <rule id="200802" level="9">
    <if_sid>60106</if_sid>
    <field name="win.system.eventID">^4624$</field>
    <field name="win.eventdata.logonType">^10$</field>
    <field name="win.eventdata.ipAddress" type="pcre2" negate="yes">^192\.168\.|^10\.|^172\.(1[6-9]|2[0-9]|3[0-1])\.|^127\.|^-$</field>
    <description>Initial Access: External RDP/remote service logon | User: $(win.eventdata.targetUserName) | From: $(win.eventdata.ipAddress)</description>
    <group>initial_access,t1133,</group>
    <mitre><id>T1133</id></mitre>
  </rule>

  <rule id="200803" level="12">
    <if_group>sysmon_event8</if_group>
    <description>CRITICAL: Process injection via CreateRemoteThread | Source: $(win.eventdata.sourceImage) -> Target: $(win.eventdata.targetImage) | User: $(win.eventdata.user)</description>
    <group>process_injection,t1055,</group>
    <mitre><id>T1055</id></mitre>
  </rule>

  <rule id="200804" level="12">
    <if_group>sysmon_event8</if_group>
    <field name="win.eventdata.sourceImage" type="pcre2">(?i)\\(powershell|cmd|wscript|cscript|mshta|regsvr32|rundll32)\.exe$</field>
    <description>CRITICAL: Process injection from LOLBin | Source: $(win.eventdata.sourceImage) -> Target: $(win.eventdata.targetImage)</description>
    <group>process_injection_lolbin,t1055,t1218,</group>
    <mitre><id>T1055</id><id>T1218</id></mitre>
  </rule>

  <rule id="200805" level="9">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4672$</field>
    <field name="win.eventdata.subjectUserName" type="pcre2" negate="yes">(?i)^(system|local service|network service|\$$)</field>
    <description>Privilege Escalation: Special privileges assigned | User: $(win.eventdata.subjectUserName)</description>
    <group>privilege_escalation,t1134,</group>
    <mitre><id>T1134</id></mitre>
  </rule>

  <rule id="200806" level="7">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\(tasklist|net|nltest|nmap|arp|route|netstat)\.exe$</field>
    <description>Discovery: System/network enumeration tool | Tool: $(win.eventdata.image) | User: $(win.eventdata.user)</description>
    <group>discovery,t1057,t1016,t1049,</group>
    <mitre><id>T1057</id><id>T1016</id><id>T1049</id></mitre>
  </rule>

  <rule id="200807" level="7">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(dir\s+[a-z]:\\|Get-ChildItem|ls\s+-|tree\s+[a-z]:\\|findstr\s+/s)</field>
    <description>Discovery: File/directory enumeration | CMD: $(win.eventdata.commandLine) | User: $(win.eventdata.user)</description>
    <group>discovery,t1083,</group>
    <mitre><id>T1083</id></mitre>
  </rule>

  <rule id="200808" level="9">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\(7z|winrar|rar|zip|tar|compress)\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(C:\\Users|D:\\PRIVATE|Documents|Desktop)</field>
    <description>Collection: Archiving tool compressing user data | Tool: $(win.eventdata.image) | CMD: $(win.eventdata.commandLine)</description>
    <group>collection,t1560,</group>
    <mitre><id>T1560</id></mitre>
  </rule>

  <rule id="200809" level="7">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\(snippingtool|screenshot|psr|recordit)\.exe$</field>
    <description>Collection: Screen capture tool executed | Tool: $(win.eventdata.image) | User: $(win.eventdata.user)</description>
    <group>collection,t1113,</group>
    <mitre><id>T1113</id></mitre>
  </rule>

  <rule id="200810" level="9">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\(powershell|certutil|bitsadmin|curl|wget)\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(upload|PUT\s+http|POST\s+http|ftp\s+-s|Invoke-WebRequest.+-Method\s+POST)</field>
    <description>Exfiltration: Data upload attempt via LOLBin | Tool: $(win.eventdata.image) | CMD: $(win.eventdata.commandLine)</description>
    <group>exfiltration,t1048,t1041,</group>
    <mitre><id>T1048</id><id>T1041</id></mitre>
  </rule>

  <rule id="200811" level="9">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\(OneDrive|Dropbox|GoogleDriveFSHelper|MegaSync|rclone)\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(D:\\PRIVATE|Documents\\sensitive|confidential)</field>
    <description>Exfiltration: Cloud sync tool accessing sensitive path | Tool: $(win.eventdata.image) | CMD: $(win.eventdata.commandLine)</description>
    <group>exfiltration,t1567,</group>
    <mitre><id>T1567</id></mitre>
  </rule>

  <rule id="200812" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\(net|sc|taskkill)\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(stop\s+(wazuh|defender|mssql|backup|vss|w3svc)|taskkill.+wazuh|taskkill.+MsMpEng)</field>
    <description>CRITICAL: Impact - Critical service stopped | CMD: $(win.eventdata.commandLine) | User: $(win.eventdata.user)</description>
    <group>impact,t1489,</group>
    <mitre><id>T1489</id></mitre>
  </rule>

  <rule id="200813" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(vssadmin.*delete|wmic.*shadowcopy.*delete|bcdedit.*/set.*recoveryenabled\s+no|wbadmin.*delete)</field>
    <description>CRITICAL: Impact - Shadow copies/backup deletion | CMD: $(win.eventdata.commandLine) | User: $(win.eventdata.user)</description>
    <group>impact,t1490,</group>
    <mitre><id>T1490</id></mitre>
  </rule>
