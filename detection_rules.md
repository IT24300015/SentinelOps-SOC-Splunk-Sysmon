# SentinelOps — Detection Rules (SPL)

All searches assume `index=main` and the Sysmon source
`XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`.

---

## 1. PowerShell Execution (all launches)

```spl
index=main source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=1 Image="*powershell.exe"
| table _time User Image CommandLine ParentImage
| sort -_time
```

## 2. Suspicious PowerShell (threat detection)

Detects encoded commands, hidden windows, download cradles, and bypass flags.

```spl
index=main source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=1
  (Image="*powershell.exe" OR Image="*pwsh.exe")
| search CommandLine="*-enc*" OR CommandLine="*EncodedCommand*" OR CommandLine="*DownloadString*"
         OR CommandLine="*IEX*" OR CommandLine="*-w hidden*" OR CommandLine="*-nop*" OR CommandLine="*bypass*"
| table _time User Image CommandLine ParentImage
| sort -_time
```

## 3. Command Prompt (CMD) Detection

```spl
index=main source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=1 Image="*cmd.exe"
| table _time User Image CommandLine ParentImage
| sort -_time
```

## 4. Suspicious Parent-Child Process

Office app or browser spawning a shell (phishing / macro behaviour).

```spl
index=main source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=1
  (Image="*cmd.exe" OR Image="*powershell.exe")
| search ParentImage="*winword.exe" OR ParentImage="*excel.exe" OR ParentImage="*outlook.exe"
         OR ParentImage="*chrome.exe" OR ParentImage="*msedge.exe"
| table _time ParentImage Image CommandLine User
| sort -_time
```

## 5. Registry Persistence (Run / RunOnce keys)

```spl
index=main source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=13
| search TargetObject="*\\CurrentVersion\\Run*" OR TargetObject="*\\CurrentVersion\\RunOnce*"
| table _time Image TargetObject Details User
| sort -_time
```

## 6. External Network Connection

Connections leaving the local network (potential C2 / exfiltration).

```spl
index=main source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=3
| search NOT (DestinationIp="10.*" OR DestinationIp="192.168.*" OR DestinationIp="172.16.*"
              OR DestinationIp="127.*" OR DestinationIp="::1")
| table _time Image SourceIp DestinationIp DestinationPort
| sort -_time
```

---

## Investigation Queries

### Attack Timeline

```spl
index=main source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=1
| search CommandLine="*-enc*" OR CommandLine="*IEX*" OR CommandLine="*-w hidden*"
         OR CommandLine="*whoami*" OR CommandLine="*net user*" OR CommandLine="*ipconfig*"
| table _time User Image CommandLine ParentImage
| sort _time
```

### Threat Hunting (process pivot)

```spl
index=main source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=1 ParentImage="*powershell.exe"
| table _time User Image CommandLine ParentImage
| sort _time
```

### IOC Extraction (file hashes)

```spl
index=main source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=1 Image="*powershell.exe"
| search CommandLine="*-enc*" OR CommandLine="*IEX*"
| table _time Hashes Image CommandLine User
| sort _time
```

---

## Monitoring Queries (Endpoint Visibility)

| Activity | Event ID | Query |
|----------|----------|-------|
| Process Creation | 1 | `index=main EventID=1 \| stats count by Image \| sort -count` |
| Network Connection | 3 | `index=main EventID=3 \| table _time Image SourceIp DestinationIp DestinationPort` |
| File Creation | 11 | `index=main EventID=11 \| table _time Image TargetFilename User` |
| Registry Value Set | 13 | `index=main EventID=13 \| table _time Image TargetObject Details` |
| DNS Query | 22 | `index=main EventID=22 \| table _time Image QueryName` |
