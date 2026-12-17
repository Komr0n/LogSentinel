"""Read Windows event logs through fixed PowerShell Get-WinEvent queries."""
import hashlib
import ipaddress
import json
import subprocess
import tempfile
from datetime import datetime, timezone
from .events import Event

MAX_EVENT_LINE = 65_536
_SECURITY_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
try {
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} -MaxEvents 100000 -ErrorAction Stop | ForEach-Object {
    $xml = [xml]$_.ToXml(); $data = @{}
    foreach ($item in $xml.Event.EventData.Data) { $data[$item.Name] = [string]$item.'#text' }
    [pscustomobject]@{ Id=$_.Id; RecordId=$_.RecordId; Time=$_.TimeCreated.ToUniversalTime().ToString('o'); Host=$_.MachineName; Data=$data } | ConvertTo-Json -Depth 5 -Compress
  }
} catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { exit 0 }; throw }
"""
_SYSTEM_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
try {
  Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2,3} -MaxEvents 10000 -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{ Id=$_.Id; RecordId=$_.RecordId; Time=$_.TimeCreated.ToUniversalTime().ToString('o'); Host=$_.MachineName; Provider=$_.ProviderName; Level=$_.LevelDisplayName } | ConvertTo-Json -Compress
  }
} catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { exit 0 }; throw }
"""

def _powershell_rows(script):
    with tempfile.TemporaryFile(mode="w+t",encoding="utf-8",errors="replace") as errors:
        try: proc=subprocess.Popen(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],text=True,encoding="utf-8",errors="replace",stdout=subprocess.PIPE,stderr=errors)
        except OSError as exc: raise RuntimeError("Windows PowerShell is unavailable") from exc
        assert proc.stdout is not None
        for line in proc.stdout:
            if len(line)>MAX_EVENT_LINE: continue
            try: yield json.loads(line)
            except json.JSONDecodeError: continue
        if proc.wait()!=0:
            errors.seek(0); detail=errors.read()[-1000:]
            raise RuntimeError(f"Windows Event Log query failed; check PowerShell and log permissions. {detail}")

def collect_windows_security():
    for row in _powershell_rows(_SECURITY_SCRIPT):
        data=row.get("Data") or {}; event_code=int(row.get("Id",0))
        user=data.get("TargetUserName") or data.get("SubjectUserName") or None
        raw_ip=data.get("IpAddress") or None
        try: ip=str(ipaddress.ip_address(raw_ip)) if raw_ip and raw_ip!="-" else None
        except ValueError: ip=None
        kind="authentication_failure" if event_code==4625 else "authentication_success"
        message=f"Windows Security event {event_code}; logon_type={data.get('LogonType','unknown')}"
        stamp=datetime.fromisoformat(row["Time"].replace("Z","+00:00")).astimezone(timezone.utc).isoformat().replace("+00:00","Z")
        record=str(row.get("RecordId") or "")
        uid=hashlib.sha256(f"windows|{record}|{stamp}|{event_code}|{user}|{ip}".encode()).hexdigest()
        yield Event(uid,stamp,"windows_security",kind,user,ip,row.get("Host"),message,"warning" if event_code==4625 else "info")

def collect_windows_system():
    for row in _powershell_rows(_SYSTEM_SCRIPT):
        stamp=datetime.fromisoformat(row["Time"].replace("Z","+00:00")).astimezone(timezone.utc).isoformat().replace("+00:00","Z")
        code=int(row.get("Id",0)); provider=str(row.get("Provider") or "unknown")[:128]; level=str(row.get("Level") or "unknown")[:32]
        record=str(row.get("RecordId") or "")
        uid=hashlib.sha256(f"windows-system|{record}|{stamp}|{code}|{provider}".encode()).hexdigest()
        severity={"Critical":"critical","Error":"high","Warning":"medium"}.get(level,"info")
        yield Event(uid,stamp,"windows_system","system",None,None,row.get("Host"),f"Windows System event {code} from {provider} ({level})",severity)
