"""Read local Windows Security log through PowerShell's fixed Get-WinEvent query."""
import hashlib, json, subprocess
import ipaddress
from datetime import datetime, timezone
from .events import Event

_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} -MaxEvents 100000 | ForEach-Object {
  $xml = [xml]$_.ToXml(); $data = @{}
  foreach ($item in $xml.Event.EventData.Data) { $data[$item.Name] = [string]$item.'#text' }
  [pscustomobject]@{ Id=$_.Id; Time=$_.TimeCreated.ToUniversalTime().ToString('o'); Host=$_.MachineName; Data=$data }
} | ConvertTo-Json -Depth 5 -Compress
"""

def collect_windows_security():
    proc=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",_SCRIPT],text=True,capture_output=True,check=False)
    if proc.returncode: raise RuntimeError("Windows Security log query failed; check permissions and Event Log availability")
    payload=json.loads(proc.stdout or "[]")
    if isinstance(payload,dict): payload=[payload]
    for row in payload:
        data=row.get("Data") or {}; event_id=int(row.get("Id",0))
        user=data.get("TargetUserName") or data.get("SubjectUserName") or None
        ip=data.get("IpAddress") or None
        try: ip=str(ipaddress.ip_address(ip)) if ip and ip!="-" else None
        except ValueError: ip=None
        kind="authentication_failure" if event_id==4625 else "authentication_success"
        message=f"Windows Security event {event_id}; logon_type={data.get('LogonType','unknown')}"
        stamp=datetime.fromisoformat(row["Time"].replace("Z","+00:00")).astimezone(timezone.utc).isoformat().replace("+00:00","Z")
        event_id_hash=hashlib.sha256(f"windows|{stamp}|{event_id}|{user}|{ip}".encode()).hexdigest()
        yield Event(event_id_hash,stamp,"windows_security",kind,user,ip,row.get("Host"),message,"warning" if event_id==4625 else "info")
