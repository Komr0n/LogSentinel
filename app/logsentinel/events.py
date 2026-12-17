"""Common normalized event representation and Linux auth log parsing."""
from __future__ import annotations
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import ipaddress
import re
from typing import Iterator

MAX_LINE_LENGTH = 16_384
_PREFIX = re.compile(r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$")
_FAILED = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
_ACCEPTED = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+)")
_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
_SUDO = re.compile(r"(?P<user>\S+)\s*:\s*.*COMMAND=(?P<command>.*)")
_SECRET = re.compile(r"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization)\s*([=:])\s*([^\s;,]+)")
_SECURITY_CHANGE = re.compile(r"(?i)(CONFIG_CHANGE|security (?:configuration|policy) (?:changed|modified)|sshd_config|/etc/pam\.d/)")
_MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}

@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: str
    source: str
    event_type: str
    username: str | None
    source_ip: str | None
    host: str | None
    message: str
    severity: str = "info"
    def as_dict(self): return asdict(self)

def parse_line(line: str, year: int | None = None) -> Event | None:
    line = line.rstrip("\r\n")
    if not line or len(line) > MAX_LINE_LENGTH: return None
    m = _PREFIX.match(line)
    if not m: return None
    try:
        now = datetime.now(timezone.utc)
        stamp = datetime(int(year or now.year), _MONTHS[m["month"]], int(m["day"]), *map(int, m["time"].split(":")), tzinfo=timezone.utc)
    except (KeyError, ValueError): return None
    msg = m["message"]
    kind, user, ip, severity = "system", None, None, "info"
    match = _FAILED.search(msg) or _INVALID.search(msg)
    if _SECURITY_CHANGE.search(msg):
        kind, severity = "security_configuration_change", "warning"
    elif match:
        kind, user, ip, severity = "authentication_failure", match["user"], match["ip"], "warning"
    else:
        match = _ACCEPTED.search(msg)
        if match: kind, user, ip = "authentication_success", match["user"], match["ip"]
        else:
            match = _SUDO.search(msg)
            if match: kind, user, severity = "privilege_escalation", match["user"], "warning"
    if ip:
        try: ip = str(ipaddress.ip_address(ip))
        except ValueError: ip = None
    canonical = f"{stamp.isoformat()}|{m['host']}|{m['proc']}|{msg}"
    # Keep useful context while avoiding persistence of common inline credentials.
    safe_message = _SECRET.sub(lambda hit: f"{hit.group(1)}{hit.group(2)}[REDACTED]", msg)[:2048]
    return Event(hashlib.sha256(canonical.encode("utf-8", "replace")).hexdigest(), stamp.isoformat().replace("+00:00", "Z"), "linux_auth", kind, user, ip, m["host"], safe_message, severity)

def parse_jsonl_line(line: str) -> Event | None:
    if not line or len(line)>MAX_LINE_LENGTH: return None
    try:
        row=json.loads(line)
        moment=datetime.fromisoformat(str(row["timestamp"]).replace("Z","+00:00"))
        if moment.tzinfo is None: moment=moment.replace(tzinfo=timezone.utc)
        stamp=moment.astimezone(timezone.utc).isoformat().replace("+00:00","Z")
        event_type=str(row["event_type"]); source=str(row.get("source","jsonl"))
        if not event_type or len(event_type)>100 or len(source)>100: return None
        ip=row.get("source_ip")
        if ip:
            try: ip=str(ipaddress.ip_address(ip))
            except ValueError: return None
        message=_SECRET.sub(lambda hit:f"{hit.group(1)}{hit.group(2)}[REDACTED]",str(row.get("message","")))[:2048]
        uid=str(row.get("event_id") or hashlib.sha256(line.encode("utf-8","replace")).hexdigest())
        username=row.get("username"); host=row.get("host")
        if username is not None and not isinstance(username,str): return None
        if host is not None and not isinstance(host,str): return None
        return Event(uid[:128],stamp,source,event_type,username[:256] if username else None,ip,host[:256] if host else None,message,str(row.get("severity","info")).lower()[:16])
    except (KeyError,TypeError,ValueError,json.JSONDecodeError): return None

def read_events(path: str) -> Iterator[tuple[int, Event | None]]:
    parser=parse_jsonl_line if path.lower().endswith((".jsonl",".ndjson")) else parse_line
    with open(path, "r", encoding="utf-8", errors="replace") as stream:
        for n, line in enumerate(stream, 1): yield n, parser(line)
