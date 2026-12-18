"""Streaming adapters for local system journal sources."""
import hashlib
import json
import subprocess
import tempfile
from datetime import datetime, timezone
from .events import Event, MAX_LINE_LENGTH, parse_line

def collect_linux_journal(since=None,until=None):
    """Yield normalized events from journalctl JSON output without shell expansion."""
    with tempfile.TemporaryFile(mode="w+t",encoding="utf-8") as errors:
        command=["journalctl","--output=json","--no-pager","--all"]
        if since: command.extend(["--since",since])
        if until: command.extend(["--until",until])
        try: proc=subprocess.Popen(command,text=True,stdout=subprocess.PIPE,stderr=errors)
        except OSError as exc: raise RuntimeError("journalctl is unavailable") from exc
        assert proc.stdout is not None
        for line in proc.stdout:
            if len(line)>MAX_LINE_LENGTH: continue
            try: row=json.loads(line)
            except json.JSONDecodeError: continue
            event=parse_journal_record(row)
            if event: yield event
        if proc.wait()!=0:
            errors.seek(0); detail=errors.read()[-1000:]
            raise RuntimeError(f"journalctl failed; check that systemd journal is available and readable. {detail}")

def parse_journal_record(row):
    try:
        micros=int(row["__REALTIME_TIMESTAMP"]); stamp=datetime.fromtimestamp(micros/1_000_000,timezone.utc)
        host=str(row.get("_HOSTNAME","localhost"))[:255]; proc_name=str(row.get("SYSLOG_IDENTIFIER",row.get("_COMM","system")))[:128]
        message=row.get("MESSAGE","")
        if isinstance(message,list): message=bytes(message).decode("utf-8","replace")
        if not isinstance(message,str): message=str(message)
        line=f"{stamp:%b} {stamp.day} {stamp:%H:%M:%S} {host} {proc_name}: {message}"
        event=parse_line(line,stamp.year)
        if not event: return None
        cursor=str(row.get("__CURSOR", "")); uid=hashlib.sha256((cursor or line).encode("utf-8","replace")).hexdigest()
        return Event(uid,event.timestamp,"linux_journal",event.event_type,event.username,event.source_ip,event.host,event.message,event.severity)
    except (KeyError,TypeError,ValueError,OverflowError): return None
