"""Small deterministic ruleset for normalized Linux auth events."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib

def analyze(events, threshold=5, window_seconds=300):
    parsed=[]
    for e in events:
        try: parsed.append((datetime.fromisoformat(e.timestamp.replace("Z","+00:00")),e))
        except ValueError: continue
    parsed.sort(key=lambda row: row[0])
    alerts=[]
    def emit(rule,title,severity,confidence,description,related):
        ids=sorted(set(e.event_id for e in related))
        if not ids: return
        stamp=max(e.timestamp for e in related)
        key=rule+":"+":".join(ids)
        alerts.append({"alert_id":hashlib.sha256(key.encode()).hexdigest(),"rule_id":rule,"title":title,"severity":severity,"confidence":confidence,"description":description,"related_event_ids":ids,"created_at":stamp})
    failures=defaultdict(list)
    for ts,e in parsed:
        if e.event_type=="authentication_failure" and e.source_ip:
            failures[e.source_ip].append((ts,e))
        elif e.event_type=="authentication_success" and e.source_ip:
            prior=[x for t,x in failures[e.source_ip] if timedelta(0)<=ts-t<=timedelta(seconds=window_seconds) and (not x.username or x.username==e.username)]
            if len(prior)>=threshold: emit("AUTH-002","Successful login after repeated failures","high","medium",f"A successful login followed at least {threshold} failures for this account and IP within {window_seconds} seconds.",prior[-threshold:]+[e])
    for ip, rows in failures.items():
        for i,(ts,e) in enumerate(rows):
            window=[x for t,x in rows if ts-t<=timedelta(seconds=window_seconds) and t<=ts]
            if len(window)>=threshold:
                emit("AUTH-001","Multiple failed login attempts","high","medium",f"At least five authentication failures from {ip} occurred within five minutes.",window); break
        users={e.username for _,e in rows if e.username}
        if len(users)>=3:
            emit("AUTH-003","Multiple accounts targeted from one IP","medium","medium",f"Authentication failures from {ip} targeted {len(users)} accounts.",[e for _,e in rows])
    for _,e in parsed:
        if e.source=="windows_security" and e.event_type=="authentication_failure": emit("WIN-001","Windows failed logon event","low","medium","Windows Security recorded a failed logon (Event ID 4625).",[e])
        if e.source=="windows_security" and e.event_type=="authentication_success": emit("WIN-002","Windows successful logon event","info","low","Windows Security recorded a successful logon (Event ID 4624). Review account and logon type as needed.",[e])
        if e.event_type=="security_configuration_change": emit("SYS-001","Security configuration change","medium","low","A log entry indicates a security configuration change; verify that it was authorized.",[e])
        if e.event_type=="authentication_success" and e.username=="root": emit("AUTH-004","Direct root login","high","medium","A successful direct login to the root account was recorded.",[e])
        if e.event_type=="privilege_escalation": emit("AUTH-005","Privilege escalation command","medium","low","A sudo command was recorded; review its context and authorization.",[e])
    unique={a['alert_id']:a for a in alerts}
    return list(unique.values())
