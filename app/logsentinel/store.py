"""SQLite persistence with idempotent event import."""
import hashlib, sqlite3
from datetime import datetime, timezone
from pathlib import Path
from .events import Event

class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS events(event_uid TEXT PRIMARY KEY,timestamp TEXT NOT NULL,source TEXT NOT NULL,event_type TEXT NOT NULL,username TEXT,source_ip TEXT,host TEXT,severity TEXT NOT NULL,message TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_events_ip ON events(source_ip);
        CREATE INDEX IF NOT EXISTS idx_events_user ON events(username);
        CREATE TABLE IF NOT EXISTS alerts(alert_uid TEXT PRIMARY KEY,rule_id TEXT NOT NULL,title TEXT NOT NULL,severity TEXT NOT NULL,confidence TEXT NOT NULL,description TEXT NOT NULL,created_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'open');
        CREATE TABLE IF NOT EXISTS alert_events(alert_uid TEXT NOT NULL REFERENCES alerts(alert_uid),event_uid TEXT NOT NULL REFERENCES events(event_uid),PRIMARY KEY(alert_uid,event_uid));
        CREATE TABLE IF NOT EXISTS scan_runs(id INTEGER PRIMARY KEY,started_at TEXT NOT NULL,finished_at TEXT,events_processed INTEGER NOT NULL DEFAULT 0,alerts_generated INTEGER NOT NULL DEFAULT 0,status TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sources(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE,source_type TEXT NOT NULL,path TEXT,enabled INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL);
        CREATE TEMP TABLE IF NOT EXISTS current_scan_alerts(alert_uid TEXT PRIMARY KEY);
        """)
    def add_events(self, events):
        before=self.db.total_changes
        self.db.executemany("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?)", [(e.event_id,e.timestamp,e.source,e.event_type,e.username,e.source_ip,e.host,e.severity,e.message) for e in events])
        self.db.commit(); return self.db.total_changes-before
    def start_scan(self):
        self.db.execute("DELETE FROM current_scan_alerts")
        cur=self.db.execute("INSERT INTO scan_runs(started_at,status) VALUES(?, 'running')",(datetime.now(timezone.utc).isoformat().replace("+00:00","Z"),)); self.db.commit(); return cur.lastrowid
    def finish_scan(self, run_id, events_processed=0, alerts_generated=0, status="completed"):
        self.db.execute("UPDATE scan_runs SET finished_at=?,events_processed=?,alerts_generated=?,status=? WHERE id=?",(datetime.now(timezone.utc).isoformat().replace("+00:00","Z"),events_processed,alerts_generated,status,run_id)); self.db.commit()
    def add_alerts(self, alerts):
        fresh=[]
        for a in alerts:
            event_ids=sorted(set(a['related_event_ids']))
            alert_uid=hashlib.sha256((a['rule_id']+":"+":".join(event_ids)).encode()).hexdigest()
            cur=self.db.execute("INSERT OR IGNORE INTO current_scan_alerts VALUES(?)",(alert_uid,))
            if cur.rowcount==0: continue
            self.db.execute("INSERT OR IGNORE INTO alerts VALUES(?,?,?,?,?,?,?,'open')",(alert_uid,a['rule_id'],a['title'],a['severity'],a['confidence'],a['description'],a['created_at']))
            self.db.executemany("INSERT OR IGNORE INTO alert_events VALUES(?,?)",[(alert_uid,eid) for eid in event_ids])
            fresh.append(a)
        self.db.commit(); return fresh
    def alerts(self, severity=None, username=None, source_ip=None, since=None, until=None):
        q="SELECT DISTINCT a.*, group_concat(ae.event_uid) AS related_event_ids FROM alerts a LEFT JOIN alert_events ae ON ae.alert_uid=a.alert_uid LEFT JOIN events e ON e.event_uid=ae.event_uid"; args=[]; clauses=[]
        if severity: clauses.append("a.severity=?"); args.append(severity.lower())
        if username: clauses.append("e.username=?"); args.append(username)
        if source_ip: clauses.append("e.source_ip=?"); args.append(source_ip)
        if since: clauses.append("a.created_at>=?"); args.append(since)
        if until: clauses.append("a.created_at<=?"); args.append(until)
        if clauses: q+=" WHERE "+" AND ".join(clauses)
        q+=" GROUP BY a.alert_uid ORDER BY a.created_at DESC"
        result=[]
        for row in self.db.execute(q,args):
            item=dict(row)
            item["related_event_ids"]=(item.get("related_event_ids") or "").split(",") if item.get("related_event_ids") else []
            result.append(item)
        return result
    def stats(self): return {"events":self.db.execute("SELECT count(*) FROM events").fetchone()[0],"alerts":self.db.execute("SELECT count(*) FROM alerts").fetchone()[0],"by_type":dict(self.db.execute("SELECT event_type,count(*) FROM events GROUP BY event_type").fetchall())}
    def recent_alerts(self, limit=200):
        return [dict(row) for row in self.db.execute("""
        SELECT a.alert_uid,a.rule_id,a.title,a.severity,a.confidence,a.description,a.created_at,a.status,
               group_concat(DISTINCT e.username) AS usernames,group_concat(DISTINCT e.source_ip) AS source_ips
        FROM alerts a LEFT JOIN alert_events ae ON ae.alert_uid=a.alert_uid
        LEFT JOIN events e ON e.event_uid=ae.event_uid
        GROUP BY a.alert_uid ORDER BY a.created_at DESC LIMIT ?
        """,(max(1,min(int(limit),1000)),))]
    def close(self): self.db.close()
