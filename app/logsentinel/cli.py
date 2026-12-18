"""LogSentinel command line interface."""
import argparse, csv, json, sys, tomllib
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from . import __version__
from .events import read_events
from .engine import analyze
from .store import Store
from .windows_collector import collect_windows_security, collect_windows_system
from .collectors import collect_linux_journal
from .paths import default_database_path

def main():
    p=argparse.ArgumentParser(prog="logsentinel",description="Analyze local security logs")
    p.add_argument("--version",action="version",version=f"LogSentinel {__version__}")
    p.add_argument("--database",default=str(default_database_path()),help="SQLite database path (default: shared user data database)")
    p.add_argument("--config",default="config/config.toml",help="TOML rules configuration")
    sub=p.add_subparsers(dest="command",required=True)
    scan=sub.add_parser("scan",help="Analyze a local security log"); source=scan.add_mutually_exclusive_group(required=True); source.add_argument("--file"); source.add_argument("--source",choices=["linux-auth","linux-journal","windows-security","windows-system"]); scan.add_argument("--engine",choices=["auto","rust","python"],default="auto"); scan.add_argument("--batch-size",type=int,default=2000,help="Events per analysis batch"); scan.add_argument("--since",help="Only events at or after this ISO-8601 time"); scan.add_argument("--until",help="Only events before this ISO-8601 time"); scan.add_argument("--progress",action="store_true",help=argparse.SUPPRESS)
    al=sub.add_parser("alerts",help="View and update stored alerts"); al.add_argument("action",choices=["list","show","update"],nargs="?",default="list"); al.add_argument("alert_id",nargs="?"); al.add_argument("--severity"); al.add_argument("--username"); al.add_argument("--ip"); al.add_argument("--since"); al.add_argument("--until"); al.add_argument("--status",choices=["open","reviewed","ignored"])
    sub.add_parser("stats",help="Show local database statistics")
    ex=sub.add_parser("export",help="Export alerts as JSON or CSV"); ex.add_argument("--format",choices=["json","csv"],required=True); ex.add_argument("--output",required=True)
    db=sub.add_parser("db",help="Maintain the local database"); db.add_argument("action",choices=["backup","prune"]); db.add_argument("--output",help="Backup output path"); db.add_argument("--older-than-days",type=int,help="Remove events older than this many days"); db.add_argument("--backup",help="Create a backup before pruning")
    sub.add_parser("rules-validate",help="Validate the TOML rule settings")
    args=p.parse_args(); store=Store(args.database)
    scan_id=None; processed=0; generated=0; scan_success=False
    try:
        if args.command=="scan":
            scan_id=store.start_scan()
            settings={"threshold":5,"window_seconds":300}
            config_path=Path(args.config)
            if config_path.exists():
                with config_path.open("rb") as cf: settings.update(tomllib.load(cf).get("auth",{}))
            if type(settings["threshold"]) is not int or settings["threshold"]<1 or type(settings["window_seconds"]) is not int or settings["window_seconds"]<1: raise ValueError("auth threshold and window_seconds must be positive integers")
            if args.batch_size<1: raise ValueError("batch-size must be a positive integer")
            start=_parse_bound(args.since); end=_parse_bound(args.until)
            if start and end and start>=end: raise ValueError("--since must be earlier than --until")
            if args.file: source_events=_file_events(args.file)
            elif args.source=="linux-auth":
                source_path=next((f for f in (Path("/var/log/auth.log"),Path("/var/log/secure")) if f.is_file()),None)
                if source_path is None: raise OSError("No readable /var/log/auth.log or /var/log/secure found")
                source_events=_file_events(str(source_path))
            elif args.source=="linux-journal": source_events=collect_linux_journal(args.since,args.until)
            elif args.source=="windows-security": source_events=collect_windows_security(args.since,args.until)
            else: source_events=collect_windows_system(args.since,args.until)

            processed=0; inserted=0; bad=0; generated=0; carry=[]; batch=[]; targeted=defaultdict(dict); seen_correlation_groups=set(); shown_alerts=[]
            for event in source_events:
                if event is None: bad+=1; continue
                stamp=_parse_bound(event.timestamp)
                if start and stamp<start or end and stamp>=end: continue
                batch.append(event)
                if len(batch)>=args.batch_size:
                    count,new_alerts,carry=_process_batch(batch,carry,store,args.engine,settings,targeted,seen_correlation_groups)
                    processed+=len(batch); inserted+=count; generated+=len(new_alerts)
                    if args.progress: print(f"PROGRESS {processed}",file=sys.stderr,flush=True)
                    shown_alerts.extend(new_alerts[:max(0,20-len(shown_alerts))])
                    batch=[]
            if batch:
                count,new_alerts,carry=_process_batch(batch,carry,store,args.engine,settings,targeted,seen_correlation_groups)
                processed+=len(batch); inserted+=count; generated+=len(new_alerts)
                if args.progress: print(f"PROGRESS {processed}",file=sys.stderr,flush=True)
                shown_alerts.extend(new_alerts[:max(0,20-len(shown_alerts))])
            for representatives in targeted.values():
                if len(representatives)<3: continue
                alerts=[a for a in analyze(list(representatives.values()),args.engine,settings["threshold"],settings["window_seconds"]) if a["rule_id"]=="AUTH-003"]
                fresh=store.add_alerts(alerts); generated+=len(fresh)
                shown_alerts.extend(fresh[:max(0,20-len(shown_alerts))])
            print(f"LogSentinel {__version__} — анализ завершён")
            print(f"Распознано событий: {processed}; новых сохранено: {inserted}; некорректных строк пропущено: {bad}")
            print(f"Сигналов обнаружено: {generated}")
            if args.source=="windows-security" and processed==0:
                print("В Security журнале не найдено подходящих событий в заданном диапазоне. Проверьте доступ и при необходимости аудит Logon: auditpol /get /subcategory:\"Logon\".")
            for alert in shown_alerts: print(f"[{alert['severity'].upper()}] {alert['rule_id']} {alert['title']}")
            if generated>len(shown_alerts): print(f"Ещё сигналов: {generated-len(shown_alerts)} (полный список: alerts list)")
            scan_success=True
            return 0
        if args.command=="alerts":
            if args.action=="update":
                if not args.alert_id or not args.status: raise ValueError("alerts update requires ALERT_ID and --status")
                if not store.set_alert_status(args.alert_id,args.status): raise ValueError("alert not found")
                print(f"Сигнал обновлён: {args.status}")
                return 0
            if args.action=="show":
                if not args.alert_id: raise ValueError("alerts show requires an alert ID")
                rows=store.alerts()
                data=[a for a in rows if a["alert_uid"]==args.alert_id]
                if not data: print("Сигнал не найден.")
                else: print(json.dumps(data[0],ensure_ascii=False,indent=2))
                return 0
            data=store.alerts(args.severity,args.username,args.ip,args.since,args.until,args.status)
            if not data: print("Сигналов нет.")
            for a in data: print(f"[{a['severity'].upper()}] {a['rule_id']} {a['title']} — {a['created_at']}")
        elif args.command=="stats": print(json.dumps(store.stats(),ensure_ascii=False,indent=2))
        elif args.command=="rules-validate":
            with Path(args.config).open("rb") as cf: rules=tomllib.load(cf)
            auth=rules.get("auth",{})
            if type(auth.get("threshold",5)) is not int or auth.get("threshold",5)<1 or type(auth.get("window_seconds",300)) is not int or auth.get("window_seconds",300)<1: raise ValueError("auth threshold and window_seconds must be positive integers")
            print("Правила и настройки корректны.")
        elif args.command=="export":
            data=store.alerts(); target=Path(args.output)
            if args.format=="json": target.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding="utf-8")
            else:
                with target.open("w",encoding="utf-8-sig",newline="") as f:
                    w=csv.DictWriter(f,fieldnames=data[0].keys() if data else ["alert_uid","rule_id","title","severity","confidence","description","created_at","status"]); w.writeheader(); w.writerows(data)
            print(f"Экспортировано сигналов: {len(data)}")
        elif args.command=="db":
            if args.action=="backup":
                if not args.output: raise ValueError("db backup requires --output")
                if Path(args.output).expanduser().resolve()==Path(args.database).expanduser().resolve(): raise ValueError("backup path must differ from database path")
                store.backup(args.output); print(f"Резервная копия создана: {args.output}")
            else:
                if not args.older_than_days or not args.backup: raise ValueError("db prune requires --older-than-days and --backup")
                if Path(args.backup).expanduser().resolve()==Path(args.database).expanduser().resolve(): raise ValueError("backup path must differ from database path")
                store.backup(args.backup)
                result=store.prune_older_than(args.older_than_days)
                print(f"Резервная копия: {args.backup}; удалено событий: {result['events']}; сигналов: {result['alerts']}; запусков: {result['scan_runs']}; граница UTC: {result['cutoff']}")
    except (OSError,ValueError,RuntimeError,KeyError) as exc:
        print(f"Ошибка: {exc}",file=sys.stderr); return 2
    finally:
        if scan_id is not None: store.finish_scan(scan_id,processed,generated,"completed" if scan_success else "failed")
        store.close()
    return 0
def _file_events(path):
    for _,event in read_events(path): yield event

def _parse_bound(value):
    if not value: return None
    try:
        parsed=datetime.fromisoformat(value.replace("Z","+00:00"))
    except ValueError as exc: raise ValueError(f"invalid ISO-8601 time: {value}") from exc
    if parsed.tzinfo is None: raise ValueError("time must include a UTC offset, for example Z")
    return parsed

def _process_batch(batch,carry,store,engine,settings,targeted,seen_correlation_groups):
    threshold=settings["threshold"]; window=settings["window_seconds"]
    combined=list({e.event_id:e for e in (*carry,*batch)}.values())
    inserted=store.add_events(batch)
    for event in batch:
        if event.event_type=="authentication_failure" and event.source_ip and event.username and len(targeted[event.source_ip])<3:
            targeted[event.source_ip].setdefault(event.username,event)
    alerts=[a for a in analyze(combined,engine,threshold,window) if a["rule_id"]!="AUTH-003"]
    by_id={e.event_id:e for e in combined}; filtered=[]
    for alert in alerts:
        group=_correlation_group(alert,by_id,window)
        if group and group in seen_correlation_groups: continue
        if group: seen_correlation_groups.add(group)
        filtered.append(alert)
    fresh=store.add_alerts(filtered)
    return inserted,fresh,_retain_correlation_context(combined,threshold,window)

def _correlation_group(alert,events_by_id,window_seconds):
    rule=alert["rule_id"]
    if rule not in ("AUTH-001","AUTH-002"): return None
    related=[events_by_id[eid] for eid in alert["related_event_ids"] if eid in events_by_id]
    ip=next((e.source_ip for e in related if e.source_ip),"unknown")
    if rule=="AUTH-002":
        success=next((e for e in related if e.event_type=="authentication_success"),None)
        return f"{rule}:{success.event_id if success else ip}"
    times=[datetime.fromisoformat(e.timestamp.replace("Z","+00:00")) for e in related]
    bucket=int(max(times).timestamp())//window_seconds if times else 0
    return f"{rule}:{ip}:{bucket}"

def _retain_correlation_context(events,threshold,window_seconds):
    parsed=[]
    for event in events:
        if event.event_type!="authentication_failure" or not event.source_ip: continue
        try: stamp=datetime.fromisoformat(event.timestamp.replace("Z","+00:00"))
        except ValueError: continue
        parsed.append((stamp,event))
    if not parsed: return []
    cutoff=max(stamp for stamp,_ in parsed)-timedelta(seconds=window_seconds)
    recent=[(stamp,event) for stamp,event in parsed if stamp>=cutoff]
    by_ip=defaultdict(list); by_account=defaultdict(list)
    for stamp,event in recent:
        by_ip[event.source_ip].append((stamp,event))
        by_account[(event.source_ip,event.username)].append((stamp,event))
    keep=set()
    for rows in (*by_ip.values(),*by_account.values()): keep.update(event.event_id for _,event in rows[-threshold:])
    return [event for stamp,event in recent if event.event_id in keep]

if __name__=="__main__": raise SystemExit(main())
