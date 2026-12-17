"""LogSentinel command line interface."""
import argparse, csv, json, sys, tomllib
from pathlib import Path
from . import __version__
from .events import read_events
from .engine import analyze
from .store import Store
from .windows_collector import collect_windows_security

def main():
    p=argparse.ArgumentParser(prog="logsentinel",description="Analyze local security logs")
    p.add_argument("--version",action="version",version=f"LogSentinel {__version__}")
    p.add_argument("--database",default="logsentinel.db",help="SQLite database path (default: ./logsentinel.db)")
    p.add_argument("--config",default="config/config.toml",help="TOML rules configuration")
    sub=p.add_subparsers(dest="command",required=True)
    scan=sub.add_parser("scan",help="Analyze a local security log"); source=scan.add_mutually_exclusive_group(required=True); source.add_argument("--file"); source.add_argument("--source",choices=["linux-auth","windows-security"]); scan.add_argument("--engine",choices=["auto","rust","python"],default="auto")
    al=sub.add_parser("alerts",help="View stored alerts"); al.add_argument("action",choices=["list","show"],nargs="?",default="list"); al.add_argument("alert_id",nargs="?"); al.add_argument("--severity"); al.add_argument("--username"); al.add_argument("--ip"); al.add_argument("--since"); al.add_argument("--until")
    sub.add_parser("stats",help="Show local database statistics")
    ex=sub.add_parser("export",help="Export alerts as JSON or CSV"); ex.add_argument("--format",choices=["json","csv"],required=True); ex.add_argument("--output",required=True)
    sub.add_parser("rules-validate",help="Validate the TOML rule settings")
    args=p.parse_args(); store=Store(args.database)
    scan_id=None; processed=0; generated=0; scan_success=False
    try:
        if args.command=="scan":
            scan_id=store.start_scan()
            events=[]; bad=0
            if args.file:
                for _,event in read_events(args.file):
                    if event is None: bad+=1
                    else: events.append(event)
            elif args.source=="linux-auth":
                candidates=[Path("/var/log/auth.log"),Path("/var/log/secure")]
                source_path=next((f for f in candidates if f.is_file()),None)
                if source_path is None: raise OSError("No readable /var/log/auth.log or /var/log/secure found")
                for _,event in read_events(str(source_path)):
                    if event is None: bad+=1
                    else: events.append(event)
            else:
                events=list(collect_windows_security())
            settings={"threshold":5,"window_seconds":300}
            config_path=Path(args.config)
            if config_path.exists():
                with config_path.open("rb") as cf: settings.update(tomllib.load(cf).get("auth",{}))
            if not isinstance(settings["threshold"],int) or settings["threshold"]<1 or not isinstance(settings["window_seconds"],int) or settings["window_seconds"]<1: raise ValueError("auth threshold and window_seconds must be positive integers")
            processed=len(events); inserted=store.add_events(events); alerts=analyze(events,args.engine,settings["threshold"],settings["window_seconds"]); store.add_alerts(alerts); generated=len(alerts)
            print(f"LogSentinel {__version__} — анализ завершён")
            print(f"Распознано событий: {len(events)}; новых сохранено: {inserted}; некорректных строк пропущено: {bad}")
            print(f"Сигналов обнаружено: {len(alerts)}")
            for a in alerts: print(f"[{a['severity'].upper()}] {a['rule_id']} {a['title']}")
            scan_success=True
            return 0
        if args.command=="alerts":
            if args.action=="show":
                if not args.alert_id: raise ValueError("alerts show requires an alert ID")
                rows=store.alerts()
                data=[a for a in rows if a["alert_uid"]==args.alert_id]
                if not data: print("Сигнал не найден.")
                else: print(json.dumps(data[0],ensure_ascii=False,indent=2))
                return 0
            data=store.alerts(args.severity,args.username,args.ip,args.since,args.until)
            if not data: print("Сигналов нет.")
            for a in data: print(f"[{a['severity'].upper()}] {a['rule_id']} {a['title']} — {a['created_at']}")
        elif args.command=="stats": print(json.dumps(store.stats(),ensure_ascii=False,indent=2))
        elif args.command=="rules-validate":
            with Path(args.config).open("rb") as cf: rules=tomllib.load(cf)
            auth=rules.get("auth",{})
            if not isinstance(auth.get("threshold",5),int) or auth.get("threshold",5)<1 or not isinstance(auth.get("window_seconds",300),int) or auth.get("window_seconds",300)<1: raise ValueError("auth threshold and window_seconds must be positive integers")
            print("Правила и настройки корректны.")
        elif args.command=="export":
            data=store.alerts(); target=Path(args.output)
            if args.format=="json": target.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding="utf-8")
            else:
                with target.open("w",encoding="utf-8-sig",newline="") as f:
                    w=csv.DictWriter(f,fieldnames=data[0].keys() if data else ["alert_uid","rule_id","title","severity","confidence","description","created_at","status"]); w.writeheader(); w.writerows(data)
            print(f"Экспортировано сигналов: {len(data)}")
    except (OSError,ValueError,RuntimeError,KeyError) as exc:
        print(f"Ошибка: {exc}",file=sys.stderr); return 2
    finally:
        if scan_id is not None: store.finish_scan(scan_id,processed,generated,"completed" if scan_success else "failed")
        store.close()
    return 0
if __name__=="__main__": raise SystemExit(main())
