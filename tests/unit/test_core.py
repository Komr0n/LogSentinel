import tempfile
import unittest
from pathlib import Path
import sys
from collections import defaultdict
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "app"))
from logsentinel.events import parse_line, parse_jsonl_line, parse_windows_csv_row
from logsentinel.analyzer import analyze
from logsentinel.store import Store
from logsentinel.cli import _process_batch
from logsentinel.windows_collector import collect_windows_security, collect_windows_system
from logsentinel.collectors import parse_journal_record
from logsentinel.gui import available_sources
from logsentinel.paths import default_database_path, set_default_database_path
from logsentinel.cli import _parse_bound

class ParserTests(unittest.TestCase):
    def test_failure_is_normalized_and_ip_validated(self):
        event=parse_line("Dec 15 10:00:00 host sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2",2026)
        self.assertEqual(event.event_type,"authentication_failure")
        self.assertEqual(event.source_ip,"192.0.2.1")
    def test_malformed_and_oversized_lines_are_ignored(self):
        self.assertIsNone(parse_line("not a syslog event"))
        self.assertIsNone(parse_line("x"*17000))
    def test_jsonl_is_validated_and_secrets_are_redacted(self):
        event=parse_jsonl_line('{"timestamp":"2026-12-15T10:00:00Z","event_type":"authentication_failure","message":"token=abc123","source_ip":"192.0.2.9"}')
        self.assertEqual(event.message,"token=[REDACTED]")
        self.assertIsNone(parse_jsonl_line('{"timestamp":"bad","event_type":"test"}'))
    def test_security_change_is_classified(self):
        event=parse_line("Dec 15 10:00:00 host audit[9]: CONFIG_CHANGE detected",2026)
        self.assertEqual(event.event_type,"security_configuration_change")
    def test_windows_export_csv_maps_4625(self):
        event=parse_windows_csv_row({"TimeCreated":"2026-12-15T10:00:00Z","EventID":"4625","TargetUserName":"demo","IpAddress":"192.0.2.8"})
        self.assertEqual(event.source,"windows_security")
        self.assertEqual(event.source_ip,"192.0.2.8")
        self.assertEqual(event.event_type,"authentication_failure")
    def test_windows_csv_maps_log_clear_and_logon_type(self):
        cleared=parse_windows_csv_row({"TimeCreated":"2026-12-15T10:00:00Z","EventID":"1102","SubjectUserName":"admin"})
        rdp=parse_windows_csv_row({"TimeCreated":"2026-12-15T10:00:00Z","EventID":"4624","TargetUserName":"demo","LogonType":"10"})
        self.assertEqual(cleared.event_type,"security_log_cleared")
        self.assertIn("logon_type=10",rdp.message)

class DetectionTests(unittest.TestCase):
    def make(self, minute, second, kind, user="admin", ip="192.0.2.1"):
        t=f"2026-12-15T10:{minute:02d}:{second:02d}+00:00"
        line=f"Dec 15 10:{minute:02d}:{second:02d} host sshd[1]: "
        if kind=="authentication_failure": line+=f"Failed password for {user} from {ip} port 22 ssh2"
        elif kind=="authentication_success": line+=f"Accepted publickey for {user} from {ip} port 22 ssh2"
        return parse_line(line,2026)
    def test_brute_force_and_following_success(self):
        events=[self.make((i*30)//60,(i*30)%60,"authentication_failure") for i in range(5)]
        events.append(self.make(3,0,"authentication_success"))
        rules={a["rule_id"] for a in analyze(events)}
        self.assertIn("AUTH-001",rules); self.assertIn("AUTH-002",rules)
    def test_one_failure_does_not_alert(self):
        self.assertEqual(analyze([self.make(0,0,"authentication_failure")]),[])
    def test_windows_event_id_rules_are_distinct(self):
        event=self.make(0,0,"authentication_failure")
        from dataclasses import replace
        event=replace(event,source="windows_security")
        self.assertIn("WIN-001",{a["rule_id"] for a in analyze([event])})
    def test_windows_security_log_clear_and_remote_logon_rules(self):
        from dataclasses import replace
        login=replace(self.make(0,0,"authentication_success"),source="windows_security",message="Windows Security event 4624; logon_type=10")
        cleared=replace(login,event_id="cleared",event_type="security_log_cleared",message="Windows Security event 1102")
        rules={a["rule_id"] for a in analyze([login,cleared])}
        self.assertIn("WIN-003",rules); self.assertIn("WIN-006",rules)
    def test_failures_from_different_ips_do_not_combine(self):
        events=[self.make(0,i,"authentication_failure",ip=f"192.0.2.{i+1}") for i in range(5)]
        self.assertNotIn("AUTH-001",{a["rule_id"] for a in analyze(events)})
    def test_batch_boundaries_keep_context_and_allow_later_brute_force_wave(self):
        events=[]
        for start in (0,600):
            for i in range(5):
                seconds=start+i*30; minute=seconds//60; second=seconds%60
                events.append(parse_line(f"Dec 15 10:{minute:02d}:{second:02d} host sshd[1]: Failed password for admin from 192.0.2.1 port {start+i} ssh2",2026))
        with tempfile.TemporaryDirectory() as td:
            db=Store(str(Path(td)/"batch.db")); carry=[]; targets=defaultdict(dict); found=[]; seen=set(); db.start_scan()
            for offset in range(0,len(events),2):
                _,alerts,carry=_process_batch(events[offset:offset+2],carry,db,"python",{"threshold":5,"window_seconds":300},targets,seen)
                found.extend(alerts)
            self.assertEqual(sum(a["rule_id"]=="AUTH-001" for a in found),2)
            db.close()

class WindowsAdapterTests(unittest.TestCase):
    def test_security_collector_normalizes_powershell_records(self):
        row={"Id":4625,"Time":"2026-12-15T10:00:00.0000000Z","Host":"demo-host","Data":{"TargetUserName":"demo","IpAddress":"192.0.2.7","LogonType":"3"}}
        with patch("logsentinel.windows_collector._powershell_rows",return_value=iter([row])):
            event=next(collect_windows_security())
        self.assertEqual(event.source,"windows_security")
        self.assertEqual(event.source_ip,"192.0.2.7")
        self.assertEqual(event.event_type,"authentication_failure")
    def test_system_collector_keeps_event_metadata_without_raw_message(self):
        row={"Id":41,"Time":"2026-12-15T10:00:00Z","Host":"demo-host","Provider":"Kernel-Power","Level":"Critical"}
        with patch("logsentinel.windows_collector._powershell_rows",return_value=iter([row])):
            event=next(collect_windows_system())
        self.assertEqual(event.source,"windows_system")
        self.assertEqual(event.severity,"critical")
        self.assertNotIn("Message",event.message)

class JournalAdapterTests(unittest.TestCase):
    def test_journal_json_record_is_normalized(self):
        from datetime import datetime, timezone
        micros=int(datetime(2026,12,15,10,0,tzinfo=timezone.utc).timestamp()*1_000_000)
        event=parse_journal_record({"__REALTIME_TIMESTAMP":str(micros),"__CURSOR":"cursor-1","_HOSTNAME":"demo","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Failed password for admin from 192.0.2.4 port 22 ssh2"})
        self.assertEqual(event.source,"linux_journal")
        self.assertEqual(event.event_type,"authentication_failure")
        self.assertEqual(event.source_ip,"192.0.2.4")

class GuiPlatformTests(unittest.TestCase):
    def test_sources_are_scoped_to_operating_system(self):
        windows=[source for _,source in available_sources("win32")]
        linux=[source for _,source in available_sources("linux")]
        self.assertIn("windows-security",windows); self.assertIn("windows-system",windows)
        self.assertTrue(all(source.startswith("windows-") for source in windows))
        self.assertIn("linux-auth",linux); self.assertIn("linux-journal",linux)
        self.assertTrue(all(source.startswith("linux-") for source in linux))
    def test_shared_database_override_is_persisted_for_cli_and_gui(self):
        import os
        with tempfile.TemporaryDirectory() as td, patch("logsentinel.paths.data_directory",return_value=Path(td)), patch.dict(os.environ,{"LOGSENTINEL_DATABASE":""}):
            selected=Path(td)/"custom"/"shared.sqlite3"
            self.assertEqual(set_default_database_path(selected),selected.resolve())
            self.assertEqual(default_database_path(),selected.resolve())

class DateRangeTests(unittest.TestCase):
    def test_iso_bounds_require_timezone_and_normalize_offsets(self):
        self.assertEqual(_parse_bound("2026-12-15T10:00:00+02:00").isoformat(),"2026-12-15T10:00:00+02:00")
        with self.assertRaises(ValueError): _parse_bound("2026-12-15T10:00:00")

class StoreTests(unittest.TestCase):
    def test_event_import_is_idempotent(self):
        event=parse_line("Dec 15 10:00:00 host sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2",2026)
        with tempfile.TemporaryDirectory() as td:
            db=Store(str(Path(td)/"events.db"))
            self.assertEqual(db.add_events([event]),1); self.assertEqual(db.add_events([event]),0)
            alert={"alert_id":"temporary","rule_id":"AUTH-001","title":"test","severity":"high","confidence":"medium","description":"test","created_at":event.timestamp,"related_event_ids":[event.event_id]}
            db.add_alerts([alert]); db.add_alerts([alert])
            self.assertEqual(len(db.alerts()),1)
            self.assertEqual(db.alerts()[0]["related_event_ids"],[event.event_id])
            db.close()
    def test_alert_status_filter_backup_and_prune(self):
        event=parse_line("Dec 15 10:00:00 host sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2",2000)
        with tempfile.TemporaryDirectory() as td:
            db=Store(str(Path(td)/"events.db")); db.add_events([event])
            alert={"alert_id":"x","rule_id":"AUTH-001","title":"test","severity":"high","confidence":"medium","description":"test","created_at":event.timestamp,"related_event_ids":[event.event_id]}
            db.add_alerts([alert]); uid=db.alerts()[0]["alert_uid"]
            self.assertTrue(db.set_alert_status(uid,"reviewed"))
            self.assertEqual(db.recent_alerts(status="reviewed")[0]["status"],"reviewed")
            self.assertEqual(len(db.recent_alerts(since="1999-01-01T00:00:00Z",until="2001-01-01T00:00:00Z")),1)
            db.backup(Path(td)/"backup.db")
            copied=Store(str(Path(td)/"backup.db")); self.assertEqual(copied.stats()["events"],1); copied.close()
            result=db.prune_older_than(1)
            self.assertEqual(result["events"],1); self.assertEqual(db.stats()["alerts"],0)
            db.close()

if __name__=="__main__": unittest.main()
