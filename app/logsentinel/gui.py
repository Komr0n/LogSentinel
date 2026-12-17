"""Small cross-platform Tkinter desktop interface for LogSentinel."""
from __future__ import annotations
import ctypes
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import traceback
from datetime import datetime, timezone
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .store import Store

APP_DIR = Path(__file__).resolve().parents[1]
ROOT_DIR = APP_DIR.parent
ELEVATION_STATUS = ""
ELEVATED_BOOTSTRAP = r'''
import datetime, pathlib, runpy, sys, tempfile, traceback
log_path = pathlib.Path(tempfile.gettempdir()) / "LogSentinel-gui-startup.log"
def log(message):
    try:
        with log_path.open("a", encoding="utf-8") as stream:
            stream.write(f"{datetime.datetime.now(datetime.timezone.utc).isoformat()} {message}\n")
    except OSError:
        pass
project_app = pathlib.Path.cwd() / "app"
if project_app.is_dir():
    sys.path.insert(0, str(project_app.resolve()))
log(f"Elevated bootstrap entered; executable={sys.executable}; cwd={pathlib.Path.cwd()}; app={project_app}; app_exists={project_app.is_dir()}; sys.path={sys.path!r}; argv={sys.argv!r}")
sys.argv = ["logsentinel.gui", *sys.argv[1:]]
try:
    runpy.run_module("logsentinel.gui", run_name="__main__")
except SystemExit:
    raise
except BaseException:
    details = traceback.format_exc()
    log(f"Elevated bootstrap exception:\n{details}")
    try:
        import tkinter as tk
        from tkinter import messagebox
        window = tk.Tk()
        window.withdraw()
        messagebox.showerror("LogSentinel не запустился", f"{details}\n\nЖурнал: {log_path}", parent=window)
        window.destroy()
    except BaseException:
        log(f"Could not display startup error dialog:\n{traceback.format_exc()}")
'''


def _startup_log_path() -> Path:
    return Path(tempfile.gettempdir()) / "LogSentinel-gui-startup.log"


def _log_startup(message: str) -> None:
    try:
        with _startup_log_path().open("a", encoding="utf-8") as log:
            log.write(f"{datetime.now(timezone.utc).isoformat()} {message}\n")
    except OSError:
        pass


def available_sources(platform: str | None = None) -> list[tuple[str, str]]:
    platform = platform or sys.platform
    if platform == "win32":
        return [("Windows Security — входы 4624/4625", "windows-security"),
                ("Windows System — ошибки и предупреждения", "windows-system")]
    return [("Linux auth-файл", "linux-auth"), ("Linux systemd journal", "linux-journal")]


def is_windows_admin() -> bool:
    if sys.platform != "win32": return False
    try: return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError): return False


def data_directory() -> Path:
    if sys.platform == "win32":
        base=Path(os.environ.get("LOCALAPPDATA",Path.home()/"AppData"/"Local"))
    else:
        base=Path(os.environ.get("XDG_DATA_HOME",Path.home()/".local"/"share"))
    path=base/"LogSentinel"; path.mkdir(parents=True,exist_ok=True); return path


def request_windows_elevation() -> bool:
    """Relaunch the GUI with the normal UAC consent prompt; never bypass UAC."""
    global ELEVATION_STATUS
    if sys.platform != "win32" or is_windows_admin(): return False
    # Resolve relative PYTHONPATH values (for example, `app`) before handing
    # control to the elevated process. Its working directory can differ.
    old_pythonpath = os.environ.get("PYTHONPATH", "")
    paths = [str(APP_DIR)]
    for entry in old_pythonpath.split(os.pathsep):
        if entry:
            resolved = str(Path(entry).resolve())
            if resolved not in paths:
                paths.append(resolved)
    os.environ["PYTHONPATH"] = os.pathsep.join(paths)
    _log_startup(f"Requesting UAC; executable={sys.executable}; cwd={ROOT_DIR}; PYTHONPATH={os.environ['PYTHONPATH']}")
    try:
        executable=Path(sys.executable)
        windowed=executable.with_name("pythonw.exe")
        if executable.name.lower()=="python.exe" and windowed.is_file(): executable=windowed
        params=subprocess.list2cmdline(["-c",ELEVATED_BOOTSTRAP,*sys.argv[1:]])
        _log_startup(f"Launching elevated executable={executable}; parameters={params}")
        shell=ctypes.windll.shell32.ShellExecuteW
        shell.argtypes=(ctypes.c_void_p,ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_int)
        shell.restype=ctypes.c_void_p
        result=shell(None,"runas",str(executable),params,str(ROOT_DIR),1)
        code=int(result or 0)
        if code>32:
            ELEVATION_STATUS="UAC запрос принят; запускается повышенная копия."
            _log_startup(f"ShellExecuteW accepted elevated launch (code {code}).")
            return True
        ELEVATION_STATUS=f"Windows не подтвердил повышение прав (код {code})."
        _log_startup(ELEVATION_STATUS)
    except (AttributeError, OSError, TypeError, ValueError) as exc:
        ELEVATION_STATUS=f"Не удалось запросить UAC: {exc}"
        _log_startup(f"Elevation error: {traceback.format_exc()}")
    return False


class LogSentinelWindow:
    BG="#101820"; PANEL="#182530"; PANEL_ALT="#1d2d39"; TEXT="#edf4f7"; MUTED="#9db0bc"; ACCENT="#38c6a5"; RED="#ff7b72"
    def __init__(self, root: tk.Tk):
        self.root=root; self.root.title(f"LogSentinel {__version__}"); self.root.geometry("1120x760"); self.root.minsize(900,620); self.root.configure(bg=self.BG)
        self.db_path=data_directory()/"logsentinel.db"; self.messages: queue.Queue=queue.Queue(); self.source_by_label={label:source for label,source in available_sources()}
        self._style(); self._build(); self.refresh(); self.root.after(150,self._poll)

    def _style(self):
        style=ttk.Style(self.root); style.theme_use("clam")
        style.configure("TFrame",background=self.BG); style.configure("Panel.TFrame",background=self.PANEL)
        style.configure("TLabel",background=self.BG,foreground=self.TEXT,font=("Segoe UI",10))
        style.configure("Muted.TLabel",background=self.BG,foreground=self.MUTED,font=("Segoe UI",9))
        style.configure("Muted.Panel.TLabel",background=self.PANEL,foreground=self.MUTED,font=("Segoe UI",9))
        style.configure("Title.TLabel",font=("Segoe UI Semibold",22),foreground=self.TEXT)
        style.configure("Card.TLabel",background=self.PANEL,foreground=self.MUTED,font=("Segoe UI",9))
        style.configure("Value.TLabel",background=self.PANEL,foreground=self.TEXT,font=("Segoe UI Semibold",21))
        style.configure("TButton",background=self.PANEL_ALT,foreground=self.TEXT,font=("Segoe UI Semibold",10),padding=(13,9),borderwidth=0)
        style.map("TButton",background=[("active","#2b414f"),("disabled","#26343d")],foreground=[("disabled","#80909a")])
        style.configure("Accent.TButton",background=self.ACCENT,foreground="#09241f")
        style.map("Accent.TButton",background=[("active","#59d8bb")])
        style.configure("TCombobox",fieldbackground=self.PANEL_ALT,background=self.PANEL_ALT,foreground=self.TEXT,arrowcolor=self.TEXT,padding=7)
        style.map("TCombobox",fieldbackground=[("readonly",self.PANEL_ALT)],foreground=[("readonly",self.TEXT)])
        style.configure("Treeview",background=self.PANEL,fieldbackground=self.PANEL,foreground=self.TEXT,rowheight=34,borderwidth=0,font=("Segoe UI",9))
        style.configure("Treeview.Heading",background=self.PANEL_ALT,foreground=self.MUTED,font=("Segoe UI Semibold",9),padding=9,borderwidth=0)
        style.map("Treeview",background=[("selected","#275344")],foreground=[("selected",self.TEXT)])

    def _build(self):
        shell=ttk.Frame(self.root,padding=24); shell.pack(fill="both",expand=True)
        header=ttk.Frame(shell); header.pack(fill="x",pady=(0,20))
        ttk.Label(header,text="LogSentinel",style="Title.TLabel").pack(side="left")
        ttk.Label(header,text="Локальный анализ журналов безопасности",style="Muted.TLabel").pack(side="left",padx=(14,0),pady=(9,0))
        self.access=ttk.Label(header,text=self._access_label(),style="Muted.TLabel"); self.access.pack(side="right",pady=(9,0))

        controls=ttk.Frame(shell,style="Panel.TFrame",padding=16); controls.pack(fill="x",pady=(0,18))
        ttk.Label(controls,text="Источник для этой системы",style="Muted.Panel.TLabel").pack(side="left",padx=(0,10))
        self.source=ttk.Combobox(controls,state="readonly",width=42,values=list(self.source_by_label))
        if self.source_by_label: self.source.current(0)
        self.source.pack(side="left",padx=(0,10))
        self.scan_button=ttk.Button(controls,text="Сканировать",style="Accent.TButton",command=self.scan_source); self.scan_button.pack(side="left",padx=4)
        ttk.Button(controls,text="Выбрать файл…",command=self.choose_file).pack(side="left",padx=4)
        ttk.Button(controls,text="Экспорт…",command=self.export_report).pack(side="right",padx=4)
        ttk.Button(controls,text="Обновить",command=self.refresh).pack(side="right")

        cards=ttk.Frame(shell); cards.pack(fill="x",pady=(0,18))
        self.event_count=self._card(cards,"СОБЫТИЯ"); self.alert_count=self._card(cards,"СИГНАЛЫ"); self.db_location=self._card(cards,"ЛОКАЛЬНАЯ БАЗА",f"…\\LogSentinel\\{self.db_path.name}")
        self.db_location.configure(font=("Consolas",12))
        ttk.Label(shell,text="Последние сигналы",font=("Segoe UI Semibold",13)).pack(anchor="w",pady=(0,9))
        table_panel=ttk.Frame(shell,style="Panel.TFrame",padding=10); table_panel.pack(fill="both",expand=True)
        cols=("severity","rule","title","username","ip","created")
        self.table=ttk.Treeview(table_panel,columns=cols,show="headings",selectmode="browse")
        for column,title,width,anchor in (("severity","РИСК",90,"center"),("rule","ПРАВИЛО",105,"w"),("title","СИГНАЛ",300,"w"),("username","ПОЛЬЗОВАТЕЛЬ",140,"w"),("ip","IP",130,"w"),("created","ВРЕМЯ UTC",185,"w")):
            self.table.heading(column,text=title); self.table.column(column,width=width,anchor=anchor,stretch=column=="title")
        self.table.tag_configure("high",foreground="#ff9a90"); self.table.tag_configure("medium",foreground="#ffd27a"); self.table.tag_configure("info",foreground="#a9c2d0")
        scrollbar=ttk.Scrollbar(table_panel,orient="vertical",command=self.table.yview); self.table.configure(yscrollcommand=scrollbar.set)
        self.table.pack(side="left",fill="both",expand=True); scrollbar.pack(side="right",fill="y")
        self.table.bind("<Double-1>",self.show_selected)
        footer=ttk.Frame(shell); footer.pack(fill="x",pady=(12,0))
        self.status=ttk.Label(footer,text="Готово",style="Muted.TLabel"); self.status.pack(side="left")
        ttk.Label(footer,text="Данные остаются на этом компьютере",style="Muted.TLabel").pack(side="right")

    def _card(self,parent,title,value="0"):
        frame=ttk.Frame(parent,style="Panel.TFrame",padding=(16,13)); frame.pack(side="left",fill="both",expand=True,padx=(0,10))
        ttk.Label(frame,text=title,style="Card.TLabel").pack(anchor="w")
        label=ttk.Label(frame,text=value,style="Value.TLabel"); label.pack(anchor="w",pady=(5,0)); return label

    def _access_label(self):
        if sys.platform=="win32": return "● Администратор" if is_windows_admin() else "● Обычный доступ"
        return "● root" if hasattr(os,"geteuid") and os.geteuid()==0 else "● Пользователь"

    def refresh(self):
        store=Store(str(self.db_path))
        try:
            stats=store.stats(); alerts=store.recent_alerts(200)
        finally: store.close()
        self.event_count.configure(text=f"{stats['events']:,}"); self.alert_count.configure(text=f"{stats['alerts']:,}")
        for item in self.table.get_children(): self.table.delete(item)
        self.rows={}
        for alert in alerts:
            values=(alert["severity"].upper(),alert["rule_id"],alert["title"],alert.get("usernames") or "—",alert.get("source_ips") or "—",alert["created_at"].replace("T"," ").replace("Z",""))
            self.table.insert("","end",iid=alert["alert_uid"],values=values,tags=(alert["severity"].lower(),)); self.rows[alert["alert_uid"]]=alert
        if not alerts: self.status.configure(text=f"Сохранённых сигналов пока нет. В базе событий: {stats['events']:,}.")
        else: self.status.configure(text=f"Показаны последние {len(alerts)} сигналов.")

    def scan_source(self):
        label=self.source.get()
        if not label: return
        if sys.platform=="win32" and not is_windows_admin() and self.source_by_label[label]=="windows-security":
            messagebox.showwarning("Нужны права администратора","Для Windows Security откройте LogSentinel через подтверждение UAC. Можно выбрать файл журнала без повышения прав.")
            return
        self._scan(["--source",self.source_by_label[label]])

    def choose_file(self):
        path=filedialog.askopenfilename(title="Выберите журнал",filetypes=[("Журналы","*.log *.txt *.csv *.jsonl *.ndjson"),("Все файлы","*.*")])
        if path: self._scan(["--file",path])

    def export_report(self):
        path=filedialog.asksaveasfilename(title="Экспортировать сигналы",defaultextension=".json",filetypes=[("JSON","*.json"),("CSV","*.csv")])
        if not path: return
        fmt="csv" if path.lower().endswith(".csv") else "json"
        self.status.configure(text="Создаю экспорт…")
        def worker():
            env=os.environ.copy(); env["PYTHONPATH"]=str(APP_DIR)+(os.pathsep+env["PYTHONPATH"] if env.get("PYTHONPATH") else ""); env["PYTHONUTF8"]="1"
            cmd=[sys.executable,"-m","logsentinel.cli","--database",str(self.db_path),"export","--format",fmt,"--output",path]
            try:
                result=subprocess.run(cmd,cwd=ROOT_DIR,env=env,capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=300)
                self.messages.put(("export",result.returncode,result.stdout,result.stderr,path))
            except (OSError,subprocess.SubprocessError) as exc: self.messages.put(("export",2,"",str(exc),path))
        threading.Thread(target=worker,daemon=True).start()

    def _scan(self,source_args):
        self.scan_button.configure(state="disabled"); self.status.configure(text="Сканирование…")
        def worker():
            env=os.environ.copy(); env["PYTHONPATH"]=str(APP_DIR)+(os.pathsep+env["PYTHONPATH"] if env.get("PYTHONPATH") else ""); env["PYTHONUTF8"]="1"
            config=ROOT_DIR/"config"/"config.toml"
            cmd=[sys.executable,"-m","logsentinel.cli","--database",str(self.db_path)]
            if config.exists(): cmd.extend(["--config",str(config)])
            cmd.extend(["scan",*source_args,"--engine","auto"])
            try:
                result=subprocess.run(cmd,cwd=ROOT_DIR,env=env,capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=1800)
                self.messages.put(("scan",result.returncode,result.stdout,result.stderr,None))
            except (OSError,subprocess.SubprocessError) as exc: self.messages.put(("scan",2,"",str(exc),None))
        threading.Thread(target=worker,daemon=True).start()

    def _poll(self):
        try:
            kind,code,out,err,target=self.messages.get_nowait()
            if kind=="scan": self.scan_button.configure(state="normal")
            if code==0 and kind=="scan":
                self.status.configure(text=out.strip().splitlines()[-1] if out.strip() else "Сканирование завершено")
                self.refresh()
            elif code==0:
                self.status.configure(text=f"Экспорт сохранён: {target}")
                messagebox.showinfo("Экспорт завершён",f"Сигналы сохранены в файл:\n{target}")
            else:
                self.status.configure(text="Операция завершилась с ошибкой")
                messagebox.showerror("LogSentinel",(err or out).strip()[-3000:])
        except queue.Empty: pass
        self.root.after(150,self._poll)

    def show_selected(self,_event=None):
        selected=self.table.selection()
        if not selected: return
        row=self.rows.get(selected[0])
        if row:
            text=f"{row['title']}\n\nПравило: {row['rule_id']}\nРиск: {row['severity']}\nУверенность: {row['confidence']}\nВремя: {row['created_at']}\n\n{row['description']}\n\nСобытия: {row.get('related_event_ids') or '—'}"
            messagebox.showinfo("Подробности сигнала",text)


def main():
    _log_startup(f"Starting GUI; platform={sys.platform}; executable={sys.executable}; cwd={Path.cwd()}; admin={is_windows_admin()}")
    if sys.platform=="win32" and not is_windows_admin():
        if request_windows_elevation(): return 0
    try:
        root=tk.Tk(); LogSentinelWindow(root)
        _log_startup("Tk window initialized successfully.")
    except Exception:
        details=traceback.format_exc()
        _log_startup(f"GUI startup exception:\n{details}")
        try:
            fallback=tk.Tk(); fallback.withdraw()
            messagebox.showerror("LogSentinel не запустился",f"{details}\n\nЖурнал запуска: {_startup_log_path()}",parent=fallback)
            fallback.destroy()
        except Exception:
            pass
        return 1
    if sys.platform=="win32" and not is_windows_admin():
        detail=ELEVATION_STATUS or "Запустите приложение с подтверждением UAC."
        warning=f"{detail}\n\nАнализ файлов доступен; чтение Windows Security потребует запуска с правами администратора."
        root.after(500,lambda: messagebox.showwarning("Ограниченный доступ",warning))
    root.mainloop(); return 0

if __name__=="__main__": raise SystemExit(main())
