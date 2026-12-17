"""JSONL bridge for the Rust analyzer."""
import json, os, subprocess
from pathlib import Path
from .analyzer import analyze as python_analyze

ROOT=Path(__file__).resolve().parents[2]
def analyze(events, engine="auto", threshold=5, window_seconds=300):
    suffix=".exe" if os.name=="nt" else ""
    candidates=[ROOT/"engine-rust"/"target"/f"release/logsentinel-engine{suffix}",ROOT/"engine-rust"/"target"/f"debug/logsentinel-engine{suffix}"]
    binary=next((candidate for candidate in candidates if candidate.is_file()),candidates[0])
    if engine=="python" or not binary.exists():
        return python_analyze(events,threshold,window_seconds)
    if engine not in ("auto","rust"): raise ValueError("engine must be auto, rust, or python")
    env=os.environ.copy(); env["LOGSENTINEL_THRESHOLD"]=str(threshold); env["LOGSENTINEL_WINDOW_SECONDS"]=str(window_seconds)
    proc=subprocess.run([str(binary)],input="".join(json.dumps(e.as_dict(),separators=(",",":"))+"\n" for e in events),text=True,capture_output=True,check=False,env=env)
    if proc.returncode: raise RuntimeError(f"Rust engine failed: {proc.stderr.strip()}")
    try: return json.loads(proc.stdout)
    except json.JSONDecodeError as exc: raise RuntimeError("Rust engine returned invalid JSON") from exc
