"""Audit trail: one JSON line per high-level event (phone added, IP, stage 1/2, completed, deleted, sign-ins...).

audit.jsonl is append-only, kept across updates, and read back for the Audit log page / CSV export.
"""
import csv
import io
import json
import threading
import time
from pathlib import Path

F = Path(__file__).parent / "audit.jsonl"
_lock = threading.Lock()
MAX_LINES = 20000
KEEP_LINES = 10000


def add(ev, text, mac="", model="", user="system"):
    rec = dict(t=int(time.time()), ev=ev, mac=mac, model=model, user=user or "system", text=text)
    try:
        with _lock, F.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except Exception as e:           # auditing must never break an upgrade
        print("audit write failed:", e)


def read(limit=500):
    """Newest first."""
    try:
        with _lock:
            lines = F.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    out = []
    for ln in reversed(lines[-max(1, min(limit, MAX_LINES)):]):
        try:
            out.append(json.loads(ln))
        except Exception:
            pass
    return out


def trim():
    try:
        with _lock:
            lines = F.read_text(encoding="utf-8").splitlines()
            if len(lines) > MAX_LINES:
                F.write_text("\n".join(lines[-KEEP_LINES:]) + "\n", encoding="utf-8")
    except Exception:
        pass


def stamp(t):
    """DD-MMM-YY : HH:MM AM/PM (server local time)."""
    return time.strftime("%d-%b-%y : %I:%M %p", time.localtime(t))


def to_csv(limit=MAX_LINES):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Time", "Phone (MAC)", "Model", "Event", "Details", "By"])
    for r in read(limit):
        w.writerow([stamp(r["t"]), r.get("mac", ""), r.get("model", ""), r["ev"], r["text"], r.get("user", "")])
    return buf.getvalue()
