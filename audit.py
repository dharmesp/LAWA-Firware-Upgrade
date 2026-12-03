"""Audit trail: one JSON line per high-level event (phone added, IP, stage 1/2, completed, deleted, sign-ins...).

audit.jsonl is append-only, kept across updates, and read back for the Audit log page / CSV export.
Only the last KEEP_DAYS days are kept; older entries are purged automatically.
"""
import csv
import io
import json
import threading
import time
from pathlib import Path

F = Path(__file__).parent / "audit.jsonl"
_lock = threading.Lock()
MAX_LINES = 20000                # safety cap on file size
KEEP_DAYS = 7                    # entries older than this are purged
_last_trim = [0.0]


def add(ev, text, mac="", model="", user="system", owner=""):
    rec = dict(t=int(time.time()), ev=ev, mac=mac, model=model, user=user or "system", text=text, owner=owner or "")
    try:
        with _lock, F.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except Exception as e:           # auditing must never break an upgrade
        print("audit write failed:", e)
    if time.time() - _last_trim[0] > 3600:      # purge old entries about once an hour while running
        trim()


def mine(r, who):
    """Does this entry belong to user `who`? (their phone, or something they did themselves)"""
    w = (who or "").lower()
    return (r.get("owner") or "").lower() == w or (r.get("user") or "").lower() == w


def read(limit=500, who=None):
    """Newest first, last KEEP_DAYS days only. With `who`, only that user's entries (their phones and their own actions)."""
    try:
        with _lock:
            lines = F.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    limit = max(1, min(limit, MAX_LINES))
    out = []
    cut = time.time() - KEEP_DAYS * 86400
    for ln in reversed(lines if who else lines[-limit:]):
        try:
            r = json.loads(ln)
        except Exception:
            continue
        if r.get("t", 0) >= cut and (not who or mine(r, who)):
            out.append(r)
            if len(out) >= limit:
                break
    return out


def trim():
    """Purge entries older than KEEP_DAYS (and cap the file size as a safety net)."""
    _last_trim[0] = time.time()
    try:
        with _lock:
            lines = F.read_text(encoding="utf-8").splitlines()
            cut = time.time() - KEEP_DAYS * 86400
            keep = []
            for ln in lines:
                try:
                    if json.loads(ln).get("t", 0) >= cut:
                        keep.append(ln)
                except Exception:
                    pass
            keep = keep[-MAX_LINES:]
            if len(keep) != len(lines):
                F.write_text("".join(x + "\n" for x in keep), encoding="utf-8")
    except Exception:
        pass


def stamp(t):
    """DD-MMM-YY : HH:MM AM/PM (server local time)."""
    return time.strftime("%d-%b-%y : %I:%M %p", time.localtime(t))


def to_csv(limit=MAX_LINES, who=None):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Time", "Phone (MAC)", "Model", "Event", "Details", "By"])
    for r in read(limit, who):
        w.writerow([stamp(r["t"]), r.get("mac", ""), r.get("model", ""), r["ev"], r["text"], r.get("user", "")])
    return buf.getvalue()
