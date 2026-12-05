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


def lifecycle(who=None):
    """One row per phone life (added -> stages -> completed -> removed), built from the existing audit entries.
    Newest first. A phone added again after it was deleted gets a new row."""
    recs = [r for r in reversed(read(MAX_LINES, who)) if r.get("mac")]          # oldest first
    cur = {}                       # ONE row per MAC: a phone that is added again updates its own line instead of getting a new one

    def fresh(r, added):
        return dict(mac=r["mac"], model=r.get("model", ""), owner=r.get("owner", ""), first=r["t"], last=r["t"], cycles=1 if added else 0,
                    added=r["t"] if added else None, added_by=r.get("user", "") if added else "",
                    source="", registered=None, s1=None, s2=None, completed=None, removed=None,
                    cancelled=None, error=None)

    for r in recs:
        ev, mac = r["ev"], r["mac"]
        if ev in ("added", "adopted"):
            old = cur.get(mac)
            row = fresh(r, True)
            row["source"] = "existing" if ev == "adopted" else "new"
            if old:                                    # same line, restarted: keep the model/owner, count the extra round
                row["cycles"] = old["cycles"] + 1
                row["first"] = old["first"]
            cur[mac] = row
            continue
        row = cur.get(mac)
        if row is None:
            row = cur[mac] = fresh(r, False)
        row["last"] = r["t"]
        if r.get("model") and not row["model"]:
            row["model"] = r["model"]
        if r.get("owner"):
            row["owner"] = r["owner"]
        t, by, text = r["t"], r.get("user", ""), r.get("text", "")
        if ev == "registered" and not row["registered"]:
            row["registered"] = t
        elif ev in ("s1_start", "s2_start"):
            k = "s1" if ev == "s1_start" else "s2"
            row[k] = dict(r="running", t=t, start=t, by=by, text=text)
        elif ev in ("s1_skip", "s1_done", "s2_done"):
            k = "s1" if ev.startswith("s1") else "s2"
            skipped = ev == "s1_skip" or text.startswith("Stage 2 skipped")
            old = row[k] or {}
            row[k] = dict(r="skipped" if skipped else "done", t=t, start=None if skipped else old.get("start"), by=by, text=text)
        elif ev == "completed":
            row["completed"] = dict(t=t, text=text)
        elif ev == "cancelled":
            row["cancelled"] = dict(t=t, by=by)
        elif ev in ("deleted", "dismissed"):
            row["removed"] = dict(kind=ev, t=t, by=by, text=text)
        elif ev == "error":
            row["error"] = dict(t=t, text=text)
    rows = list(cur.values())
    for row in rows:
        if row["removed"] and row["removed"]["kind"] == "deleted":
            row["status"] = "removed"
        elif row["removed"]:
            row["status"] = "left"
        elif row["cancelled"]:
            row["status"] = "cancelled"
        elif row["completed"]:
            row["status"] = "completed"
        elif row["error"]:
            row["status"] = "error"
        else:
            row["status"] = "running"
    rows.sort(key=lambda x: x["last"], reverse=True)       # most recently updated line first
    return rows


def _mins(t, t0):
    if not t or not t0:
        return ""
    return str(max(0, round((t - t0) / 60)))


STATUS_TXT = dict(removed="Removed from CUCM", left="Left in CUCM (removed from list)", cancelled="Cancelled",
                  completed="Completed - still in CUCM", error="Error", running="In progress")


def lifecycle_csv(who=None):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Phone (MAC)", "Model", "Owner", "Added", "Added by", "Added as", "Registered",
                "Stage 1", "Stage 1 time", "Stage 1 minutes after added", "Stage 2", "Stage 2 time", "Stage 2 minutes after added",
                "Completed", "Completed minutes after added", "Removed from CUCM", "Removed by", "Removed minutes after added",
                "Status"])
    for r in lifecycle(who):
        t0 = r["added"] or r["first"]
        def st(s, skip):
            if not s:
                return ["", "", ""]
            return [("Completed" if s["r"] == "done" else skip if s["r"] == "skipped" else "In progress"), stamp(s["t"]), _mins(s["t"], t0)]
        rm = r["removed"]
        w.writerow([r["mac"], r["model"], r["owner"], stamp(r["added"]) if r["added"] else "before this log", r["added_by"],
                    {"new": "New in CUCM", "existing": "Already in CUCM"}.get(r["source"], ""),
                    stamp(r["registered"]) if r["registered"] else ""]
                   + st(r["s1"], "Not needed") + st(r["s2"], "Already latest")
                   + [stamp(r["completed"]["t"]) if r["completed"] else "", _mins(r["completed"]["t"], t0) if r["completed"] else "",
                      (stamp(rm["t"]) if rm else ""), (rm["by"] if rm else ""), (_mins(rm["t"], t0) if rm else ""),
                      STATUS_TXT[r["status"]]])
    return buf.getvalue()
