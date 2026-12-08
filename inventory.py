"""Asset-tag inventory: a CSV that maps a phone's MAC address to its asset tag (stock ID) plus any reference columns.

The CSV is the source of truth. The columns are found by their header, so the file can have any number of extra columns
(they are kept, shown in Settings, and written back untouched):
  - MAC column  : the header containing "replacement mac" (else the first header with "mac" that is not "existing")
  - tag column  : the header containing "stock id" or "asset tag" or "tag"
Excel may have turned long MACs into scientific notation (3.82056E+11): such a value is kept as it is in the file but cannot be
matched, and Settings flags it so it can be corrected.

Replace this module's storage (_read / _write) to move to a backend later; the rest of the app only uses the functions below."""
import csv
import io
import os
import re
import tempfile
import threading
from pathlib import Path

PATH = Path(__file__).parent / "inventory.csv"
DEFAULT_HEADER = ["Replacement stock ID", "Replacement MAC"]
_lock = threading.RLock()
_st = {"mtime": None, "header": list(DEFAULT_HEADER), "rows": []}      # rows: list of lists, same width as header


def norm(s):
    """12 hex digits (upper) from any MAC layout, or '' when it is not a usable MAC (blank, scientific notation, wrong length)."""
    t = re.sub(r"[.:\-_/,;\s]", "", str(s or "").strip().upper())
    if t.startswith("SEP"):
        t = t[3:]
    return t if re.fullmatch(r"[0-9A-F]{12}", t) else ""


def _cols(header):
    low = [h.strip().lower() for h in header]
    mc = next((i for i, h in enumerate(low) if "replacement mac" in h), None)
    if mc is None:
        mc = next((i for i, h in enumerate(low) if "mac" in h and "existing" not in h), 1 if len(low) > 1 else 0)
    tc = next((i for i, h in enumerate(low) if "stock id" in h or "asset tag" in h), None)
    if tc is None:
        tc = next((i for i, h in enumerate(low) if "tag" in h), 0 if mc != 0 else 1)
    return mc, tc


def _read():
    if not PATH.exists():
        return list(DEFAULT_HEADER), []
    text = PATH.read_text(encoding="utf-8-sig", errors="replace")
    rows = [r for r in csv.reader(io.StringIO(text)) if any(c.strip() for c in r)]
    if not rows:
        return list(DEFAULT_HEADER), []
    header = [h.strip() for h in rows[0]]
    w = len(header)
    return header, [(r + [""] * w)[:w] for r in rows[1:]]


def _write(header, rows):
    buf = io.StringIO()
    wr = csv.writer(buf, lineterminator="\r\n")
    wr.writerow(header)
    wr.writerows(rows)
    fd, tmp = tempfile.mkstemp(dir=str(PATH.parent), prefix=".inventory-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(buf.getvalue())
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, PATH)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def refresh():
    """Re-read the file when it changed on disk (someone edited it in Excel). True when the contents were reloaded."""
    with _lock:
        try:
            m = PATH.stat().st_mtime_ns
        except OSError:
            m = None
        if m == _st["mtime"] and (m is not None or _st["rows"] == []):
            return False
        try:
            _st["header"], _st["rows"] = _read()
        except Exception:
            return False                       # unreadable right now (locked by Excel?) - keep what we have
        _st["mtime"] = m
        return True


def _save():
    _write(_st["header"], _st["rows"])
    try:
        _st["mtime"] = PATH.stat().st_mtime_ns
    except OSError:
        _st["mtime"] = None


def _find(mac):
    mc, _ = _cols(_st["header"])
    return next((i for i, r in enumerate(_st["rows"]) if norm(r[mc]) == mac), None)


def lookup(mac):
    """Asset tag for a MAC ('' when not in the inventory)."""
    with _lock:
        refresh()
        i = _find(norm(mac))
        return _st["rows"][i][_cols(_st["header"])[1]].strip() if i is not None and norm(mac) else ""


def tag_owner(tag, except_mac=""):
    """MAC that already holds this tag (case-insensitive), ignoring except_mac; '' when nobody does."""
    with _lock:
        mc, tc = _cols(_st["header"])
        t = tag.strip().lower()
        for r in _st["rows"]:
            if t and r[tc].strip().lower() == t and norm(r[mc]) != norm(except_mac):
                return norm(r[mc]) or r[mc].strip()
    return ""


def set_tag(mac, tag):
    """Write the asset tag for a MAC back to the CSV: update its row, or add a row when the MAC is not there."""
    mac, tag = norm(mac), str(tag or "").strip()
    if not mac:
        raise ValueError("Not a valid MAC address")
    if len(tag) > 40 or re.search(r"[\r\n]", tag):
        raise ValueError("The asset tag must be one line of at most 40 characters")
    with _lock:
        refresh()
        other = tag_owner(tag, mac)
        if other:
            raise ValueError(f"The asset tag {tag} is already assigned to {other}")
        mc, tc = _cols(_st["header"])
        i = _find(mac)
        if i is None:
            if not tag:
                return
            r = [""] * len(_st["header"])
            r[mc], r[tc] = mac, tag
            _st["rows"].append(r)
        else:
            _st["rows"][i][tc] = tag
        _save()


def table():
    """Everything for the Settings page."""
    with _lock:
        refresh()
        mc, tc = _cols(_st["header"])
        return {"header": list(_st["header"]), "mac_col": mc, "tag_col": tc,
                "rows": [{"i": i, "cells": list(r), "bad": not norm(r[mc])} for i, r in enumerate(_st["rows"])]}


def put_row(index, cells):
    """Replace row `index` (or append when index is None/-1). Validates MAC and unique tag / MAC."""
    with _lock:
        refresh()
        w = len(_st["header"])
        cells = [str(c or "").strip() for c in (list(cells) + [""] * w)[:w]]
        mc, tc = _cols(_st["header"])
        mac = norm(cells[mc])
        if not mac:
            raise ValueError("The MAC column needs a real MAC address (12 hex digits)")
        cells[mc] = mac
        if not cells[tc]:
            raise ValueError("The stock ID / asset tag is required")
        if len(cells[tc]) > 40:
            raise ValueError("The asset tag may be at most 40 characters")
        own = index if index is not None and 0 <= index < len(_st["rows"]) else None
        for j, r in enumerate(_st["rows"]):
            if j == own:
                continue
            if norm(r[mc]) == mac:
                raise ValueError(f"MAC {mac} is already in the inventory ({r[tc]})")
            if r[tc].strip().lower() == cells[tc].lower():
                raise ValueError(f"The asset tag {cells[tc]} is already assigned to {r[mc]}")
        if own is None:
            _st["rows"].append(cells)
        else:
            _st["rows"][own] = cells
        _save()


def delete_row(index):
    with _lock:
        refresh()
        if not (0 <= index < len(_st["rows"])):
            raise ValueError("No such row")
        del _st["rows"][index]
        _save()


def csv_text():
    with _lock:
        refresh()
        buf = io.StringIO()
        wr = csv.writer(buf, lineterminator="\r\n")
        wr.writerow(_st["header"])
        wr.writerows(_st["rows"])
        return buf.getvalue()
