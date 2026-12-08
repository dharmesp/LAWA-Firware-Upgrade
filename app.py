"""Phone firmware upgrade dashboard: FastAPI backend + monitor loop."""
import asyncio
import html as htmllib
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel

import audit
import inventory
import auth
import updater
import sshloads
from cucm import MODELS, AxlError, Cucm, phone_web, phone_web_text

BASE = Path(__file__).parent
SETTINGS_F = BASE / "settings.json"
STARS_F = BASE / "stars.json"              # stars earned per user (one per phone upgraded to MPP)
SSH_LOADS_F = BASE / "ssh_loads.json"      # firmware list fetched once over SSH and kept on disk
PHONES_F = BASE / "phones.json"
DURATIONS_F = BASE / "durations.json"      # how long each stage really took (drives the ETA bars)
DEFAULT_ETA = 300                           # seconds, until we have learned real timings
STEP_TIMEOUT = 25 * 60
STEADY_SECS = 30        # Stage 2: phone answering ping without a gap for this long = MPP migration finished (MPP phones do not come back to CUCM)
MANUAL_DONE_AFTER = 180  # the user may mark Stage 2 complete / delete from CUCM once the reset was sent this long ago
TICK = 2          # ping + phone web checks (local, cheap)
RIS_FAST = 15      # seconds between RIS polls while a phone is registering / upgrading (RIS allows ~15/min)
RIS_IDLE = 60     # ... when every phone is just sitting there waiting for the user
CACHE_TTL = 1800  # firmware / profile lists change rarely: ask CUCM at most every 30 min (or on demand)
READ_GAP = 0.3    # minimum seconds between AXL read calls
WRITE_GAP = 3.0   # minimum seconds between AXL writes (CUCM default throttle is ~20 writes/min)
WRITE_FNS = {"add_phone", "set_load", "reset", "remove_phone"}
_axl_last = [0.0]
GONE_CHECK = 60   # seconds between "is the phone still in CUCM?" checks (ONE batched query for all phones)
GONE_SHOW = 8     # seconds a "deleted in CUCM" row stays visible before it is cleared

DEFAULT_SETTINGS = dict(
    host="", username="", password="", axl_version="14.0", tftp="", load_server="",
    devicePoolName="LAX_PHONES_01_DP", commonPhoneConfigName="CP-8851-BG-EMR", locationName="Hub_None",
    button_templates={"8851": "8851 SIP 1 Ln 9 SD"}, security_profiles={},
    callingSearchSpaceName="", sipProfileName="Standard SIP Profile", owner_type="Anonymous", owner_user="", ssh_host="", ssh_user="", ssh_password="", assign_line=True, line_dn="8184426593", line_partition="VNY_Phones_PT", auto_delete=True,
    mpp_loads={}, cucm_loads={}, extra_loads="", allowed_ips="",
)

app = FastAPI()

COOKIE = "pu_session"
ADMIN_ONLY = ("/api/inventory", "/api/settings", "/api/cucm/options", "/api/loads/refresh-ssh", "/api/update/apply", "/api/users")   # update/check is limited below
PUBLIC = ("/api/auth/",)


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/") and not path.startswith(PUBLIC):
        me = auth.session_user(request.cookies.get(COOKIE))
        if not me:
            return JSONResponse({"detail": "Please sign in"}, status_code=401)
        if me.get("must_change"):
            return JSONResponse({"detail": "Choose a new password first", "code": "must_change"}, status_code=403)
        if path.startswith(ADMIN_ONLY) and me["role"] != "admin":
            return JSONResponse({"detail": "Administrator access required"}, status_code=403)
        mm = re.match(r"/api/phones/([^/]+)", path)
        if mm and me["role"] != "admin":                    # users may only touch their own phones
            q = phones.get(mm.group(1).upper())
            if q and not owns(q, me):
                return JSONResponse({"detail": "This phone belongs to another user"}, status_code=403)
        request.state.me = me
    return await call_next(request)


def owns(p, me):
    return (p.get("by") or "").lower() == (me.get("username") or "").lower()


def visible(p, me):
    """Admins see every phone; users see only the phones they added."""
    return me.get("role") == "admin" or owns(p, me)


# ---------------- IP allow-list ("little firewall") ----------------
def parse_allow(text, strict=True):
    """One entry per line: 10.1.2.3, 10.1.2.0/24 or 10.1.2.10-10.1.2.50 (# comments allowed)."""
    rules = []
    for n, line in enumerate((text or "").splitlines(), 1):
        t = line.split("#", 1)[0].strip()
        if not t:
            continue
        try:
            if "-" in t:
                a, b = (ipaddress.ip_address(x.strip()) for x in t.split("-", 1))
                if a.version != b.version or int(a) > int(b):
                    raise ValueError
                rules.append((a, b))
            else:
                net = ipaddress.ip_network(t, strict=False)
                rules.append((net.network_address, net.broadcast_address))
        except ValueError:
            if strict:
                raise ValueError(f"Line {n}: '{t}' is not an IP address, a network like 10.1.2.0/24, or a range like 10.1.2.10-10.1.2.50")
    return rules


_allow_cache = ["", []]


def ip_allowed(host, text=None):
    text = settings.get("allowed_ips", "") if text is None else text
    if _allow_cache[0] != text:
        _allow_cache[:] = [text, parse_allow(text, strict=False)]
    rules = _allow_cache[1]
    if not rules:
        return True                                   # empty list = no restriction
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return True                                   # this PC can always get in
    return any(a.version == ip.version and int(a) <= int(ip) <= int(b) for a, b in rules)


_denied_seen = {}


def note_denied(host):
    if time.time() - _denied_seen.get(host, 0) > 300:          # one audit line per address per 5 minutes
        _denied_seen[host] = time.time()
        audit.add("denied", f"Blocked a connection from {host} (not in the allowed IP list)", user=host)


@app.middleware("http")
async def ip_gate(request: Request, call_next):
    """Backstop only: gate.py already drops blocked clients at connect time. This covers a kept-alive
    connection whose address was removed from the list meanwhile - it answers with nothing at all."""
    host = request.client.host if request.client else ""
    if not ip_allowed(host):
        note_denied(host)
        return Response(status_code=444)
    return await call_next(request)


def _set_cookie(resp, tok, secure=False):
    resp.set_cookie(COOKIE, tok, httponly=True, samesite="strict", secure=secure, max_age=auth.SESSION_TTL, path="/")


@app.get("/api/auth/me")
def auth_me(request: Request):
    me = auth.session_user(request.cookies.get(COOKIE))
    return {"user": me}


@app.get("/api/auth/info")
def auth_info(request: Request):
    return app_urls(request)


@app.post("/api/auth/login")
def auth_login(body: dict, request: Request):
    try:
        tok = auth.login(body.get("username"), body.get("password"))
    except ValueError as e:
        audit.add("login_fail", "Failed sign-in attempt", user=str(body.get("username") or "?")[:40])
        raise HTTPException(401, str(e))
    audit.add("login", "Signed in", user=auth.sessions.get(auth._sk(tok), {}).get("user") or str(body.get("username")).strip())
    r = JSONResponse({"ok": True})
    _set_cookie(r, tok, request.url.scheme == "https")
    return r


@app.post("/api/auth/password")
def auth_password(body: dict, request: Request):
    tok = request.cookies.get(COOKIE)
    me = auth.session_user(tok)
    if not me:
        raise HTTPException(401, "Please sign in")
    try:
        auth.change_own_password(me["username"], body.get("current", ""), body.get("new", ""), tok)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit.add("user", "Changed own password", user=me["username"])
    return {"ok": True}


@app.post("/api/auth/logout")
def auth_logout(request: Request):
    who = auth.session_user(request.cookies.get(COOKIE))
    if who:
        audit.add("login", "Signed out", user=who["username"])
    auth.logout(request.cookies.get(COOKIE))
    r = JSONResponse({"ok": True})
    r.delete_cookie(COOKIE, path="/")
    return r


@app.get("/api/users")
def users_list():
    return [dict(u, stars=stars.get(u["username"], 0)) for u in auth.listing()]


@app.post("/api/users")
def users_add(body: dict, request: Request):
    try:
        auth.create(body.get("username"), body.get("password"), body.get("role", "user"), must_change=True)
        audit.add("user", f"User '{body.get('username')}' created ({body.get('role', 'user')}) with a temporary password", user=me_of(request))
    except ValueError as e:
        raise HTTPException(400, str(e))
    return auth.listing()


@app.put("/api/users/{name}")
def users_update(name: str, body: dict, request: Request):
    try:
        if body.get("password"):
            own = name == request.state.me["username"]
            auth.set_password(name, body["password"], must_change=not own, keep=request.cookies.get(COOKIE) if own else None)
            audit.add("user", f"Password reset for user '{name}'" + ("" if own else " (temporary - must be changed at next sign-in)"), user=me_of(request))
        if body.get("role"):
            if name == request.state.me["username"] and body["role"] != "admin":
                raise ValueError("You cannot remove your own administrator role")
            auth.set_role(name, body["role"])
            audit.add("user", f"Role of '{name}' set to {body['role']}", user=me_of(request))
    except ValueError as e:
        raise HTTPException(400, str(e))
    return auth.listing()


@app.delete("/api/users/{name}")
def users_delete(name: str, request: Request):
    if name == request.state.me["username"]:
        raise HTTPException(400, "You cannot delete your own account")
    try:
        auth.delete(name)
        audit.add("user", f"User '{name}' deleted", user=me_of(request))
    except ValueError as e:
        raise HTTPException(400, str(e))
    if stars.pop(name, None) is not None:
        save_stars()
    return [dict(u, stars=stars.get(u["username"], 0)) for u in auth.listing()]

axl_lock = threading.Lock()   # CUCM AXL throttles writes (~20/min): serialize and back off
phones = {}                   # mac -> dict
settings = dict(DEFAULT_SETTINGS)
caches = {}                   # name -> (time, value)
version = 0
shutting_down = False


def fill_defaults(s):
    """Blank values fall back to the built-in defaults (taken from the CUCM add-phone screen)."""
    for k, v in DEFAULT_SETTINGS.items():
        if isinstance(v, str) and v and not str(s.get(k, "")).strip():
            s[k] = v
    bt = dict(s.get("button_templates") or {})
    for m, v in DEFAULT_SETTINGS["button_templates"].items():
        if not str(bt.get(m, "")).strip():
            bt[m] = v
    s["button_templates"] = bt
    return s


def _atomic_write(path, text):
    """Write to a temp file, then swap it in: a crash or power cut can never leave a half-written / empty data file."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _load_json(path, default):
    """Read a JSON data file. If it is empty or damaged (e.g. the app was killed while saving in an older version),
    keep a copy next to it as <name>.corrupt-<time> and carry on with `default` instead of refusing to start."""
    try:
        txt = path.read_text(encoding="utf-8")
        if not txt.strip():
            raise ValueError("file is empty")
        d = json.loads(txt)
        if not isinstance(d, type(default)):
            raise ValueError("unexpected content")
        return d
    except FileNotFoundError:
        return default
    except Exception as e:
        try:
            bad = path.with_name(f"{path.name}.corrupt-{time.strftime('%Y%m%d-%H%M%S')}")
            os.replace(path, bad)
            print(f"WARNING: {path.name} was unreadable ({e}); moved to {bad.name} and started with an empty one.", flush=True)
        except Exception:
            print(f"WARNING: {path.name} was unreadable ({e}); started with an empty one.", flush=True)
        return default


stars = {}


def save_stars():
    try:
        _atomic_write(STARS_F, json.dumps(stars, indent=1))
    except Exception as e:
        print("could not save stars:", e)


def award_star(p):
    """One star to the phone's owner when Stage 2 (MPP) really completed on it - not for phones that were already on MPP."""
    name = p.get("by") or ""
    if name not in auth.users:
        return
    stars[name] = stars.get(name, 0) + 1
    p["star_t"], p["star_n"] = time.time(), stars[name]
    save_stars()
    aud(p, "star", f"Star earned by {name} for upgrading to MPP - {stars[name]} in total", name)


def load_state():
    global settings, phones, stars
    try:
        stars = _load_json(STARS_F, {})
    except Exception:
        stars = {}
    if SETTINGS_F.exists():
        settings = fill_defaults({**DEFAULT_SETTINGS, **_load_json(SETTINGS_F, {})})
    if PHONES_F.exists():
        phones = _load_json(PHONES_F, {})
        for p in phones.values():
            if p["state"] == "adding" or p.get("phase") == "apply":
                p["state"], p["error"] = "error", "Interrupted by app restart - use Retry"


def bump():
    global version
    version += 1            # push a live update to the browser without touching the disk


def sync_tags():
    """Give every phone its asset tag from the inventory CSV (also after the file was edited elsewhere)."""
    ch = False
    for p in phones.values():
        t = inventory.lookup(p["mac"])
        if p.get("tag", "") != t:
            p["tag"] = t
            ch = True
    if ch:
        save_phones()


def tags_changed():
    if inventory.refresh():
        sync_tags()


def save_phones():
    global version
    version += 1
    _atomic_write(PHONES_F, json.dumps(phones, indent=1))


def aud(p, ev, text, user="system"):
    """High-level audit trail entry for a phone (shown on the Audit log page)."""
    audit.add(ev, text, p.get("mac", ""), p.get("model", ""), user, owner=p.get("by", ""))


def me_of(request):
    try:
        return request.state.me["username"]
    except Exception:
        return "system"


def log(p, msg):
    p["log"].append(f"{time.strftime('%H:%M:%S')}  {msg}")
    p["log"] = p["log"][-60:]


def cucm():
    if not settings["host"] or not settings["username"]:
        raise HTTPException(400, "Fill in CUCM settings first")
    return Cucm(settings)


health = dict(axl=dict(ok=None, t=0, err=""), ris=dict(ok=None, t=0, err=""), ssh=dict(ok=None, t=0, err=""))
_hc_last = [0.0]


def _h(k, ok, err=""):
    health[k].update(ok=ok, t=time.time(), err="" if ok else str(err)[:300])


def _axl_down(e):
    """Is this error 'CUCM unreachable / login refused' (True) rather than a normal AXL answer such as 'item not found' (False)?"""
    if not isinstance(e, AxlError):
        return True
    m = str(e).lower()
    return m.startswith("http ") or "401" in m or "unauthor" in m or "authenticat" in m


def axl_call(fn, *a, retries=4):
    """Run an AXL call serialized, retrying on throttling."""
    gap = WRITE_GAP if getattr(fn, "__name__", "") in WRITE_FNS else READ_GAP
    for i in range(retries):
        with axl_lock:
            wait = gap - (time.time() - _axl_last[0])
            if wait > 0:
                time.sleep(wait)             # pace calls so many phones never burst CUCM
            try:
                r = fn(*a)
                _h("axl", True)
                return r
            except AxlError as e:
                if "throttl" not in str(e).lower() and "rate" not in str(e).lower():
                    _h("axl", not _axl_down(e), e)
                    raise
            except Exception as e:
                _h("axl", False, e)
                raise
            finally:
                _axl_last[0] = time.time()
        time.sleep(15 * (i + 1))
    raise AxlError("AXL throttled - gave up")


# ---------------- settings ----------------
class SettingsIn(BaseModel):
    model_config = {"extra": "allow"}


def primary_ip():
    """This PC's main network address (the one used to reach the network). A UDP 'connect' sends nothing."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    ips = local_ips()
    return ips[0] if ips else ""


def app_urls(request):
    """Addresses teammates can use to open this app (local network IP first, PC name as the alternative)."""
    port = request.url.port or PORT
    scheme = request.url.scheme
    ip = primary_ip()
    name = f"{scheme}://{socket.gethostname()}:{port}"
    return dict(url=f"{scheme}://{ip}:{port}" if ip else name, name=name)


def local_ips():
    out = set()
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if not ip.startswith("127."):
                out.add(ip)
    except Exception:
        pass
    return sorted(out)


@app.get("/api/settings")
def get_settings(request: Request):
    s = dict(settings)
    ips = local_ips()
    first = primary_ip()
    if first and first in ips:
        ips.remove(first)
    s["net"] = dict(hostname=socket.gethostname(), ips=([first] if first else []) + ips, port=request.url.port or PORT,
                    your_ip=request.client.host if request.client else "")
    s["has_password"] = bool(s.pop("password"))
    s["has_ssh_password"] = bool(s.pop("ssh_password", ""))
    s["ssh_loads"] = ssh_info()
    return s


@app.put("/api/settings")
def put_settings(body: dict, request: Request):
    global settings
    if "allowed_ips" in body:
        try:
            parse_allow(body["allowed_ips"])
        except ValueError as e:
            raise HTTPException(400, str(e))
        me_ip = request.client.host if request.client else ""
        if not ip_allowed(me_ip, body["allowed_ips"]):
            raise HTTPException(400, f"Your own address ({me_ip}) is not in the allowed list - saving would lock you out. Add it first.")
        if body["allowed_ips"].strip() != settings.get("allowed_ips", "").strip():
            audit.add("user", "Allowed IP list changed: " + (", ".join(l.split("#")[0].strip() for l in body["allowed_ips"].splitlines() if l.split("#")[0].strip()) or "no restriction"), user=me_of(request))
    before = (settings.get("ssh_host"), settings.get("ssh_user"), settings.get("ssh_password"), settings.get("host"))
    pw = body.pop("password", "")
    spw = body.pop("ssh_password", "")
    body.pop("has_password", None)
    body.pop("has_ssh_password", None)
    new = {**settings, **{k: v for k, v in body.items() if k in DEFAULT_SETTINGS}}
    if pw:
        new["password"] = pw
    if spw:
        new["ssh_password"] = spw
    settings = fill_defaults(new)
    _atomic_write(SETTINGS_F, json.dumps(settings, indent=1))
    caches.clear()
    return {"ok": True}


@app.post("/api/settings/test")
async def test_settings():
    c = cucm()
    out = {}
    try:
        out["axl"] = "OK - CUCM " + await asyncio.to_thread(axl_call, c.version)
    except Exception as e:
        out["axl"] = f"FAILED: {e}"
    try:
        await asyncio.to_thread(c.ris, ["SEP000000000000"])
        out["ris"] = "OK"
    except Exception as e:
        out["ris"] = f"FAILED: {e} (AXL user needs role 'Standard RealtimeAndTraceCollection')"
    if settings.get("ssh_user"):
        try:
            i = ssh_info()
            out["ssh"] = f"saved list: {i['count']} loads (use 'Save & test SSH' to re-read)" if i["count"] else "no saved list yet - use 'Save & test SSH' on this page"
        except Exception as e:
            out["ssh"] = f"FAILED: {e}"
    for key, label in (("devicePoolName", "Device pool"), ("commonPhoneConfigName", "Common phone profile")):
        if not settings[key].strip():
            out[label] = "NOT SET (required to add phones)"
    return out


@app.get("/api/cucm/options")
async def cucm_options(force: bool = False):
    """Pick-lists for the Settings page, read from CUCM (cached 2 min)."""
    if not force and "opts" in caches and time.time() - caches["opts"][0] < CACHE_TTL:
        return caches["opts"][1]
    c = cucm()
    calls = dict(devicePools="listDevicePool", commonPhoneProfiles="listCommonPhoneConfig",
                 buttonTemplates="listPhoneButtonTemplate", securityProfiles="listPhoneSecurityProfile",
                 sipProfiles="listSipProfile", partitions="listRoutePartition", locations="listLocation", css="listCss")
    out, errs = {}, {}
    for k, m in calls.items():
        try:
            out[k] = await asyncio.to_thread(axl_call, c.list_names, m)
        except Exception as e:
            out[k], errs[k] = [], str(e)[:120]
    out["errors"] = errs
    caches["opts"] = (time.time(), out)
    return out


def ssh_info():
    """What is saved from the last manual SSH read (shown on the Settings page)."""
    if SSH_LOADS_F.exists():
        try:
            d = json.loads(SSH_LOADS_F.read_text())
            return dict(count=len(d["names"]), fetched=d["fetched"], host=d.get("host", ""))
        except Exception:
            pass
    return dict(count=0, fetched=0, host="")


def ssh_saved():
    """Saved firmware names. READ-ONLY: never opens an SSH connection."""
    if SSH_LOADS_F.exists():
        try:
            return json.loads(SSH_LOADS_F.read_text())["names"]
        except Exception:
            pass
    return []


async def ssh_fetch():
    """The ONLY place SSH is used. Called only by the two Settings-page buttons.
    Adding/deleting phones, firmware changes, page loads and dropdowns never come here."""
    if not settings.get("ssh_user") or not ssh_host():
        raise RuntimeError("Enter the SSH host and OS administrator login first")
    names = await asyncio.to_thread(sshloads.list_tftp_loads, ssh_host(), settings["ssh_user"], settings["ssh_password"])
    _atomic_write(SSH_LOADS_F, json.dumps(dict(fetched=time.time(), host=ssh_host(), names=names)))
    return names


def ssh_host():
    return (settings.get("ssh_host") or settings.get("host") or "").strip()


@app.post("/api/settings/test-ssh")
async def test_ssh():
    if not settings.get("ssh_user") or not ssh_host():
        return dict(ok=False, message="Enter an SSH username (and host, or set the CUCM publisher first).")
    try:
        names = await ssh_fetch()
    except Exception as e:
        return dict(ok=False, message=str(e))
    caches.clear()
    return dict(ok=True, message=f"OK - {len(names)} firmware loads found on TFTP and saved. SSH is not used again unless you click this button.")


@app.post("/api/loads/refresh-ssh")
async def refresh_ssh_loads():
    """Manual re-read of the TFTP firmware list (e.g. after installing a new device pack)."""
    try:
        names = await ssh_fetch()
    except Exception as e:
        raise HTTPException(502, str(e))
    caches.clear()
    return dict(count=len(names))


@app.get("/api/models")
def get_models():
    return {k: dict(mpp=v["mpp"], proto=v["proto"], tmpl=v["tmpl"], sec=v["sec"]) for k, v in MODELS.items()}


@app.get("/api/loads")
async def get_loads(model: str):
    """Firmware choices for a model: CUCM device default + TFTP-cached + user-listed."""
    if model not in MODELS:
        raise HTTPException(404)
    m0 = MODELS[model]
    t1_cfg = (settings.get("cucm_loads") or {}).get(model, "").strip()
    t2_cfg = (settings.get("mpp_loads") or {}).get(model, "").strip() if m0["mpp"] else ""
    ls = (settings.get("load_server") or "").strip()
    if t1_cfg:                      # both targets defined in Settings: no CUCM / TFTP / SSH lookups at all
        return dict(default="", mpp_default=t2_cfg, latest_stage1=t1_cfg, latest_mpp=t2_cfg, stage1=[t1_cfg], mpp=[t2_cfg] if t2_cfg else [],
                    can_mpp=m0["mpp"], note="", target1=t1_cfg, target2=t2_cfg, load_server=ls, fixed=True)
    c = cucm()
    now = time.time()
    if "dd" not in caches or now - caches["dd"][0] > CACHE_TTL:
        try:
            dd = await asyncio.to_thread(axl_call, c.device_defaults)
        except Exception:
            dd = {}
        caches["dd"] = (now, dd)
    if "tftp" not in caches or now - caches["tftp"][0] > CACHE_TTL:
        caches["tftp"] = (now, await asyncio.to_thread(c.tftp_loads))
    if "inuse" not in caches or now - caches["inuse"][0] > CACHE_TTL:
        try:
            inuse = await asyncio.to_thread(axl_call, c.loads_in_use)
        except Exception:
            inuse = {}
        caches["inuse"] = (now, inuse)
    m = MODELS[model]
    default = caches["dd"][1].get(m["product"], {}).get("load", "")
    found = set(caches["inuse"][1].get(m["product"], set()))
    ssh_note = ""
    if settings.get("ssh_user") or ssh_saved():
        names_all = ssh_saved()
        if not names_all:
            ssh_note = "No saved TFTP list - open Settings and click Save & test SSH once"
        for n in names_all:
            if re.search(m["fam"], n, re.I):
                found.add(n)
    for n in caches["tftp"][1]:
        if re.search(m["fam"], n, re.I):
            found.add(n)
    for line in settings["extra_loads"].splitlines():
        line = line.strip()
        if not line:
            continue
        mk, _, ln = line.partition("=") if "=" in line else ("", "", line)
        if not mk or mk.strip() == model:
            found.add(ln.strip())
    if default:
        found.add(default)
    names = sorted(found, reverse=True)
    s1 = [n for n in names if "mpp" not in n.lower()]
    mp = [n for n in names if "mpp" in n.lower()]
    latest1 = max(s1, key=ver_key) if s1 else (default if default and "mpp" not in default.lower() else "")
    return dict(default=default, mpp_default=t2_cfg, latest_stage1=latest1, latest_mpp=t2_cfg,
                stage1=[latest1] if latest1 else [], mpp=[t2_cfg] if t2_cfg else [], can_mpp=m["mpp"], note=ssh_note,
                target1=latest1, target2=t2_cfg, load_server=ls, fixed=True)


# ---------------- phones ----------------
class AddIn(BaseModel):
    mac: str
    model: str
    ip: str = ""
    auto: bool = False
    adopt: bool = False        # phone already exists in CUCM: manage it without adding or changing its configuration


_MAC_SEP = r"[.:\-_/,;\s]"      # anything people use between the digits: . : - _ / , ; space, tab - in any mix and any grouping


def norm_mac(s):
    """MAC check that takes ANY layout: AABBCCDDEEFF, AABB.CCDD.EEFF, AA:BB:CC:DD:EE:FF, AA-BB-CC-DD-EE-FF, AA BB CC DD EE FF,
    mixed or oddly grouped (AA:BB.CCDD-EEFF), lower or upper case, optional SEP prefix (as CUCM names it). Separators are
    ignored, but letters outside A-F, a wrong digit count, all zeros / all F and group addresses are refused with a clear message."""
    raw = str(s or "").strip().upper()
    t = raw[3:] if raw.startswith("SEP") else raw
    if not t:
        raise HTTPException(400, "Enter the phone's MAC address")
    if re.search(r"[^0-9A-F]", re.sub(_MAC_SEP, "", t)):
        raise HTTPException(400, f"'{str(s)[:40]}' is not a MAC address - it may only contain the digits 0-9 and the letters A-F")
    h = re.sub(_MAC_SEP, "", t)
    if len(h) != 12:
        raise HTTPException(400, f"A MAC address has exactly 12 hex digits - '{str(s)[:40]}' has {len(h)}")
    if h in ("000000000000", "FFFFFFFFFFFF"):
        raise HTTPException(400, "That is not a real phone MAC address")
    if int(h[:2], 16) & 1:
        raise HTTPException(400, "That is a group (multicast) address, not a phone MAC address")
    return h


_exist_q = []


async def exists_batched(c, name):
    """Phones added within ~0.5 s share ONE database query instead of one getPhone each."""
    fut = asyncio.get_running_loop().create_future()
    _exist_q.append((name, fut))
    if len(_exist_q) == 1:
        asyncio.create_task(_flush_exist(c))
    return await fut


async def _flush_exist(c):
    await asyncio.sleep(0.5)
    batch = list(_exist_q)
    _exist_q.clear()
    names = [n for n, _ in batch]
    try:
        found = await asyncio.to_thread(axl_call, c.existing_devices, names)
        for n, f in batch:
            f.set_result(n in found)
    except Exception:
        for n, f in batch:                      # SQL not allowed for this user: fall back to getPhone
            try:
                f.set_result(await asyncio.to_thread(axl_call, c.phone_exists, n))
            except Exception as e2:
                f.set_exception(e2)


@app.post("/api/phones")
async def add_phone(body: AddIn, request: Request):
    mac = norm_mac(body.mac)
    if body.model not in MODELS:
        raise HTTPException(400, "Unknown model")
    if mac in phones and phones[mac]["state"] != "removed" and not visible(phones[mac], request.state.me):
        raise HTTPException(409, f"SEP{mac} is already being managed by {phones[mac].get('by') or 'an administrator'}. "
                                 "Ask an administrator to reassign it to you.")
    if mac in phones and phones[mac]["state"] != "removed":
        raise HTTPException(409, f"SEP{mac} is already in the list below ({phones[mac]['model']}, {phones[mac]['detail'] or phones[mac]['state']}).")
    c = cucm()
    plan = None
    if body.auto:
        plan = await auto_plan(dict(model=body.model, mpp_capable=MODELS[body.model]["mpp"], active="", cucm_load=""))
        if plan["issues"]:
            raise HTTPException(400, "Cannot automate: " + "; ".join(plan["issues"]))
    try:
        exists = await exists_batched(c, "SEP" + mac)
    except Exception as e:
        raise HTTPException(502, f"Could not check CUCM for SEP{mac}: {e}")
    if exists and not body.adopt:
        raise HTTPException(409, f"SEP{mac} is already configured in CUCM. It was not added or changed. "
                                 "Remove it in CUCM first if you want the app to manage it.")
    p = dict(mac=mac, name="SEP" + mac, model=body.model, ip=body.ip.strip(), mpp_capable=MODELS[body.model]["mpp"],
             state="adding", reg="Unknown", cucm_load="", active="", inactive="", ping=False, web=False,
             cucm_inactive="", s1="pending", s2="pending", t1="", t2="", plan=[], step=0, phase="", detail="Adding to CUCM...", error="", log=[],
             preexisting=False, started=0, reset_at=0, saw_down=False, added=time.time(),
             auto=bool(plan), auto_plan=({"stage1": plan["stage1"], "mpp": plan["mpp"]} if plan else None))
    if plan:
        log(p, f"Automation on: Stage 1 -> {plan['stage1']}" + (f", Stage 2 -> {plan['mpp']}" if plan["mpp"] else ""))
    p["tag"] = inventory.lookup(mac)             # asset tag from the inventory CSV ('' = not in it: the user can type one)
    phones[mac] = p
    who = me_of(request)
    p["by"] = who
    if exists:
        aud(p, "adopted", f"Phone already existed in CUCM - added to the list as is ({body.model})", who)
    else:
        aud(p, "added", f"Phone added to CUCM ({body.model}) - waiting for it to register", who)
    if plan:
        aud(p, "auto_on", f"Automation on: Stage 1 -> {plan['stage1']}" + (f", Stage 2 -> {plan['mpp']}" if plan["mpp"] else ""), who)
    if exists:
        p.update(preexisting=True, state="waiting_reg", detail="Already in CUCM - waiting for phone to register...")
        log(p, "Phone already existed in CUCM - adopted as is (configuration not changed, will not be deleted automatically)")
        save_phones()
        return p
    save_phones()
    asyncio.create_task(do_add(p, c))
    return p


async def do_add(p, c):
    try:
        await asyncio.to_thread(axl_call, c.add_phone, p["mac"], p["model"], settings)
        log(p, "Added to CUCM (line 1 assigned, web access enabled)")
        if p["state"] != "cancelled":
            p["state"], p["detail"] = "waiting_reg", "Waiting for phone to register..."
    except Exception as e:
        p["state"], p["error"], p["detail"] = "error", str(e), "Add failed"
        aud(p, "error", f"Adding to CUCM failed: {str(e)[:200]}")
        log(p, f"ADD FAILED: {e}")
    save_phones()


class StageIn(BaseModel):
    target: str = ""


def get_phone(mac):
    p = phones.get(mac)
    if not p:
        raise HTTPException(404)
    return p


async def fixed_target(p, n):
    """The firmware for a stage is NOT chosen per phone: Stage 1 = CUCM firmware from Settings (blank = latest found on CUCM),
    Stage 2 = MPP firmware from Settings. Phones always download it from the external load server."""
    if not (settings.get("load_server") or "").strip():
        raise HTTPException(400, "Set the external load server in Settings first - phones always download their firmware from it")
    ch = await get_loads(p["model"])
    t = ch["target1"] if n == 1 else ch["target2"]
    if not t:
        raise HTTPException(400, "No CUCM firmware is set for %s (Settings), and none could be found on CUCM" % p["model"] if n == 1
                            else "The MPP firmware for %s is not set in Settings" % p["model"])
    return t


def begin(p, kind, target, actor="system"):
    """Start one stage (stage1 = CUCM firmware, mpp = Stage 2)."""
    p.update(plan=[(kind, target)], step=0, error="")
    p["s1" if kind == "stage1" else "s2"] = "running"
    p["t1" if kind == "stage1" else "t2"] = target
    log(p, f"{'Stage 1' if kind == 'stage1' else 'Stage 2 (MPP)'} started: {target}")
    aud(p, "s1_start" if kind == "stage1" else "s2_start",
        f"{'Stage 1 (CUCM firmware)' if kind == 'stage1' else 'Stage 2 (MPP firmware)'} started: {target}"
        + (f" - from {p['active'] or p['cucm_load']}" if (p["active"] or p["cucm_load"]) else ""), actor)
    start_step(p)


def ver_key(n):
    return tuple(int(x) for x in re.findall(r"\d+", n))


def is_current_or_newer(cur, target):
    """True when the phone already runs target (or something newer) - never downgrade, never reflash the same load."""
    c, t = ver_key(cur or ""), ver_key(target or "")
    if len(c) < 3 or not t:
        return False
    return t[:len(c)] == c or c >= t


async def auto_plan(p, pick1="", pick2=""):
    """What automation would do for this phone: latest CUCM firmware for the model, then the MPP firmware from Settings."""
    issues = []
    if not (settings.get("load_server") or "").strip():
        issues.append("the external load server is not set (Settings) - phones always download firmware from it")
    ch = await get_loads(p["model"])
    latest = ch["target1"]
    if not latest:
        issues.append("no CUCM firmware for this model: set it in Settings, or let the app find the latest on CUCM (Settings: Save & test SSH / extra load names)")
    mpp = ch["target2"] if p["mpp_capable"] else ""
    if p["mpp_capable"] and not mpp:
        issues.append(f"the MPP firmware for {p['model']} is not set in Settings")
    return dict(stage1=latest, mpp=mpp, mpp_capable=p["mpp_capable"], issues=issues, current=p.get("active") or p.get("cucm_load") or "")


def auto_step(p):
    """Automation: runs whichever stage is next, using the plan the user approved. Never deletes the phone."""
    if not p.get("auto"):
        return
    plan = p.get("auto_plan") or {}
    if p["state"] == "ready" and p["s1"] == "pending":
        cur = p["active"] or p["cucm_load"]
        p.setdefault("auto_wait", time.time())
        if not cur and time.time() - p["auto_wait"] < 90:
            return                                   # give the version read a moment before deciding
        t = plan.get("stage1", "")
        if not t or is_mpp(cur) or is_current_or_newer(cur, t):
            p["s1"] = "skipped"
            why = f"phone already runs MPP firmware ({cur})" if is_mpp(cur) else f"already on {cur or 'current firmware'}, the Settings firmware ({t}) or newer"
            log(p, f"Automation: {why} - Stage 1 skipped")
            aud(p, "s1_skip", f"Stage 1 skipped - {why}", "Automation")
            after_stage1(p)
        else:
            log(p, f"Automation: starting Stage 1 -> {t}")
            begin(p, "stage1", t, "Automation")
    elif p["state"] == "stage2_ready" and p["s2"] == "pending":
        t = plan.get("mpp", "")
        if not p["mpp_capable"] or not t:
            p["auto"] = False
            p["detail"] = "Automation stopped - no MPP firmware set in Settings"
            log(p, p["detail"])
            aud(p, "auto_off", p["detail"], "Automation")
            save_phones()
            return
        cur = p["active"] or p["cucm_load"]
        if is_mpp(cur) and is_current_or_newer(cur, t):
            skip_stage2(p, cur, "Automation", t)
            return
        log(p, f"Automation: starting Stage 2 -> {t}")
        begin(p, "mpp", t, "Automation")


def is_mpp(load):
    return "mpp" in (load or "").lower()


def skip_stage2(p, cur, who, target=""):
    """Phone already runs the target MPP firmware: nothing to flash."""
    p["s2"] = "done"
    p.update(plan=[], step=0, phase="", error="")
    log(p, f"Already on MPP firmware {cur} - Stage 2 skipped")
    aud(p, "s2_done", f"Stage 2 skipped - phone already runs {cur}" + (f", the MPP firmware defined in Settings ({target}) or newer" if target else ""), who)
    asyncio.create_task(finish(p, cucm()))


async def smart_skip(p):
    """Auto-detect what the phone already has and move on without a click (checked once per stage per phone).
    Manual phones only - automation makes the same decision in auto_step from the plan the user approved."""
    cur = p["active"] or p["cucm_load"]
    if not cur or p.get("auto"):
        return
    if p["state"] == "ready" and p["s1"] == "pending" and not p.get("s1_checked"):
        p["s1_checked"] = True
        why = ""
        if is_mpp(cur):
            why = f"phone already runs MPP firmware ({cur})"
        else:
            try:
                latest = (await get_loads(p["model"])).get("latest_stage1", "")
            except Exception:
                latest = ""
            if latest and is_current_or_newer(cur, latest):
                why = f"phone is already on {cur}, the CUCM firmware defined in Settings ({latest}) or newer"
        if why:
            p["s1"] = "skipped"
            log(p, f"Auto-detected: {why} - Stage 1 skipped")
            aud(p, "s1_skip", f"Stage 1 skipped automatically - {why}")
            after_stage1(p)
    elif p["state"] == "stage2_ready" and p["s2"] == "pending" and p["mpp_capable"] and not p.get("s2_checked"):
        p["s2_checked"] = True
        if is_mpp(cur):
            try:
                ch = await get_loads(p["model"])
                target = ch["target2"]
            except Exception:
                target = ""
            if target and is_current_or_newer(cur, target):
                skip_stage2(p, cur, "system", target)


@app.get("/api/phones/{mac}/auto-plan")
async def get_auto_plan(mac: str, s1: str = "", s2: str = ""):
    return await auto_plan(get_phone(mac), s1, s2)


@app.post("/api/phones/{mac}/auto")
async def start_auto(mac: str, request: Request, body: dict = None):
    body = body or {}
    p = get_phone(mac)
    if p["state"] not in ("waiting_reg", "ready", "stage2_ready", "upgrading"):
        raise HTTPException(409, f"Cannot automate in state {p['state']}")
    plan = await auto_plan(p, body.get("stage1", ""), body.get("mpp", ""))
    if plan["issues"]:
        raise HTTPException(400, "Cannot automate: " + "; ".join(plan["issues"]))
    p.update(auto=True, auto_plan=dict(stage1=plan["stage1"], mpp=plan["mpp"]))
    p.pop("auto_wait", None)
    log(p, f"Automation on: Stage 1 -> {plan['stage1']}" + (f", Stage 2 -> {plan['mpp']}" if plan["mpp"] else ""))
    aud(p, "auto_on", f"Automation on: Stage 1 -> {plan['stage1']}" + (f", Stage 2 -> {plan['mpp']}" if plan["mpp"] else ""), me_of(request))
    save_phones()
    return p


@app.post("/api/phones/{mac}/auto/stop")
async def stop_auto(mac: str, request: Request):
    p = get_phone(mac)
    p["auto"] = False
    log(p, "Automation stopped by user (a stage already running will finish)")
    aud(p, "auto_off", "Automation stopped", me_of(request))
    save_phones()
    return p


@app.post("/api/phones/{mac}/stage1")
async def stage1(mac: str, body: StageIn, request: Request):
    p = get_phone(mac)
    if p["state"] != "ready":
        raise HTTPException(409, "Stage 1 is only available once the phone is registered (state: %s)" % p["state"])
    begin(p, "stage1", await fixed_target(p, 1), me_of(request))
    return p


@app.post("/api/phones/{mac}/complete")
async def complete_manually(mac: str, request: Request, delete: bool = False):
    """After the MPP load the phone usually never registers with CUCM again, so the app may not be able to confirm it.
    The user ends it here: mark Stage 2 complete, optionally deleting the phone from CUCM. (No star: only a confirmed migration earns one.)"""
    p = get_phone(mac)
    running = p["mpp_capable"] and (p["s2"] == "running" or (p["state"] == "error" and p.get("t2") and p["s2"] != "done"))
    if not running:
        raise HTTPException(409, "This is only available while Stage 2 (MPP) is running or has timed out")
    if p["state"] == "upgrading" and p.get("reset_at") and time.time() - p["reset_at"] < MANUAL_DONE_AFTER:
        raise HTTPException(409, "Give the phone a few minutes after the reset first")
    who = me_of(request)
    p.update(s2="done", plan=[], step=0, phase="", error="", auto=False)
    log(p, "Stage 2 marked complete by " + who + (" (phone deleted from CUCM)" if delete else ""))
    aud(p, "s2_done", "Stage 2 marked complete by the user - the phone did not return to CUCM after the MPP firmware (normal for MPP)", who)
    await finish(p, cucm(), delete=delete, who=who)
    return p


@app.post("/api/phones/{mac}/stage1/skip")
async def stage1_skip(mac: str, request: Request):
    p = get_phone(mac)
    if p["state"] != "ready":
        raise HTTPException(409, "Stage 1 can only be skipped once the phone is registered")
    p["s1"] = "skipped"
    log(p, f"Stage 1 skipped (phone already on {p['active'] or p['cucm_load'] or 'its current firmware'})")
    aud(p, "s1_skip", f"Stage 1 skipped - phone already on {p['active'] or p['cucm_load'] or 'its current firmware'}", me_of(request))
    after_stage1(p)
    return p


@app.post("/api/phones/{mac}/stage1/reopen")
async def stage1_reopen(mac: str, request: Request):
    """Go back from 'Stage 2 ready' to Stage 1 (pick a different firmware, or upgrade after all)."""
    p = get_phone(mac)
    if p["state"] != "stage2_ready":
        raise HTTPException(409, "Stage 1 can only be re-opened while Stage 2 has not started")
    p.update(state="ready", s1="pending", auto=False, s1_checked=True, detail="Stage 1 re-opened - choose firmware and Upgrade, or Skip")
    log(p, "Stage 1 re-opened by user")
    aud(p, "s1_start", "Stage 1 re-opened to change the firmware choice", me_of(request))
    save_phones()
    return p


@app.post("/api/phones/{mac}/stage2")
async def stage2(mac: str, body: StageIn, request: Request):
    p = get_phone(mac)
    if not p["mpp_capable"]:
        raise HTTPException(400, "This model has no MPP / Webex Calling support")
    if p["state"] != "stage2_ready":
        raise HTTPException(409, "Stage 2 unlocks after Stage 1 is done (or skipped) and the phone is back online")
    begin(p, "mpp", await fixed_target(p, 2), me_of(request))
    return p


def after_stage1(p):
    """Stage 1 finished or skipped: unlock Stage 2 (MPP models) or wrap up."""
    p.update(plan=[], step=0, phase="", error="")
    if p["mpp_capable"]:
        p.update(state="stage2_ready", detail="Stage 1 done - choose the MPP firmware for Stage 2")
    else:
        asyncio.create_task(finish(p, cucm()))
    save_phones()


def complete_step(p):
    kind = p["plan"][p["step"]][0] if p["plan"] else ""
    if kind and p.get("started"):
        secs = int(time.time() - p["started"])
        aud(p, "s1_done" if kind == "stage1" else "s2_done",
            f"{'Stage 1' if kind == 'stage1' else 'Stage 2 (MPP)'} complete - phone back online on {p['active'] or p['cucm_load'] or '?'} (took {secs // 60}m {secs % 60:02d}s)",
            "Automation" if p.get("auto") else p.get("by", "system"))
    record_duration(p, kind)
    p["plan"], p["step"], p["phase"] = [], 0, ""
    if kind == "stage1":
        p["s1"] = "done"
        after_stage1(p)
    else:
        p["s2"] = "done"
        if kind:
            award_star(p)
        asyncio.create_task(finish(p, cucm()))


def _durations():
    try:
        return json.loads(DURATIONS_F.read_text(encoding="utf-8"))
    except Exception:
        return {}


def eta_for(kind, target, model):
    """Expected seconds for a stage: median of the last real runs for this firmware, else this model, else 5 min."""
    d = _durations()
    for key in (f"{kind}|{target}", f"{kind}|model:{model}"):
        v = d.get(key) or []
        if v:
            v = sorted(v)
            return int(min(1800, max(60, v[len(v) // 2])))
    return DEFAULT_ETA


def record_duration(p, kind):
    if p.get("run_kind") != kind or not p.get("started"):
        return
    secs = int(time.time() - p["started"])
    p["run_kind"] = ""
    if secs < 20:
        return                                   # not a real flash
    d = _durations()
    for key in (f"{kind}|{p['plan'][0][1] if p.get('plan') else p.get('t1' if kind == 'stage1' else 't2', '')}", f"{kind}|model:{p.get('model', '')}"):
        d[key] = (d.get(key, []) + [secs])[-5:]
    try:
        _atomic_write(DURATIONS_F, json.dumps(d))
    except Exception:
        pass


def start_step(p):
    """Push the load for the current stage to CUCM (unless the phone is already on it)."""
    c = cucm()
    kind, target = p["plan"][p["step"]]
    if kind == "stage1" and load_match(p["active"] or p["cucm_load"], target):
        log(p, f"Already on {target} - nothing to upgrade")
        complete_step(p)
        return
    p.update(state="upgrading", phase="apply", started=time.time(), run_kind=kind, eta=eta_for(kind, target, p.get("model", "")), saw_down=False, up_since=0, error="",
             detail=f"{'Stage 1' if kind == 'stage1' else 'Stage 2 (MPP)'}: applying {target}")
    asyncio.create_task(do_apply(p, c, kind, target))
    save_phones()


async def do_apply(p, c, kind, target):
    try:
        ls = (settings.get("load_server") or "").strip()
        if not ls:
            raise RuntimeError("The external load server is not set (Settings)")
        await asyncio.to_thread(axl_call, c.set_load, p["name"], target, ls)
        log(p, f"Phone Load Name set to {target}, load server {ls}")
        await asyncio.to_thread(axl_call, c.reset, p["name"])
        log(p, "Reset sent - phone is rebooting")
        if p["state"] != "cancelled":
            p.update(phase="verify", reset_at=time.time(), detail="Reset sent, waiting for phone to reboot...")
    except Exception as e:
        if p["state"] == "cancelled":
            return
        p.update(state="error", error=str(e), detail="Apply failed", phase="")
        aud(p, "error", f"Applying firmware failed: {str(e)[:200]}")
        log(p, f"APPLY FAILED: {e}")
    save_phones()


async def finish(p, c, delete=None, who="system"):
    """Close a phone's upgrade. delete=None follows the Settings (auto-delete); True / False is the user's explicit choice."""
    p["phase"] = ""
    mpp_done = p.get("s2") == "done"
    was_auto = p.get("auto")
    p["auto"] = False
    want_del = (settings["auto_delete"] and not p["preexisting"] and not was_auto) if delete is None else delete
    if mpp_done and want_del:
        try:
            await asyncio.to_thread(axl_call, c.remove_phone, p["name"])
            log(p, "MPP done - removed from CUCM")
            aud(p, "deleted", "Deleted from CUCM after MPP (automatic, per Settings)" if delete is None else "Deleted from CUCM by user when completing Stage 2", who)
            p["detail"] = "Done - MPP, removed from CUCM"
        except Exception as e:
            log(p, f"Could not remove from CUCM: {e}")
            p["detail"] = "Done - but removal from CUCM failed"
    else:
        p["detail"] = ("Done - MPP active" if mpp_done else "Done") + " - still in CUCM, delete it when you are ready"
    p["state"] = "done"
    aud(p, "completed", "Upgrade completed - " + ("MPP firmware active" if mpp_done else "CUCM firmware current") + f" on {p['active'] or p['cucm_load'] or '?'}"
        + ("" if p["detail"].endswith("removed from CUCM") else " - phone still in CUCM"))
    save_phones()


def load_match(cur, target):
    cur, target = (cur or "").lower().strip(), (target or "").lower().strip()
    return bool(cur and target and (cur == target or target in cur))


@app.post("/api/phones/{mac}/retry")
async def retry(mac: str):
    p = phones.get(mac)
    if not p:
        raise HTTPException(404)
    p["error"] = ""
    if p["plan"]:
        start_step(p)
    elif p["s1"] == "done" or p["s1"] == "skipped":
        p.update(state="stage2_ready" if p["mpp_capable"] else "done", detail="Choose the MPP firmware for Stage 2")
    elif p["reg"] == "Registered" and any("Registered (load" in l for l in p["log"]):
        p.update(state="ready", detail="Registered - run Stage 1 (CUCM firmware) or skip it")
    elif not any("Added to CUCM" in l or "already existed" in l for l in p["log"]):
        p.update(state="adding", detail="Adding to CUCM...")
        asyncio.create_task(do_add(p, cucm()))
    else:
        p.update(state="waiting_reg", detail="Waiting for phone to register...")
    save_phones()
    return p


_last_manual = {"t": 0.0}


@app.post("/api/phones/{mac}/refresh")
async def refresh(mac: str):
    """Ask CUCM (RIS) right now for this phone's registration/IP."""
    p = phones.get(mac)
    if not p:
        raise HTTPException(404)
    wait = 2.0 - (time.time() - _last_manual["t"])
    if wait > 0:
        await asyncio.sleep(wait)          # protect RIS rate limit
    _last_manual["t"] = time.time()
    try:
        ris = await asyncio.to_thread(cucm().ris, [p["name"]])
    except AxlError as e:
        raise HTTPException(502, f"CUCM RIS error: {e}")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(502, f"Could not reach CUCM: {e}")
    r = ris.get(p["name"])
    p.update(ris_at=time.time(), ris_error="", ris_busy=False, ris_seen=bool(r))
    await observe(p, ris)
    evaluate(p)
    save_phones()
    return dict(found=bool(r), status=r["status"] if r else "", ip=r["ip"] if r else "", ping=p["ping"], web=p["web"])


@app.get("/api/phones/{mac}/web-raw")
async def web_raw(mac: str):
    p = phones.get(mac)
    if not p or not p["ip"]:
        raise HTTPException(404, "No IP known for this phone yet")
    return dict(text=await asyncio.to_thread(phone_web_text, p["ip"]))


@app.get("/api/phones/{mac}/ris-raw")
async def ris_raw(mac: str):
    """Raw RIS answer for one phone - for diagnosing 'no IP' problems."""
    p = phones.get(mac)
    if not p:
        raise HTTPException(404)
    c = cucm()
    try:
        await asyncio.to_thread(c.ris, [p["name"]])
    except Exception as e:
        return dict(error=str(e), raw=c.last_raw)
    return dict(error="", raw=c.last_raw)


@app.post("/api/phones/{mac}/cancel")
async def cancel(mac: str, request: Request, cucm_too: bool = False):
    """Stop managing a phone. A reset/flash already in progress on the phone itself cannot be recalled."""
    p = phones.get(mac)
    if not p:
        raise HTTPException(404)
    if p["state"] in ("done", "cancelled"):
        return p
    p.update(state="cancelled", phase="", plan=[], step=0, error="", auto=False, detail="Cancelled by user")
    log(p, "Cancelled by user (a flash already started on the phone will still finish)")
    aud(p, "cancelled", "Cancelled by user" + (" - also deleting from CUCM" if cucm_too else " - phone kept in CUCM"), me_of(request))
    if cucm_too:
        try:
            await asyncio.to_thread(axl_call, cucm().remove_phone, p["name"])
            log(p, "Removed from CUCM")
            aud(p, "deleted", "Deleted from CUCM (after cancel)", me_of(request))
            p["detail"] = "Cancelled - removed from CUCM"
        except Exception as e:
            log(p, f"Could not remove from CUCM: {e}")
            p["error"] = f"Cancelled, but removal from CUCM failed: {e}"
    save_phones()
    return p


@app.post("/api/phones/{mac}/remove")
async def remove(mac: str, request: Request, cucm_too: bool = False):
    p = phones.get(mac)
    if not p:
        raise HTTPException(404)
    if cucm_too:
        try:
            await asyncio.to_thread(axl_call, cucm().remove_phone, p["name"])
        except Exception as e:
            raise HTTPException(500, f"CUCM: {e}")
        aud(p, "deleted", "Deleted from CUCM by user", me_of(request))
    else:
        aud(p, "dismissed", "Removed from the list (phone left in CUCM)", me_of(request))
    phones.pop(mac, None)
    save_phones()
    return {"ok": True}


@app.get("/api/asset/lookup")
def asset_lookup(mac: str = ""):
    """Asset tag for a MAC typed in the add form (any signed-in user)."""
    h = inventory.norm(mac)
    return {"mac": h, "tag": inventory.lookup(h) if h else ""}


@app.put("/api/phones/{mac}/tag")
async def set_tag(mac: str, body: dict, request: Request):
    """Any user (of a phone they can see) sets / corrects the asset tag; it is written back to inventory.csv (a row is added when the MAC was not there)."""
    p = get_phone(mac)
    tag = str(body.get("tag") or "").strip()
    try:
        await asyncio.to_thread(inventory.set_tag, mac, tag)
    except ValueError as e:
        raise HTTPException(409, str(e))
    except OSError as e:
        raise HTTPException(500, f"Could not write inventory.csv ({e}). Is it open in Excel?")
    old = p.get("tag", "")
    p["tag"] = tag
    if old != tag:
        aud(p, "tag", f"Asset tag {'changed from ' + old + ' to ' + tag if old and tag else 'set to ' + tag if tag else 'cleared (was ' + old + ')'}", me_of(request))
    save_phones()
    return p


@app.get("/api/inventory")
def inv_get():
    return inventory.table()


@app.put("/api/inventory")
async def inv_put(body: dict, request: Request):
    """Admin: add (index = -1) or edit one inventory row."""
    try:
        idx = int(body.get("index", -1))
        await asyncio.to_thread(inventory.put_row, idx, body.get("cells") or [])
    except (ValueError, TypeError) as e:
        raise HTTPException(409, str(e))
    except OSError as e:
        raise HTTPException(500, f"Could not write inventory.csv ({e}). Is it open in Excel?")
    sync_tags()
    return inventory.table()


@app.delete("/api/inventory/{index}")
async def inv_del(index: int):
    try:
        await asyncio.to_thread(inventory.delete_row, index)
    except ValueError as e:
        raise HTTPException(404, str(e))
    except OSError as e:
        raise HTTPException(500, f"Could not write inventory.csv ({e}). Is it open in Excel?")
    sync_tags()
    return inventory.table()


@app.get("/api/phones")
def list_phones(request: Request):
    me = request.state.me
    tags_changed()
    return [p for p in phones.values() if visible(p, me)]


@app.put("/api/phones/{mac}/owner")
async def set_owner(mac: str, body: dict, request: Request):
    """Admin only: give a phone to another user (or to nobody = 'Unassigned', visible to admins only)."""
    me = request.state.me
    if me["role"] != "admin":
        raise HTTPException(403, "Administrator access required")
    p = get_phone(mac)
    new = str(body.get("owner") or "").strip()
    real = next((u for u in auth.users if u.lower() == new.lower()), None) if new else ""
    if new and not real:
        raise HTTPException(400, f"No such user: {new}")
    old = p.get("by") or ""
    if old == real:
        return p
    p["by"] = real
    log(p, f"Owner changed from {old or 'unassigned'} to {real or 'unassigned'} by {me['username']}")
    aud(p, "owner", f"Owner changed: {old or 'unassigned'} -> {real or 'unassigned'}", me["username"])
    save_phones()
    return p


# ---------------- monitor loop ----------------
async def ping(ip):
    args = ["ping", "-n", "1", "-w", "1000", ip] if os.name == "nt" else ["ping", "-c", "1", "-W", "1", ip]
    try:
        pr = await asyncio.create_subprocess_exec(
            *args, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            creationflags=0x08000000 if os.name == "nt" else 0)
        return (await pr.wait()) == 0
    except Exception:
        return False


async def observe(p, ris):
    r = ris.get(p["name"])
    if r:
        p["reg"] = r["status"]
        p["cucm_load"] = r["load"] or p["cucm_load"]
        p["cucm_inactive"] = r.get("inactive") or ""
        p["dl_status"], p["dl_reason"], p["dl_server"] = r.get("dl", ""), r.get("dl_reason", ""), r.get("dl_server", "")   # CUCM's "Download Status" for the phone (same RIS answer, no extra query)
        if r["ip"] and r["ip"] not in ("0.0.0.0", "::") and r["status"] != "Unknown":
            # take the IP whatever the status (Registered, PartiallyRegistered, Rejected...) so ping/web can start
            if p["ip"] != r["ip"]:
                log(p, f"IP {r['ip']} reported by CUCM (status {r['status']})" + (f" (was {p['ip']})" if p["ip"] else ""))
                p["ip_at"] = time.time()
                aud(p, "ip", f"Phone got IP {r['ip']}" + (f" (was {p['ip']})" if p["ip"] else ""))
            p["ip"] = r["ip"]
    if not p["ip"]:          # IP is unknown until CUCM reports it at registration
        p["ping"] = p["web"] = False
        return
    was = p["ping"]
    p["ping"] = await ping(p["ip"])
    h = p.setdefault("ping_hist", [])
    h.append([int(time.time()), 1 if p["ping"] else 0])      # drives the little heartbeat graph
    del h[:-200]
    if p["ping"] != was and p["state"] != "upgrading":
        log(p, "Ping replies" if p["ping"] else "Ping lost")
    p["checked"] = time.time()
    if p["ping"]:
        w, diag = await asyncio.to_thread(phone_web, p["ip"])
        p["web_fail"] = 0 if w else p.get("web_fail", 0) + 1
        p["web_diag"] = "" if w or p["web_fail"] < 3 else diag
        if bool(w) != p["web"]:
            log(p, "Phone web page reachable" if w else "Phone web page not reachable")
        p["web"] = bool(w)
        if w:
            if not p["active"]:
                log(p, f"Firmware read from phone: {w['active']}" + (f" (inactive {w['inactive']})" if w["inactive"] else ""))
            p["active"] = w["active"] or p["active"]   # phone web page = active version only
    else:
        p["web"] = False


def evaluate(p):
    """State machine, run once per tick after observation."""
    if p["state"] == "waiting_reg":
        if p["reg"] == "Registered":
            p["state"], p["detail"] = "ready", "Registered - run Stage 1 (CUCM firmware) or skip it"
            log(p, f"Registered (load {p['cucm_load'] or '?'})")
            aud(p, "registered", f"Phone registered with CUCM (firmware {p['active'] or p['cucm_load'] or '?'})" + (f", IP {p['ip']}" if p["ip"] else ""))
        elif p.get("ris_error"):
            p["detail"] = "Cannot ask CUCM for registration: " + p["ris_error"]
        elif p.get("ris_seen") is False:
            p["detail"] = "CUCM has no registration record for " + p["name"] + " yet (phone not contacted CUCM)"
        else:
            p["detail"] = f"CUCM status: {p['reg']} - waiting for Registered" + ("" if p["ping"] else " (no ping yet)")
        return
    if p["state"] != "upgrading" or p["phase"] != "verify":
        return
    kind, target = p["plan"][p["step"]]
    elapsed = time.time() - p["reset_at"]
    label = "Stage 1" if kind == "stage1" else "Stage 2 (MPP)"
    now = time.time()
    if p["ping"]:
        p["up_since"] = p.get("up_since") or now          # start of the current unbroken run of ping replies
    else:
        p["up_since"] = 0
    if not p["ping"]:
        if not p["saw_down"]:
            log(p, "Phone went down (rebooting / flashing)")
        p["saw_down"] = True
        p["detail"] = f"{label}: phone offline (rebooting/flashing)"
    elif kind == "mpp" and p["saw_down"] and now - p["up_since"] < STEADY_SECS:
        p["detail"] = f"{label}: phone is back - confirming it stays up ({int(STEADY_SECS - (now - p['up_since']))} s)"
    elif not p["web"]:
        p["detail"] = f"{label}: phone answers ping, web not up yet"
    elif load_match(p.get("cucm_inactive"), target) and not load_match(p["active"] or p["cucm_load"], target):
        p["detail"] = f"{label}: {target} downloaded, activating"
    else:
        p["detail"] = f"{label}: phone up, verifying load"
    web_ok = p["web"] and (load_match(p["active"], target) or (kind == "mpp" and "mpp" in p["active"].lower()))
    ris_ok = p["reg"] == "Registered" and load_match(p["cucm_load"], target)
    done = False
    if kind == "stage1":
        done = ris_ok or (web_ok and elapsed > 90 and p["saw_down"])
    else:
        steady = p["saw_down"] and p["ping"] and p["up_since"] and now - p["up_since"] >= STEADY_SECS
        done = bool(steady or (web_ok and p["saw_down"] and elapsed > 30))
        if steady and not web_ok:
            log(p, f"Phone has answered ping without a gap for {STEADY_SECS} s after the reset - MPP migration finished")
        if not done and p["saw_down"] and p["ping"] and not p["web"] and elapsed > 360 and p["reg"] != "Registered":
            log(p, "Phone is up but web not reachable - assuming MPP; verify manually")
            done = True
    if done:
        log(p, f"{label} complete: {p['active'] or p['cucm_load']}")
        complete_step(p)
    elif elapsed > STEP_TIMEOUT:
        p.update(state="error", error=f"{label} timed out after {STEP_TIMEOUT // 60} min", detail="Timed out")
        log(p, p["error"])


async def check_gone(c):
    """Phones deleted from CUCM outside this app: ONE batched SQL query for all tracked phones."""
    watch = [p for p in phones.values() if p["state"] in ("waiting_reg", "ready", "stage2_ready", "upgrading", "error")]
    if not watch:
        return
    try:
        present = await asyncio.to_thread(axl_call, c.existing_devices, [p["name"] for p in watch])
    except Exception:
        return                                   # cannot check right now - never remove on doubt
    for p in watch:
        if p["name"] in present:
            p["miss"] = 0
            continue
        p["miss"] = p.get("miss", 0) + 1
        if p["miss"] >= 2:                       # missing on two checks in a row = really gone
            log(p, "Phone no longer exists in CUCM (deleted outside this app) - removing from list")
            aud(p, "deleted", "Phone was deleted from CUCM outside this app - removed from the list")
            p.update(state="gone", phase="", plan=[], error="", gone_at=time.time(),
                     detail="Deleted from CUCM outside this app - removing from list")


async def monitor():
    ris, ris_t, gone_t = {}, 0.0, 0.0
    while True:
        try:
            now = time.time()
            for mac in [m for m, p in phones.items() if p["state"] == "gone" and now - p.get("gone_at", now) > GONE_SHOW]:
                phones.pop(mac, None)
                save_phones()
            if settings["host"] and now - gone_t >= GONE_CHECK:
                gone_t = now
                await check_gone(Cucm(settings))
            live = [p for p in phones.values() if p["state"] in ("waiting_reg", "ready", "stage2_ready", "upgrading", "error")]
            if live and settings["host"]:
                busy = any(p["state"] in ("waiting_reg", "upgrading", "error") for p in live)
                if time.time() - ris_t >= (RIS_FAST if busy else RIS_IDLE):
                    ris_t = time.time()
                    for p in live:
                        p["ris_busy"] = True
                    bump()
                    try:
                        ris = await asyncio.to_thread(Cucm(settings).ris, [p["name"] for p in live])
                        _h("ris", True)
                        for p in live:
                            p["ris_at"] = ris_t
                            p["ris_error"] = ""
                            p["ris_busy"] = False
                            p["ris_seen"] = p["name"] in ris
                    except Exception as e:
                        ris = {}
                        _h("ris", False, e)
                        for p in live:
                            p["ris_busy"] = False
                            p["ris_at"] = time.time()
                            p["ris_error"] = str(e)[:300]
                            if p["state"] == "upgrading" and not p.get("ris_warned"):
                                p["ris_warned"] = True
                                log(p, f"RIS poll failed: {e}")
                await asyncio.gather(*(observe(p, ris) for p in live))
                for p in live:
                    evaluate(p)
                for p in live:
                    await smart_skip(p)
                for p in live:
                    auto_step(p)
                save_phones()
        except Exception as e:
            print("monitor error", e)
        await asyncio.sleep(TICK)


@app.on_event("shutdown")
async def shutdown():
    global shutting_down
    shutting_down = True      # ends open SSE streams so Ctrl+C exits promptly


@app.on_event("startup")
def ensure_https():
    """HTTPS only: if this server was started without TLS (an older launcher), create the self-signed
    certificate and restart on the same port with HTTPS."""
    if not sys.argv or "uvicorn" not in sys.argv[0].lower():
        return                       # not started by uvicorn (tests, tools)
    want = os.environ.get("PHONEUPGRADE_HOST", "0.0.0.0")
    have = sys.argv[sys.argv.index("--host") + 1] if "--host" in sys.argv else "127.0.0.1"
    if "--ssl-keyfile" in sys.argv and have == want:
        return                       # already HTTPS on the right interfaces
    try:
        import make_cert
        if not make_cert.still_good():
            make_cert.make()
        port = int(sys.argv[sys.argv.index("--port") + 1]) if "--port" in sys.argv else PORT
    except Exception as e:
        print("HTTPS is not available (" + str(e) + ") - staying on HTTP")
        return
    print("Restarting with HTTPS...", flush=True)
    asyncio.get_running_loop().call_later(1.0, updater.restart, port, True, want)


def _quiet_conn_errors(loop, ctx):
    """Windows asyncio logs a traceback when a browser drops a connection abruptly (WinError 10054/10053/10058) while it
    is being cleaned up. Harmless - the request already finished - so hide just that; every other error still prints."""
    e = ctx.get("exception")
    if isinstance(e, (ConnectionResetError, ConnectionAbortedError)) and getattr(e, "winerror", None) in (10054, 10053, 10058):
        return
    loop.default_exception_handler(ctx)


@app.on_event("startup")
async def startup():
    asyncio.get_running_loop().set_exception_handler(_quiet_conn_errors)
    ensure_https()
    auth.load()
    audit.trim()
    pw = auth.bootstrap()
    if pw:
        bar = "=" * 60
        print("\n" + bar + "\n  First start - built-in administrator created\n  Username: admin\n  Password: " + pw + "\n  (shown once; change it in Settings > Users. Delete users.json to reset.)\n" + bar + "\n", flush=True)
    load_state()
    sync_tags()
    asyncio.create_task(monitor())
    asyncio.create_task(health_loop())


def ssh_port_probe():
    """Is the CUCM SSH port reachable? A plain TCP connect - no login, nothing is sent."""
    h = ssh_host()
    if not h:
        return
    try:
        with socket.create_connection((h, 22), timeout=3):
            _h("ssh", True)
    except Exception as e:
        _h("ssh", False, e)


async def health_probe():
    """At most ONE cheap AXL call (getCCMVersion) and one TCP connect; skipped when real traffic already proved it works."""
    _hc_last[0] = time.time()
    if settings.get("host") and settings.get("username") and time.time() - health["axl"]["t"] > 150:
        try:
            await asyncio.to_thread(axl_call, Cucm(settings).version)
        except Exception:
            pass
    if ssh_host() and settings.get("ssh_user"):
        await asyncio.to_thread(ssh_port_probe)


async def health_loop():
    await asyncio.sleep(5)
    while True:
        try:
            await health_probe()
        except Exception:
            pass
        await asyncio.sleep(180)


@app.get("/api/status")
def status(request: Request):
    """Connection health for the dashboard chips. Error text is only shown to administrators."""
    adm = request.state.me["role"] == "admin"

    def one(k, configured, off_text, wait_text, ok_text, bad_text):
        h = health[k]
        if not configured:
            return dict(state="off", text=off_text, t=0)
        if h["ok"] is None:
            return dict(state="wait", text=wait_text, t=0)
        if h["ok"]:
            return dict(state="ok", text=ok_text, t=h["t"])
        return dict(state="bad", text=bad_text + ((": " + h["err"]) if adm and h["err"] else ""), t=h["t"])
    ssh_i = ssh_info()
    ssh_extra = (f" Firmware list: {ssh_i['count']} loads read " + time.strftime("%d-%b-%y", time.localtime(ssh_i["fetched"])) + ".") if ssh_i["count"] else " Firmware list not read yet."
    return dict(
        stars=stars.get(request.state.me["username"], 0),
        axl=one("axl", bool(settings.get("host") and settings.get("username")), "CUCM is not set up yet (Settings)",
                "Not checked yet", "AXL answers - CUCM is reachable and the login works", "Cannot reach CUCM AXL"),
        ris=one("ris", bool(settings.get("host")), "CUCM is not set up yet (Settings)",
                "Checked while phones are being managed", "Registration (RIS) answers", "RIS is not answering"),
        ssh=one("ssh", bool(ssh_host() and settings.get("ssh_user")), "SSH is not set up (only needed to read the firmware list - Settings)",
                "Not checked yet", "SSH port 22 is reachable." + ssh_extra, "SSH port 22 is not reachable"))


@app.post("/api/status/check")
async def status_check(request: Request):
    if time.time() - _hc_last[0] > 8:          # a click never hammers CUCM: at most one probe per 8 s
        health["axl"]["t"] = 0
        await health_probe()
    return status(request)


@app.get("/api/help")
def help_page(request: Request):
    """The team quick-start guide (docs/Team-Quick-Start.html) for any signed-in user, with this app's real address filled in."""
    f = BASE / "docs" / "Team-Quick-Start.html"
    if not f.exists():
        raise HTTPException(404, "Help guide not found (docs/Team-Quick-Start.html)")
    page = f.read_text(encoding="utf-8")
    u = app_urls(request)
    shown = f"<b>{htmllib.escape(u['url'])}</b>" + (f" (or <b>{htmllib.escape(u['name'])}</b>)" if u["name"] != u["url"] else "")
    page = page.replace('<span class="ph">https://&lt;PC-NAME&gt;:8080</span>', shown)
    return HTMLResponse(page)


def _audit_who(request):
    me = request.state.me
    return None if me["role"] == "admin" else me["username"]


@app.get("/api/audit")
def audit_list(request: Request, limit: int = 500):
    return audit.read(limit, _audit_who(request))


@app.get("/api/audit/lifecycle")
def audit_lifecycle(request: Request):
    return audit.lifecycle(_audit_who(request))


@app.get("/api/audit/lifecycle/export")
def audit_lifecycle_export(request: Request):
    from fastapi.responses import Response
    return Response(audit.lifecycle_csv(_audit_who(request)), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=phone-lifecycle.csv"})


@app.get("/api/audit/export")
def audit_export(request: Request):
    from fastapi.responses import Response
    return Response(audit.to_csv(who=_audit_who(request)), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=audit-log.csv"})


@app.get("/api/stream")
async def stream(request: Request):
    me = request.state.me

    async def gen():
        seen = -1
        while not shutting_down:
            tags_changed()
            if seen != version:
                seen = version
                yield f"data: {json.dumps([p for p in phones.values() if visible(p, me)])}\n\n"
            else:
                yield ": ping\n\n"
            await asyncio.sleep(1)
    return StreamingResponse(gen(), media_type="text/event-stream")


PORT = int(os.environ.get("PHONEUPGRADE_PORT", "8080"))  # overridden per request below


@app.get("/api/update/check")
async def update_check(request: Request):
    me = getattr(request.state, "me", None) or {}
    if me.get("role") != "admin":                      # users only see the running version, never update info
        return dict(current=updater.local_version())
    return await asyncio.to_thread(updater.check)


@app.post("/api/update/apply")
async def update_apply(request: Request):
    audit.add("user", "Software update started by " + me_of(request), user=me_of(request))
    try:
        files = await asyncio.to_thread(updater.apply)
    except Exception as e:
        raise HTTPException(500, f"Update failed: {e}")
    asyncio.get_running_loop().call_later(1.0, updater.restart, request.url.port or PORT, request.url.scheme == "https", os.environ.get("PHONEUPGRADE_HOST", "0.0.0.0"))
    return {"updated": len(files), "restarting": True}


@app.get("/")
def index():
    return FileResponse(BASE / "index.html")
