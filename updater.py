"""Self-update from GitHub: download the repo zip, overwrite app files, restart."""
import io
import os
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import requests

REPO = "dharmesp/LAWA-Firware-Upgrade"
BRANCH = "main"
BASE = Path(__file__).parent
KEEP = {"settings.json", "phones.json", "ssh_loads.json", "users.json", "sessions.json", "stars.json", "durations.json", "audit.jsonl", "certs", ".venv", ".git", "__pycache__"}  # never overwritten
KEEP_IF_EXISTS = {"inventory.csv"}   # shipped with the app, but once it is on this PC the local copy (edited tags) wins


def local_version():
    f = BASE / "VERSION"
    return f.read_text().strip() if f.exists() else "0"


def remote_version():
    """Newest VERSION on GitHub. The API is fresher than raw.githubusercontent (which caches ~5 min)."""
    hdr = {"Cache-Control": "no-cache", "Accept": "application/vnd.github.raw", "User-Agent": "phone-upgrade-updater"}
    errs = []
    for url in (f"https://api.github.com/repos/{REPO}/contents/VERSION?ref={BRANCH}",
                f"https://raw.githubusercontent.com/{REPO}/{BRANCH}/VERSION?t={int(time.time())}"):
        try:
            r = _gh().get(url, headers=hdr, timeout=10)
            r.raise_for_status()
            return r.text.strip()
        except Exception as e:
            errs.append(str(e))
    raise RuntimeError(errs[-1])


def _vt(v):
    return tuple(int(x) if x.isdigit() else 0 for x in v.split("."))


def check():
    cur = local_version()
    try:
        rem = remote_version()
    except Exception as e:
        hint = " (repo is private or missing - it must be public for in-app updates)" if "404" in str(e) else ""
        return dict(current=cur, error=f"Cannot reach GitHub: {e}{hint}")
    return dict(current=cur, latest=rem, update_available=_vt(rem) > _vt(cur))


def _gh():
    """requests session for GitHub that trusts the Windows certificate store (corporate SSL inspection).
    Scoped to this session on purpose: patching ssl globally breaks the HTTPS server side."""
    s = requests.Session()
    try:
        import ssl
        import truststore
        ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

        class _A(requests.adapters.HTTPAdapter):
            def init_poolmanager(self, *a, **k):
                k["ssl_context"] = ctx
                super().init_poolmanager(*a, **k)
        s.mount("https://", _A())
    except Exception:
        pass
    return s


def apply():
    """Download + extract latest code over BASE. Returns list of updated files."""
    r = _gh().get(f"https://github.com/{REPO}/archive/refs/heads/{BRANCH}.zip", timeout=60)
    r.raise_for_status()
    z = zipfile.ZipFile(io.BytesIO(r.content))
    old_req = (BASE / "requirements.txt").read_bytes() if (BASE / "requirements.txt").exists() else b""
    done = []
    for info in z.infolist():
        if info.is_dir():
            continue
        parts = Path(info.filename).parts[1:]          # drop "<repo>-<branch>/" prefix
        if not parts or parts[0] in KEEP or (len(parts) == 1 and parts[0] in KEEP):
            continue
        dest = (BASE.joinpath(*parts)).resolve()
        if len(parts) == 1 and parts[0] in KEEP_IF_EXISTS and dest.exists():
            continue
        if BASE.resolve() not in dest.parents:           # zip-slip guard
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(z.read(info))
        done.append("/".join(parts))
    new_req = (BASE / "requirements.txt").read_bytes() if (BASE / "requirements.txt").exists() else b""
    if new_req != old_req:
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-r", str(BASE / "requirements.txt")], check=False)
    return done


def restart(port, https=False, host="0.0.0.0"):
    """Start a replacement server after this one has released the port, then exit."""
    flags = 0x08000000 | 0x00000008 if os.name == "nt" else 0   # no window | detached
    ssl = ""
    if https and (BASE / "certs" / "server.crt").exists():
        ssl = f',"--ssl-keyfile",r"{BASE / "certs" / "server.key"}","--ssl-certfile",r"{BASE / "certs" / "server.crt"}"'
    cmd = (f'import time,subprocess,sys;time.sleep(2);'
           f'subprocess.Popen([sys.executable,"-m","uvicorn","app:app","--http","gate:GatedProtocol","--host","{host}","--port","{port}","--timeout-graceful-shutdown","3"{ssl}],cwd=r"{BASE}")')
    subprocess.Popen([sys.executable, "-c", cmd], cwd=str(BASE), creationflags=flags,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    os._exit(0)
