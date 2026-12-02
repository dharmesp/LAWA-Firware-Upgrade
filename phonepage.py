"""Read the ACTIVE firmware (the "Version" / active load) from a phone's own web page."""
import re

import requests
import urllib3

urllib3.disable_warnings()

# Label priority: first label found wins (so a page listing several fields gives the active one).
ACTIVE_LABELS = ["active load id", "app load id", "application load id", "load id", "active load",
                 "version id", "version", "software version", "firmware version", "app version"]
XML_ACTIVE = ["apploadid", "activeloadid", "loadid", "versionid", "version", "softwareversion"]
LOAD_RE = re.compile(r"^(sip|sccp|cmterm|term)\w*[._][\w.\-]*\d[\w.\-]*$", re.I)
MPP_RE = re.compile(r"\b(sip\w*\.[\w.\-]*mpp[\w.\-]*)", re.I)
TAG_RE = re.compile(r"<(\w+)>\s*([^<]+?)\s*</\1>")
PATHS = ("DeviceInformationX", "DeviceInformation", "")


def tokens(html):
    t = re.sub(r"(?is)<(script|style).*?</\1>", " ", html)
    t = re.sub(r"<[^>]+>", chr(10), t).replace("&nbsp;", " ")
    return [x.strip() for x in t.split(chr(10)) if x.strip()]


def fetch(ip):
    """Returns (text, url, diag). diag explains why nothing could be read."""
    diag = []
    for scheme in ("http", "https"):
        for path in PATHS:
            url = f"{scheme}://{ip}/{path}"
            try:
                r = requests.get(url, timeout=3, verify=False)
            except requests.exceptions.ConnectTimeout:
                diag.append(f"{scheme}: timeout")
                break
            except requests.exceptions.ConnectionError:
                diag.append(f"{scheme}: connection refused")
                break
            except requests.RequestException as e:
                diag.append(f"{scheme}: {type(e).__name__}")
                break
            if r.ok and r.text.strip():
                return r.text, url, ""
            diag.append(f"{scheme}/{path}: HTTP {r.status_code}")
    return "", "", "; ".join(diag[-4:])


LOADNAME_IN = re.compile(r"((?:sip|sccp|cmterm|term)\w*[._][\w.\-]*\d[\w.\-]*)", re.I)


ROOTFS = re.compile(r"^(?:root@)?rootfs(\w+\.[\w.\-]+)$", re.I)


def clean(value):
    """'root@sip88xx.x' -> 'sip88xx.x'; 'rootfs88xx.x' -> 'sip88xx.x' (the phone reports its root filesystem name)."""
    r = ROOTFS.match((value or "").strip())
    if r:
        return "sip" + r.group(1)
    m = LOADNAME_IN.search(value or "")
    return m.group(1) if m else (value or "").strip()


def parse(text):
    return clean(_parse(text))


def _parse(text):
    """Active firmware string from a phone page ('' if not found)."""
    found = {}
    for tag, val in TAG_RE.findall(text):             # XML flavour (DeviceInformationX)
        found.setdefault(tag.lower(), val)
    for k in XML_ACTIVE:
        if found.get(k):
            return found[k]
    tk = tokens(text)                                   # HTML flavour: value follows its label
    low = [t.lower().rstrip(":") for t in tk]
    for label in ACTIVE_LABELS:
        for i, t in enumerate(low):
            if t == label and i + 1 < len(tk):
                return tk[i + 1]
    for t in tk:                                        # any token that looks like a load name
        if LOAD_RE.match(t):
            return t
    m = MPP_RE.search(text)
    return m.group(1) if m else ""


def phone_web(ip):
    """Returns (dict(active=..., inactive='', version=...) or None, diagnostic text)."""
    text, url, diag = fetch(ip)
    if not text:
        return None, diag or "no answer"
    active = parse(text)
    if active:
        return dict(active=active, inactive="", version=active), ""
    return None, f"page {url} answered but no version field found (use 'Show phone page text')"


def phone_web_text(ip):
    text, url, diag = fetch(ip)
    if not text:
        return f"No page: {diag}"
    nl = chr(10)
    body = nl.join(tokens(text)) if "<" in text else text
    return url + nl + nl + body[:4000]
