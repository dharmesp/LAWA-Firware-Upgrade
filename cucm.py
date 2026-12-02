"""CUCM AXL / RIS / TFTP helpers and phone-web scraping (raw SOAP, no WSDL needed)."""
import re
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as esc

import requests
import urllib3

urllib3.disable_warnings()

# product = AXL product name. mpp=True only where Webex Calling supports the model
# (7841 needs hardware V04+). fam = regex for firmware load names of that family.
MODELS = {
    "8851": dict(product="Cisco 8851", proto="SIP", mpp=True, fam=r"^sip88xx\."),
    "7841": dict(product="Cisco 7841", proto="SIP", mpp=True, fam=r"^sip78xx\."),
    "8832": dict(product="Cisco 8832", proto="SIP", mpp=True, fam=r"^sip8832\."),
    "8831": dict(product="Cisco 8831", proto="SIP", mpp=False, fam=r"^sip8831\."),
    "7965": dict(product="Cisco 7965", proto="SCCP", mpp=False, fam=r"^(sccp|sip)45\."),
    "7945": dict(product="Cisco 7945", proto="SCCP", mpp=False, fam=r"^(sccp|sip)45\."),
    "7941": dict(product="Cisco 7941", proto="SCCP", mpp=False, fam=r"^(sccp|sip)41\."),
    "7942": dict(product="Cisco 7942", proto="SCCP", mpp=False, fam=r"^(sccp|sip)42\."),
    "7960": dict(product="Cisco 7960", proto="SCCP", mpp=False, fam=r"^p0"),
    "7937": dict(product="Cisco 7937", proto="SCCP", mpp=False, fam=r"^cmterm_7937"),
    "6921": dict(product="Cisco 6921", proto="SCCP", mpp=False, fam=r"^(sccp|sip)?(69|term69)"),
    "6901": dict(product="Cisco 6901", proto="SCCP", mpp=False, fam=r"^(sccp|sip)?(69|term06|6901)"),
}
for k, m in MODELS.items():
    m["tmpl"] = f"Standard {k} {m['proto']}"
    m["sec"] = f"Cisco {k} - Standard {m['proto']} Non-Secure Profile"


class AxlError(Exception):
    pass


def lname(tag):
    return tag.rsplit("}", 1)[-1]


def find_text(root, name):
    for e in root.iter():
        if lname(e.tag) == name and e.text and e.text.strip():
            return e.text.strip()
    return ""


class Cucm:
    def __init__(self, s):
        self.host = s["host"].strip()
        self.auth = (s["username"], s["password"])
        self.ver = s.get("axl_version") or "14.0"
        self.tftp = (s.get("tftp") or self.host).strip()
        self.last_raw = ""

    def _post(self, url, body, action, timeout=40):
        r = requests.post(
            url, data=body.encode(), auth=self.auth, verify=False, timeout=timeout,
            headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": action},
        )
        self.last_raw = r.text[:8000]
        try:
            root = ET.fromstring(r.content)
        except ET.ParseError:
            raise AxlError(f"HTTP {r.status_code}: {r.text[:200]}")
        if r.status_code >= 400:
            msg = find_text(root, "faultstring") or r.text[:200]
            raise AxlError(msg)
        return root

    def axl(self, method, inner=""):
        env = (
            '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
            f'xmlns:ns="http://www.cisco.com/AXL/API/{self.ver}"><soapenv:Header/><soapenv:Body>'
            f"<ns:{method}>{inner}</ns:{method}></soapenv:Body></soapenv:Envelope>"
        )
        return self._post(f"https://{self.host}:8443/axl/", env, f'"CUCM:DB ver={self.ver}"')

    # ---- AXL operations ----
    def version(self):
        return find_text(self.axl("getCCMVersion"), "version")

    def get_phone(self, name):
        return self.axl("getPhone", f"<name>{esc(name)}</name>")

    def phone_exists(self, name):
        try:
            self.get_phone(name)
            return True
        except AxlError as e:
            if "was not found" in str(e) or "not found" in str(e).lower():
                return False
            raise

    def add_phone(self, mac, model, settings):
        """Add a phone with line 1 (DN + partition from Settings) and the mandatory fields."""
        m = MODELS[model]
        name = "SEP" + mac
        pool = (settings.get("devicePoolName") or "").strip()
        cpp = (settings.get("commonPhoneConfigName") or "").strip()
        if not pool or not cpp:
            raise AxlError("Settings: Device Pool and Common Phone Profile are required")
        btn = ((settings.get("button_templates") or {}).get(model) or m["tmpl"]).strip()
        sec = ((settings.get("security_profiles") or {}).get(model) or m["sec"]).strip()
        loc = (settings.get("locationName") or "").strip() or "Hub_None"
        css = (settings.get("callingSearchSpaceName") or "").strip()
        sip = (settings.get("sipProfileName") or "").strip() or "Standard SIP Profile"
        owner = ""
        if (settings.get("owner_type") or "Anonymous") == "User":
            ou = (settings.get("owner_user") or "").strip()
            if not ou:
                raise AxlError("Settings: Owner is set to User but no Owner User ID given")
            owner = f"<ownerUserName>{esc(ou)}</ownerUserName>"   # Anonymous = element omitted
        line = ""
        if settings.get("assign_line", True):
            dn = (settings.get("line_dn") or "").strip()
            pt = (settings.get("line_partition") or "").strip()
            if not dn:
                raise AxlError("Settings: Line 1 directory number is required (phones do not register without a DN)")
            line = ("<lines><line><index>1</index><label>" + esc(dn) + "</label><dirn><pattern>" + esc(dn) + "</pattern>"
                    + (f"<routePartitionName>{esc(pt)}</routePartitionName>" if pt else "") + "</dirn></line></lines>")
        xml = (
            "<phone>"
            f"<name>{name}</name><description>temp phone for upgrade - {mac}</description>"
            f"<product>{esc(m['product'])}</product><model>{esc(m['product'])}</model>"
            f"<class>Phone</class><protocol>{m['proto']}</protocol><protocolSide>User</protocolSide>"
            + (f"<callingSearchSpaceName>{esc(css)}</callingSearchSpaceName>" if css else "")
            + f"<devicePoolName>{esc(pool)}</devicePoolName>"
            f"<commonPhoneConfigName>{esc(cpp)}</commonPhoneConfigName>"
            f"<locationName>{esc(loc)}</locationName>{owner}"
            "<useTrustedRelayPoint>Default</useTrustedRelayPoint>"
            "<builtInBridgeStatus>Default</builtInBridgeStatus>"
            "<packetCaptureMode>None</packetCaptureMode>"
            "<certificateOperation>No Pending Operation</certificateOperation>"
            "<deviceMobilityMode>Default</deviceMobilityMode>"
            f"<phoneTemplateName>{esc(btn)}</phoneTemplateName>"
            f"<securityProfileName>{esc(sec)}</securityProfileName>"
            + (f"<sipProfileName>{esc(sip)}</sipProfileName>" if m["proto"] == "SIP" else "")
            + line + "<vendorConfig><webAccess>0</webAccess></vendorConfig>"
            "</phone>"
        )
        self.axl("addPhone", xml)

    def list_names(self, method, extra_tags=""):
        """Names from a list* AXL call (device pools, profiles, button templates...)."""
        root = self.axl(method, f"<searchCriteria><name>%</name></searchCriteria><returnedTags><name/>{extra_tags}</returnedTags>")
        out = []
        for e in root.iter():
            if lname(e.tag) in ("devicePool", "commonPhoneConfig", "phoneButtonTemplate", "phoneSecurityProfile",
                                "sipProfile", "location", "css", "routePartition"):
                n = find_text(e, "name")
                if n:
                    out.append(n)
        return sorted(set(out), key=str.lower)

    def set_load(self, name, load, load_server=""):
        vc = f"<vendorConfig><loadServer>{esc(load_server)}</loadServer></vendorConfig>" if load_server else ""
        self.axl("updatePhone",
                 f'<name>{name}</name><loadInformation special="true">{esc(load)}</loadInformation>{vc}')

    def reset(self, name):
        self.axl("doDeviceReset", f"<deviceName>{name}</deviceName><isHardReset>true</isHardReset>")

    def remove_phone(self, name):
        self.axl("removePhone", f"<name>{name}</name>")

    def device_defaults(self):
        """{ 'Cisco 7841': {'load': 'sip78xx...', 'inactive': ''} }"""
        root = self.axl("listDeviceDefaults")
        out = {}
        for e in root.iter():
            if lname(e.tag) == "deviceDefaults":
                model = find_text(e, "model")
                if model:
                    out[model] = dict(load=find_text(e, "loadInformation"),
                                      inactive=find_text(e, "inactiveLoadInformation"))
        return out

    # ---- RIS ----
    def ris(self, names):
        """names: ['SEPAABB..'] -> {name: {status, ip, load}}"""
        if not names:
            return {}
        items = "".join(f"<soap:item><soap:Item>{n}</soap:Item></soap:item>" for n in names)
        env = (
            '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
            'xmlns:soap="http://schemas.cisco.com/ast/soap"><soapenv:Header/><soapenv:Body>'
            "<soap:selectCmDevice><soap:StateInfo></soap:StateInfo><soap:CmSelectionCriteria>"
            "<soap:MaxReturnedDevices>1000</soap:MaxReturnedDevices><soap:DeviceClass>Phone</soap:DeviceClass>"
            "<soap:Model>255</soap:Model><soap:Status>Any</soap:Status><soap:NodeName></soap:NodeName>"
            f"<soap:SelectBy>Name</soap:SelectBy><soap:SelectItems>{items}</soap:SelectItems>"
            "<soap:Protocol>Any</soap:Protocol><soap:DownloadStatus>Any</soap:DownloadStatus>"
            "</soap:CmSelectionCriteria></soap:selectCmDevice></soapenv:Body></soapenv:Envelope>"
        )
        root = self._post(f"https://{self.host}:8443/realtimeservice2/services/RISService70", env,
                          '"http://schemas.cisco.com/ast/soap/action/#RisPort#SelectCmDevice"', timeout=20)
        out = {}
        for e in root.iter():
            if lname(e.tag) == "item" and find_text(e, "Name").startswith("SEP") and find_text(e, "Status"):
                out[find_text(e, "Name")] = dict(
                    status=find_text(e, "Status"), ip=find_text(e, "IP"),
                    load=find_text(e, "ActiveLoadID") or find_text(e, "LoadID"), inactive=find_text(e, "InactiveLoadID"))
        return out

    # ---- TFTP ----
    def tftp_loads(self):
        names = set()
        for path in ("ConfigFileCacheList.txt",):
            try:
                r = requests.get(f"http://{self.tftp}:6970/{path}", timeout=8)
                if r.ok:
                    for n in re.findall(r"([A-Za-z0-9_.\-]+?)\.(?:loads|sbn|sebn|zup)\b", r.text):
                        names.add(n)
            except requests.RequestException:
                pass
        return names

    def tftp_has(self, load):
        for ext in ("loads", "sbn", "sebn"):
            try:
                if requests.head(f"http://{self.tftp}:6970/{load}.{ext}", timeout=5).status_code == 200:
                    return True
            except requests.RequestException:
                pass
        return False


# ---- phone web page ----
def _tokens(html):
    t = re.sub(r"(?is)<(script|style).*?</\1>", " ", html)
    t = re.sub(r"<[^>]+>", "\n", t)
    t = t.replace("&nbsp;", " ")
    return [x.strip() for x in t.split("\n") if x.strip()]


def _after(tokens, labels):
    for i, tk in enumerate(tokens):
        if tk.lower().rstrip(":") in labels and i + 1 < len(tokens):
            return tokens[i + 1]
    return ""


def phone_web(ip):
    """Returns dict(active, inactive, version) or None if the web server is not answering."""
    for scheme in ("http", "https"):
        for path in ("DeviceInformation", ""):
            try:
                r = requests.get(f"{scheme}://{ip}/{path}", timeout=3, verify=False)
            except requests.RequestException:
                continue
            if not r.ok:
                continue
            tk = _tokens(r.text)
            active = _after(tk, {"active load id", "load id"})
            inactive = _after(tk, {"inactive load id"})
            version = _after(tk, {"software version"})
            if not active and version:
                active = version
            if not active:
                m = re.search(r"(?i)\b(sip[\w]*\.[\w.\-]*mpp[\w.\-]*)", r.text)
                if m:
                    active = m.group(1)
            if active or inactive or version:
                return dict(active=active, inactive=inactive, version=version)
    return None
