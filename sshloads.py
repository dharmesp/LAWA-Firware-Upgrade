"""List every phone firmware load on the CUCM TFTP server via the OS-admin CLI:  file list tftp *.loads"""
import re
import time

LOAD_FILE = re.compile(r"([A-Za-z0-9_.\-]+?)\.loads\b")
PROMPT = re.compile(r"admin:\s*$")


def _read_until_prompt(chan, timeout):
    buf, end = "", time.time() + timeout
    while time.time() < end:
        if chan.recv_ready():
            buf += chan.recv(65535).decode("utf-8", "ignore")
            if PROMPT.search(buf.rstrip() + " ") or PROMPT.search(buf):
                break
        else:
            time.sleep(0.2)
    return buf


def list_tftp_loads(host, user, password, timeout=40):
    """Returns sorted set of load names (file name without .loads). Raises RuntimeError with a readable reason."""
    try:
        import paramiko
    except ImportError:
        raise RuntimeError("paramiko is not installed (run run.bat again or: pip install paramiko)")
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        cli.connect(host, port=22, username=user, password=password, timeout=15,
                    look_for_keys=False, allow_agent=False)
    except paramiko.AuthenticationException:
        raise RuntimeError("SSH login failed - use the OS Administrator account, not the AXL user")
    except Exception as e:
        raise RuntimeError(f"SSH connection failed: {e}")
    try:
        chan = cli.invoke_shell(width=200, height=50)
        _read_until_prompt(chan, 20)                       # banner + first prompt
        chan.send("file list tftp *.loads\n")
        out = _read_until_prompt(chan, timeout)
        chan.send("exit\n")
    finally:
        cli.close()
    names = {m.group(1) for m in LOAD_FILE.finditer(out)}
    if not names:
        raise RuntimeError("SSH worked but no .loads files were listed: " + out.strip()[-200:])
    return sorted(names)
