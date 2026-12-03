"""Local users, password hashing and login sessions (no external services).

users.json holds {username: {salt, hash, role, created}}; passwords are PBKDF2-SHA256 hashed.
The first visit (no users yet) creates the first administrator. Sessions live in memory.
"""
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from pathlib import Path

USERS_F = Path(__file__).parent / "users.json"
ITER = 200_000
SESSION_TTL = 12 * 3600
ROLES = ("admin", "user")
_lock = threading.Lock()
users = {}
sessions = {}      # token -> {user, exp}
fails = {}         # username -> (count, first_time, locked_until)


def load():
    global users
    try:
        users = json.loads(USERS_F.read_text(encoding="utf-8"))
    except Exception:
        users = {}


def _save():
    tmp = USERS_F.with_suffix(".tmp")
    tmp.write_text(json.dumps(users, indent=1), encoding="utf-8")
    tmp.replace(USERS_F)


def _hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), ITER).hex()


def valid_name(name):
    return bool(re.fullmatch(r"[A-Za-z0-9._@-]{2,40}", name or ""))


def check_password_rules(pw):
    if len(pw or "") < 8:
        raise ValueError("Password must be at least 8 characters")


def bootstrap():
    """No self-registration: if there are no users yet, create the built-in admin with a random
    password and return it (printed once in the console). Otherwise return None."""
    if users:
        return None
    pw = secrets.token_urlsafe(9)
    create("admin", pw, "admin", must_change=True)
    return pw


def create(name, password, role="user", must_change=False):
    name = (name or "").strip()
    if not valid_name(name):
        raise ValueError("Username: 2-40 characters, letters, digits . _ @ - only")
    if role not in ROLES:
        raise ValueError("Role must be admin or user")
    check_password_rules(password)
    with _lock:
        if any(u.lower() == name.lower() for u in users):
            raise ValueError("That username already exists")
        salt = secrets.token_hex(16)
        users[name] = dict(salt=salt, hash=_hash(password, salt), role=role, created=int(time.time()), must_change=must_change)
        _save()


def set_password(name, password, must_change=False, keep=None):
    """Admin reset (must_change=True makes it a temporary password) or a user's own change."""
    check_password_rules(password)
    with _lock:
        if name not in users:
            raise ValueError("No such user")
        salt = secrets.token_hex(16)
        users[name].update(salt=salt, hash=_hash(password, salt), must_change=must_change)
        _save()
    drop_sessions(name, keep)


def verify(name, password):
    u = users.get(name)
    return bool(u) and hmac.compare_digest(_hash(password or "", u["salt"]), u["hash"])


def change_own_password(name, current, new, keep_tok):
    """A user changing their own password. Right after signing in with a temporary password the
    current password is not asked again (they just typed it)."""
    u = users.get(name)
    if not u:
        raise ValueError("No such user")
    if not u.get("must_change") and not verify(name, current):
        raise ValueError("Current password is wrong")
    check_password_rules(new)
    if verify(name, new):
        raise ValueError("Choose a password different from the current one")
    if new.lower() == name.lower():
        raise ValueError("Password must not be the same as the username")
    set_password(name, new, must_change=False, keep=keep_tok)


def set_role(name, role):
    with _lock:
        if name not in users or role not in ROLES:
            raise ValueError("No such user or role")
        if users[name]["role"] == "admin" and role != "admin" and _admins() <= 1:
            raise ValueError("Cannot demote the last administrator")
        users[name]["role"] = role
        _save()


def delete(name):
    with _lock:
        if name not in users:
            raise ValueError("No such user")
        if users[name]["role"] == "admin" and _admins() <= 1:
            raise ValueError("Cannot delete the last administrator")
        del users[name]
        _save()
    drop_sessions(name)


def _admins():
    return sum(1 for u in users.values() if u["role"] == "admin")


def listing():
    return [dict(username=n, role=u["role"], created=u.get("created", 0), temp_password=bool(u.get("must_change"))) for n, u in sorted(users.items(), key=lambda x: x[0].lower())]


def login(name, password):
    """Returns a session token, or raises ValueError. Repeated failures lock the account briefly."""
    name = (name or "").strip()
    real = next((u for u in users if u.lower() == name.lower()), None)
    now = time.time()
    cnt, first, locked = fails.get(name.lower(), (0, now, 0))
    if locked > now:
        raise ValueError(f"Too many failed attempts - try again in {int(locked - now) + 1}s")
    u = users.get(real) if real else None
    # always hash so timing does not reveal whether the user exists
    salt = u["salt"] if u else "00" * 16
    ok = hmac.compare_digest(_hash(password or "", salt), u["hash"] if u else "x" * 64) and u is not None
    if not ok:
        if now - first > 300:
            cnt, first = 0, now
        cnt += 1
        fails[name.lower()] = (cnt, first, now + 30 if cnt >= 5 else 0)
        raise ValueError("Invalid username or password")
    fails.pop(name.lower(), None)
    tok = secrets.token_urlsafe(32)
    sessions[tok] = dict(user=real, exp=now + SESSION_TTL)
    return tok


def session_user(tok):
    s = sessions.get(tok or "")
    if not s:
        return None
    if s["exp"] < time.time() or s["user"] not in users:
        sessions.pop(tok, None)
        return None
    s["exp"] = time.time() + SESSION_TTL
    return dict(username=s["user"], role=users[s["user"]]["role"], must_change=bool(users[s["user"]].get("must_change")))


def logout(tok):
    sessions.pop(tok or "", None)


def drop_sessions(name, keep=None):
    for t in [t for t, s in sessions.items() if s["user"] == name and t != keep]:
        sessions.pop(t, None)
