"""Accounts, passwords, sessions and roles.

* Every profile (users table) is an account. A profile without a password cannot log in; the first
  password is set on the server (``python server.py --set-password NAME``), never from the web.
* Roles: ``admin`` manages sources, the schedule, users and the Telegram dashboard address;
  ``user`` manages their own dashboards, watchlist, alerts and flags. The oldest profile becomes
  admin when an older database is migrated, and the last admin cannot be removed.
* Passwords are hashed with scrypt (standard library), with a random salt per password.
* A session is a random token in an HttpOnly cookie. The database keeps only its SHA-256, so a
  copy of the database cannot be used to log in. Sessions last SESSION_TTL after the last use.
* Failed logins are counted per IP address and per account name; after FREE_FAILS the next attempt
  has to wait (30 s, doubling, at most LOCK_MAX), so guessing passwords takes forever.

All functions take an open sqlite3 connection and do not commit; the caller owns the transaction.
"""
import hashlib
import hmac
import secrets
import time

ROLES = ("admin", "user")
MIN_PASSWORD = 10
MAX_PASSWORD = 256
SESSION_TTL = 30 * 86400          # sliding: 30 days after the last use
TOUCH_EVERY = 3600                # last use is written at most once an hour
MAX_SESSIONS = 20                 # per account; the oldest are dropped
FREE_FAILS = 5
LOCK_BASE = 30
LOCK_MAX = 900
FAIL_RESET = 86400                # failures older than a day are forgotten
COOKIE = "cnd_session"
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1
_DUMMY = None                     # hash checked when the account does not exist (same timing)


class AuthError(Exception):
    """Wrong name or password (deliberately vague)."""


class Throttled(Exception):
    def __init__(self, wait):
        super().__init__(f"Too many failed attempts. Try again in {int(wait) + 1} s.")
        self.wait = wait


# ---------- schema ----------

def ensure_schema(con):
    cols = {r[1] for r in con.execute("PRAGMA table_info(users)")}
    if "password" not in cols:
        con.execute("ALTER TABLE users ADD COLUMN password TEXT")
    if "role" not in cols:
        con.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
    if not con.execute("SELECT 1 FROM users WHERE role = 'admin'").fetchone():
        con.execute("UPDATE users SET role = 'admin' WHERE id = (SELECT MIN(id) FROM users)")
    con.execute("""CREATE TABLE IF NOT EXISTS sessions(
        token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created INTEGER NOT NULL,
        last_seen INTEGER NOT NULL, ip TEXT, agent TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS login_failures(
        key TEXT PRIMARY KEY, count INTEGER NOT NULL, last INTEGER NOT NULL)""")
    con.commit()


# ---------- passwords ----------

def check_password(pw):
    if not isinstance(pw, str) or len(pw) < MIN_PASSWORD:
        raise ValueError(f"Password must have at least {MIN_PASSWORD} characters")
    if len(pw) > MAX_PASSWORD:
        raise ValueError(f"Password is too long (max {MAX_PASSWORD} characters)")
    return pw


def hash_password(pw):
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${dk.hex()}"


def verify_password(pw, stored):
    try:
        kind, n, r, p, salt, dk = (stored or "").split("$")
        if kind != "scrypt":
            return False
        got = hashlib.scrypt(str(pw).encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                             dklen=len(dk) // 2, maxmem=256 * 1024 * 1024)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got.hex(), dk)


def _dummy():
    global _DUMMY
    if _DUMMY is None:
        _DUMMY = hash_password(secrets.token_hex(16))
    return _DUMMY


# ---------- accounts ----------

def user_by_name(con, name):
    row = con.execute("SELECT id, name, role, password FROM users WHERE name = ? COLLATE NOCASE",
                      (" ".join(str(name or "").split()),)).fetchone()
    return dict(zip(("id", "name", "role", "password"), row)) if row else None


def get_account(con, uid):
    row = con.execute("SELECT id, name, role, password IS NOT NULL FROM users WHERE id = ?", (uid,)).fetchone()
    return dict(id=row[0], name=row[1], role=row[2], has_password=bool(row[3])) if row else None


def list_accounts(con):
    return [dict(id=i, name=n, role=r, has_password=bool(p)) for i, n, r, p in
            con.execute("SELECT id, name, role, password IS NOT NULL FROM users ORDER BY id")]


def any_password(con):
    return con.execute("SELECT 1 FROM users WHERE password IS NOT NULL LIMIT 1").fetchone() is not None


def set_password(con, uid, pw, keep_session=None):
    """New password; every session of the account except `keep_session` (a token hash) is logged out."""
    check_password(pw)
    if not get_account(con, uid):
        raise LookupError("Unknown user")
    con.execute("UPDATE users SET password = ? WHERE id = ?", (hash_password(pw), uid))
    con.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash IS NOT ?", (uid, keep_session))


def admins(con):
    return con.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]


def set_role(con, uid, role):
    if role not in ROLES:
        raise ValueError("Role must be admin or user")
    acc = get_account(con, uid)
    if not acc:
        raise LookupError("Unknown user")
    if acc["role"] == "admin" and role != "admin" and admins(con) <= 1:
        raise ValueError("The last admin cannot lose the admin role")
    con.execute("UPDATE users SET role = ? WHERE id = ?", (role, uid))
    if role != acc["role"]:
        con.execute("DELETE FROM sessions WHERE user_id = ?", (uid,))  # the new role applies at the next login


def check_delete(con, uid):
    acc = get_account(con, uid)
    if acc and acc["role"] == "admin" and admins(con) <= 1:
        raise ValueError("The last admin cannot be deleted")


def delete_user(con, uid):
    con.execute("DELETE FROM sessions WHERE user_id = ?", (uid,))


# ---------- login throttling ----------

def _keys(name, ip):
    return [f"ip:{ip}", "user:" + " ".join(str(name or "").split()).lower()]


def login_wait(con, name, ip, now=None):
    """Seconds to wait before the next attempt for this name / address (0: go ahead)."""
    now = now or time.time()
    wait = 0
    for key in _keys(name, ip):
        row = con.execute("SELECT count, last FROM login_failures WHERE key = ?", (key,)).fetchone()
        if row and row[0] >= FREE_FAILS and now - row[1] < FAIL_RESET:
            lock = min(LOCK_MAX, LOCK_BASE * 2 ** (row[0] - FREE_FAILS))
            wait = max(wait, row[1] + lock - now)
    return max(0, wait)


def _fail(con, name, ip, now):
    for key in _keys(name, ip):
        row = con.execute("SELECT count, last FROM login_failures WHERE key = ?", (key,)).fetchone()
        count = 1 if not row or now - row[1] >= FAIL_RESET else row[0] + 1
        con.execute("INSERT OR REPLACE INTO login_failures(key, count, last) VALUES (?,?,?)", (key, count, int(now)))


def login(con, name, password, ip, agent="", now=None):
    """Check the credentials and open a session. Returns (raw token, account); raises AuthError / Throttled."""
    now = now or time.time()
    wait = login_wait(con, name, ip, now)
    if wait > 0:
        raise Throttled(wait)
    acc = user_by_name(con, name)
    ok = verify_password(password, acc["password"] if acc and acc["password"] else _dummy())
    if not (acc and acc["password"] and ok):
        _fail(con, name, ip, now)
        raise AuthError("Wrong name or password")
    con.execute("DELETE FROM login_failures WHERE key IN (?, ?)", _keys(name, ip))
    return create_session(con, acc["id"], ip, agent, now), get_account(con, acc["id"])


def verify_current(con, uid, password, ip, now=None):
    """Check the current password before a change (throttled like a login). Raises AuthError / Throttled."""
    now = now or time.time()
    row = con.execute("SELECT name, password FROM users WHERE id = ?", (uid,)).fetchone()
    if not row:
        raise AuthError("Unknown user")
    wait = login_wait(con, row[0], ip, now)
    if wait > 0:
        raise Throttled(wait)
    if not (verify_password(password, row[1] or _dummy()) and row[1]):
        _fail(con, row[0], ip, now)
        raise AuthError("The current password is wrong")


# ---------- sessions ----------

def _hash(token):
    return hashlib.sha256(str(token).encode()).hexdigest()


def create_session(con, uid, ip="", agent="", now=None):
    now = int(now or time.time())
    token = secrets.token_urlsafe(32)
    con.execute("INSERT INTO sessions(token_hash, user_id, created, last_seen, ip, agent) VALUES (?,?,?,?,?,?)",
                (_hash(token), uid, now, now, str(ip)[:64], str(agent)[:200]))
    old = [h for (h,) in con.execute("SELECT token_hash FROM sessions WHERE user_id = ? ORDER BY last_seen DESC "
                                     "LIMIT -1 OFFSET ?", (uid, MAX_SESSIONS))]
    con.executemany("DELETE FROM sessions WHERE token_hash = ?", [(h,) for h in old])
    return token


def session_user(con, token, now=None):
    """The account of a valid session token (with 'session': its hash), or None. Extends the session."""
    if not token or len(token) > 100:
        return None
    now = int(now or time.time())
    h = _hash(token)
    row = con.execute("SELECT s.user_id, s.last_seen FROM sessions s JOIN users u ON u.id = s.user_id "
                      "WHERE s.token_hash = ? AND u.password IS NOT NULL", (h,)).fetchone()
    if not row:
        return None
    if now - row[1] > SESSION_TTL:
        con.execute("DELETE FROM sessions WHERE token_hash = ?", (h,))
        return None
    if now - row[1] > TOUCH_EVERY:
        con.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now, h))
    acc = get_account(con, row[0])
    return dict(acc, session=h) if acc else None


def logout(con, token_hash):
    con.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))


def logout_others(con, uid, keep):
    return con.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (uid, keep)).rowcount


def list_sessions(con, uid, current=None):
    """Sessions of an account; `id` is a prefix of the token hash (useless as a cookie)."""
    return [dict(id=h[:16], created=c, last_seen=l, ip=ip, agent=a, current=h == current) for h, c, l, ip, a in
            con.execute("SELECT token_hash, created, last_seen, ip, agent FROM sessions WHERE user_id = ? "
                        "ORDER BY last_seen DESC", (uid,))]


def end_session(con, uid, sid):
    if not isinstance(sid, str) or len(sid) != 16:
        raise ValueError("Unknown session")
    n = con.execute("DELETE FROM sessions WHERE user_id = ? AND substr(token_hash, 1, 16) = ?", (uid, sid)).rowcount
    if not n:
        raise ValueError("Unknown session")


def cleanup(con, now=None):
    now = int(now or time.time())
    con.execute("DELETE FROM sessions WHERE last_seen < ?", (now - SESSION_TTL,))
    con.execute("DELETE FROM login_failures WHERE last < ?", (now - FAIL_RESET,))
