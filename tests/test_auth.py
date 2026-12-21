"""Accounts, sessions, throttling, roles, and the login rules of the HTTP server."""
import http.client
import json
import os
import sys
import threading

from http.server import ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import auth  # noqa: E402
import cyber_dashboard as cd  # noqa: E402
import profiles  # noqa: E402
import server  # noqa: E402

PW = "correct horse battery"


@pytest.fixture
def con(tmp_path):
    c = cd.init_db(str(tmp_path / "a.db"))
    yield c
    c.close()


# ---------- passwords + accounts ----------

def test_hash_and_verify():
    h = auth.hash_password(PW)
    assert h.startswith("scrypt$") and PW not in h
    assert auth.verify_password(PW, h) and not auth.verify_password(PW + "x", h)
    assert not auth.verify_password(PW, "garbage") and not auth.verify_password(PW, None)
    assert auth.hash_password(PW) != h  # salted


def test_password_rules():
    with pytest.raises(ValueError):
        auth.check_password("short")
    with pytest.raises(ValueError):
        auth.check_password("x" * (auth.MAX_PASSWORD + 1))


def test_migration_makes_the_first_profile_admin(con):
    acc = auth.get_account(con, 1)
    assert acc["role"] == "admin" and not acc["has_password"] and not auth.any_password(con)


def test_last_admin_is_protected(con):
    with pytest.raises(ValueError):
        auth.set_role(con, 1, "user")
    with pytest.raises(ValueError):
        auth.check_delete(con, 1)
    uid = profiles.create_user(con, "Bob")
    auth.set_role(con, uid, "admin")
    auth.set_role(con, 1, "user")  # fine now: Bob is an admin


# ---------- login + throttling ----------

def test_login_and_throttling(con):
    auth.set_password(con, 1, PW)
    t = 1_000_000
    for _ in range(auth.FREE_FAILS):
        with pytest.raises(auth.AuthError):
            auth.login(con, "Default", "wrong password", "1.2.3.4", now=t)
    with pytest.raises(auth.Throttled):
        auth.login(con, "Default", PW, "1.2.3.4", now=t + 1)  # even the right password waits
    with pytest.raises(auth.Throttled):
        auth.login(con, "default", PW, "5.6.7.8", now=t + 1)  # the account is throttled from any address
    token, acc = auth.login(con, "Default", PW, "1.2.3.4", now=t + auth.LOCK_BASE + 1)
    assert acc["name"] == "Default" and auth.login_wait(con, "Default", "1.2.3.4", t + 40) == 0


def test_unknown_user_and_no_password(con):
    with pytest.raises(auth.AuthError):
        auth.login(con, "nobody", PW, "ip")
    with pytest.raises(auth.AuthError):
        auth.login(con, "Default", "", "ip")  # no password set yet


# ---------- sessions ----------

def test_session_slides_and_expires(con):
    auth.set_password(con, 1, PW)
    t = 2_000_000
    token = auth.create_session(con, 1, now=t)
    assert auth.session_user(con, token, t + 10)["id"] == 1
    assert auth.session_user(con, token, t + auth.TOUCH_EVERY + 5)  # used: extended
    assert auth.session_user(con, token, t + auth.SESSION_TTL + 100)
    assert auth.session_user(con, token, t + 3 * auth.SESSION_TTL) is None
    assert auth.session_user(con, "nonsense") is None


def test_database_keeps_only_token_hashes(con):
    token = auth.create_session(con, 1)
    stored = [h for (h,) in con.execute("SELECT token_hash FROM sessions")]
    assert token not in stored and len(stored) == 1


def test_password_change_ends_other_sessions(con):
    auth.set_password(con, 1, PW)
    a, b = auth.create_session(con, 1), auth.create_session(con, 1)
    keep = auth.session_user(con, a)["session"]
    auth.set_password(con, 1, PW + "2", keep)
    assert auth.session_user(con, a) and auth.session_user(con, b) is None


def test_end_one_session(con):
    auth.set_password(con, 1, PW)
    a, b = auth.create_session(con, 1), auth.create_session(con, 1)
    me = auth.session_user(con, a)
    other = [s for s in auth.list_sessions(con, 1, me["session"]) if not s["current"]][0]
    auth.end_session(con, 1, other["id"])
    assert auth.session_user(con, b) is None and auth.session_user(con, a)


# ---------- HTTP server ----------

@pytest.fixture
def srv(tmp_path, monkeypatch):
    path = str(tmp_path / "s.db")
    c = cd.init_db(path)
    auth.set_password(c, 1, PW)
    uid = profiles.create_user(c, "Bob")
    auth.set_password(c, uid, PW)
    c.commit()
    c.close()
    out = tmp_path / "index.html"
    out.write_text("<html>dashboard</html>", encoding="utf-8")
    monkeypatch.setattr(cd, "DB", path)
    monkeypatch.setattr(cd, "OUT", out)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1]
    httpd.shutdown()


def req(port, method, path, body=None, cookie=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    h = {"Host": f"127.0.0.1:{port}"}
    if body is not None:
        h["Content-Type"] = "application/json"
    if cookie:
        h["Cookie"] = f"{auth.COOKIE}={cookie}"
    h.update(headers or {})
    c.request(method, path, json.dumps(body) if body is not None else None, h)
    r = c.getresponse()
    data = r.read()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, data


def login(port, name="Default", pw=PW):
    status, h, _ = req(port, "POST", "/api/login", {"name": name, "password": pw})
    assert status == 200, status
    cookie = h["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    return cookie.split(";")[0].split("=", 1)[1]


def test_everything_needs_a_login(srv):
    status, h, _ = req(srv, "GET", "/")
    assert status == 303 and h["location"] == "/login"
    assert req(srv, "GET", "/login")[0] == 200
    for path in ("/api/items", "/api/config", "/api/me", "/api/users", "/api/alerts"):
        assert req(srv, "GET", path)[0] == 401, path
    assert req(srv, "GET", "/api/me", headers={"X-User": "1"})[0] == 401  # the old header means nothing now
    assert req(srv, "POST", "/api/read", {"urls": ["x"], "read": True})[0] == 401
    assert req(srv, "POST", "/api/login", {"name": "Default", "password": "nope nope nope"})[0] == 401


def test_login_page_and_security_headers(srv):
    token = login(srv)
    status, h, body = req(srv, "GET", "/", cookie=token)
    assert status == 200 and b"dashboard" in body
    assert h["x-frame-options"] == "DENY" and h["referrer-policy"] == "no-referrer"
    assert req(srv, "GET", "/login", cookie=token)[0] == 303  # already logged in
    me = json.loads(req(srv, "GET", "/api/me", cookie=token)[2])
    assert me["name"] == "Default" and me["role"] == "admin" and me["sessions"][0]["current"]


def test_roles(srv):
    bob = login(srv, "Bob")
    assert req(srv, "POST", "/api/sources", {"url": "https://example.com"}, bob)[0] == 403
    assert req(srv, "POST", "/api/settings", {"refresh_minutes": 30}, bob)[0] == 403
    assert req(srv, "POST", "/api/users", {"name": "Eve", "password": PW}, bob)[0] == 403
    assert req(srv, "GET", "/api/users", cookie=bob)[0] == 403
    assert json.loads(req(srv, "GET", "/api/config", cookie=bob)[2])["log"] == []
    assert req(srv, "POST", "/api/alerts/settings", {"base_url": "http://x.ts.net"}, bob)[0] == 403
    assert req(srv, "POST", "/api/watch", {"terms": "Lazarus"}, bob)[0] == 200  # own data is fine
    admin = login(srv)
    assert req(srv, "POST", "/api/users", {"name": "Eve", "password": PW, "role": "user"}, admin)[0] == 200
    assert req(srv, "POST", "/api/users", {"name": "Mallory", "password": "short"}, admin)[0] == 400
    users = json.loads(req(srv, "GET", "/api/users", cookie=admin)[2])["users"]
    assert {u["name"] for u in users} == {"Default", "Bob", "Eve"}
    assert req(srv, "POST", "/api/users/delete", {"id": 1}, admin)[0] == 400  # not yourself


def test_cross_origin_post_is_refused(srv):
    token = login(srv)
    status = req(srv, "POST", "/api/watch", {"terms": "x y"}, token, {"Origin": "https://evil.example"})[0]
    assert status == 403
    assert req(srv, "POST", "/api/watch", {"terms": "x y"}, token, {"Origin": f"http://127.0.0.1:{srv}"})[0] == 200


def test_logout_and_password_change(srv):
    a, b = login(srv), login(srv)
    assert req(srv, "POST", "/api/account/password", {"current": "wrong wrong", "password": PW + "!"}, a)[0] == 400
    assert req(srv, "POST", "/api/account/password", {"current": PW, "password": PW + "!"}, a)[0] == 200
    assert req(srv, "GET", "/api/me", cookie=b)[0] == 401  # the other session was logged out
    status, h, _ = req(srv, "POST", "/api/logout", {}, a)
    assert status == 200 and "Max-Age=0" in h["set-cookie"]
    assert req(srv, "GET", "/api/me", cookie=a)[0] == 401
    assert login(srv, pw=PW + "!")


def test_admin_reset_logs_the_user_out(srv):
    bob, admin = login(srv, "Bob"), login(srv)
    users = json.loads(req(srv, "GET", "/api/users", cookie=admin)[2])["users"]
    bob_id = next(u["id"] for u in users if u["name"] == "Bob")
    assert req(srv, "POST", "/api/users/password", {"id": bob_id, "password": "a new password 1"}, admin)[0] == 200
    assert req(srv, "GET", "/api/me", cookie=bob)[0] == 401
    assert req(srv, "POST", "/api/users/role", {"id": bob_id, "role": "admin"}, admin)[0] == 200
    assert json.loads(req(srv, "GET", "/api/me", cookie=login(srv, "Bob", "a new password 1"))[2])["role"] == "admin"


def test_origin_helper():
    assert server.origin_allowed(None, "pi:8080")
    assert server.origin_allowed("http://pi:8080", "pi:8080")
    assert server.origin_allowed("https://pi.tail1.ts.net", "127.0.0.1:8080", "pi.tail1.ts.net")
    assert not server.origin_allowed("https://evil.example", "pi:8080")
    assert not server.origin_allowed("null", "pi:8080")


def test_throttled_login_over_http(srv):
    for _ in range(auth.FREE_FAILS):
        assert req(srv, "POST", "/api/login", {"name": "Bob", "password": "wrong password!"})[0] == 401
    status, _, body = req(srv, "POST", "/api/login", {"name": "Bob", "password": PW})
    assert status == 429 and b"Try again" in body
