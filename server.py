#!/usr/bin/env python3
"""Self-hosted server: serves the dashboard, users, dashboards and watchlists, read/Important sync, sources and schedule.

Everything except the login page needs a logged-in account (see auth.py).
Standard library only (plus the dependencies of cyber_dashboard.py).
Run:  python server.py [--host 0.0.0.0] [--port 8080]
      python server.py --set-password NAME [--admin]   set a password (creates the account if needed)
      python server.py --users                         list accounts

Environment:
  ALLOWED_HOSTS       extra Host header values to accept (comma separated)
  NO_SCHEDULER        set to 1 to disable the built-in scheduler (updates only on demand)
  SCHEDULER_TICK      seconds between scheduler checks (default 20)
  ALLOW_PRIVATE_URLS  set to 1 to let the UI add sources on private/LAN addresses
  NVD_API_KEY         optional NVD API key: CVSS scores for more CVEs per update
  CVE_ENRICH          set to 0 to skip EPSS / CVSS lookups
  TELEGRAM_BOT_TOKEN  token of your Telegram bot (from @BotFather): turns on Telegram alerts and the daily report
  TELEGRAM_ALLOWED_CHATS  chat ids (comma separated) that may link to profiles; others are ignored
  COOKIE_SECURE       set to 1 when the dashboard is served over HTTPS (e.g. tailscale serve)
"""
import argparse
import ipaddress
import json
import os
import sqlite3
import threading
import time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import alerts
import auth
import cyber_dashboard as cd
import profiles
import telegram as tg
import trends

MAX_BODY = 1_000_000
SCHEDULER_TICK = max(1, int(os.environ.get("SCHEDULER_TICK", "20")))
ALLOWED_SUFFIXES = (".lan", ".local", ".home", ".home.arpa", ".ts.net")
UPDATE_LOCK = threading.Lock()   # held while an update runs
CONFIG_LOCK = threading.Lock()   # serialises edits of feeds.local.yml
REPORT_LOCK = threading.Lock()   # held while the daily reports are being sent
BUTTON_LOCK = threading.Lock()   # serialises updates of Telegram buttons
REPORT_RETRY = 15 * 60           # a report that failed is tried again after this many seconds
_report_failed = {}              # (kind, user id) -> time of the last failed report
TREND_LOCK = threading.Lock()    # one trend recount at a time


class ApiError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def host_allowed(header):
    """Blocks DNS-rebinding: accept IPs, single-label names, LAN/tailnet suffixes and ALLOWED_HOSTS."""
    host = (header or "").strip().lower()
    host = host[1:host.find("]")] if host.startswith("[") else host.split(":")[0]
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    extra = [h.strip().lower() for h in os.environ.get("ALLOWED_HOSTS", "").split(",") if h.strip()]
    return "." not in host or host.endswith(ALLOWED_SUFFIXES) or host in extra


def db():
    return sqlite3.connect(cd.DB, timeout=10)


def start_update(only=None):
    if not UPDATE_LOCK.acquire(blocking=False):
        raise ApiError(409, "An update is already running")

    def job():
        try:
            cd.run_update(only)
        except Exception as e:
            print(f"[!] update failed: {e}")
        finally:
            UPDATE_LOCK.release()

    threading.Thread(target=job, daemon=True).start()


def current_kev():
    """KEV ids from memory, or fetched when the server has not loaded them yet."""
    return cd.cached_kev() or cd.load_kev()


def sync_buttons(uid, urls):
    """The dashboard changed read / Important flags: update the buttons of Telegram messages about those stories."""
    if not tg.configured() or not urls:
        return

    def job():
        with BUTTON_LOCK:
            con = db()
            try:
                alerts.refresh_buttons(con, uid, urls)
            except Exception as e:
                print(f"[!] telegram buttons: {e}")
            finally:
                con.close()

    threading.Thread(target=job, daemon=True).start()


def find_source(name):
    return next((s for s in cd.load_config() if s["name"] == name), None)


# ---------- API handlers: take the JSON body, return a dict, raise ApiError on failure ----------

def _set_flags(table, uid, urls, flag):
    """Add/remove URLs in one of the per-user flag tables (table name is a constant, never user input)."""
    if not isinstance(urls, list):
        raise TypeError("urls must be a list")
    urls = [u for u in urls if isinstance(u, str)]
    con = db()
    try:
        with con:
            if flag:
                con.executemany(f"INSERT OR IGNORE INTO {table}(user_id, url) VALUES (?, ?)", [(uid, u) for u in urls])
            else:
                con.executemany(f"DELETE FROM {table} WHERE user_id = ? AND url = ?", [(uid, u) for u in urls])
    finally:
        con.close()
    return {"ok": True, "count": len(urls)}


def api_read(p, uid):
    out = _set_flags("user_read", uid, p["urls"], bool(p["read"]))
    sync_buttons(uid, [u for u in p["urls"] if isinstance(u, str)])
    return out


def api_important(p, uid):
    out = _set_flags("user_important", uid, p["urls"], bool(p["important"]))
    sync_buttons(uid, [u for u in p["urls"] if isinstance(u, str)])
    return out


def api_settings(p):
    """Currently one setting: how often the built-in scheduler refreshes all sources."""
    raw = p["refresh_minutes"]
    if isinstance(raw, bool):
        raise ApiError(400, "refresh_minutes must be a number")
    try:
        mins = int(raw)
    except (TypeError, ValueError):
        raise ApiError(400, "refresh_minutes must be a number")
    if mins != 0 and not cd.MIN_REFRESH_MIN <= mins <= cd.MAX_REFRESH_MIN:
        raise ApiError(400, f"Choose 0 (manual only) or {cd.MIN_REFRESH_MIN}-{cd.MAX_REFRESH_MIN} minutes")
    con = db()
    try:
        with con:
            cd.set_setting(con, "refresh_minutes", mins)
            cd.log(con, "settings", "info", f"refresh interval set to {mins} min" if mins else "scheduled updates turned off")
    finally:
        con.close()
    return {"ok": True, "refresh_minutes": mins}


def api_add(p):
    url = str(p.get("url", "")).strip()
    if not url:
        raise ApiError(400, "URL is required")
    if "://" not in url:
        url = "https://" + url
    kind = p.get("type", "detect")
    name = (str(p.get("name") or "").strip() or urlparse(url).netloc.removeprefix("www."))[:80]
    try:
        cd.validate_url(url)
        if kind == "detect":
            feed = cd.discover_feed(url)
            if not feed:
                raise ApiError(422, "No feed found on that page. Try 'Sitemap' or 'HTML scrape'.")
            cd.validate_url(feed)
            kind, url = "rss", feed
        elif kind not in ("rss", "sitemap", "scrape"):
            raise ApiError(400, "Unknown source type")
    except ValueError as e:
        raise ApiError(400, str(e))
    entry = {"name": name, "type": kind, "url": url}
    if kind == "sitemap" and str(p.get("url_contains") or "").strip():
        entry["url_contains"] = str(p["url_contains"]).strip()
    if kind == "scrape":
        if not str(p.get("item") or "").strip():
            raise ApiError(400, "Item selector is required for HTML scrape")
        entry["item"] = str(p["item"]).strip()
        for k in ("title", "link"):
            if str(p.get(k) or "").strip():
                entry[k] = str(p[k]).strip()
    with CONFIG_LOCK:
        if find_source(name):
            raise ApiError(409, f"A source named '{name}' already exists")
        local = cd.read_local()
        local.append(entry)
        cd.write_local(local)
    try:
        start_update(name)
        started = True
    except ApiError:
        started = False  # another update is running; the new source is picked up next run
    return {"ok": True, "name": name, "type": kind, "url": url, "updating": started}


def api_toggle(p):
    name, flag = str(p["name"]), bool(p["enabled"])
    with CONFIG_LOCK:
        if not find_source(name):
            raise ApiError(404, "Unknown source")
        local = cd.read_local()
        for e in local:
            if e.get("name") == name:
                e["enabled"] = flag
                break
        else:
            local.append({"name": name, "enabled": flag})  # override of a feeds.yml source
        cd.write_local(local)
    if flag:
        try:
            start_update(name)
        except ApiError:
            pass
    return {"ok": True}


def api_remove(p):
    name = str(p["name"])
    with CONFIG_LOCK:
        src = find_source(name)
        if not src:
            raise ApiError(404, "Unknown source")
        if src["origin"] != "local":
            raise ApiError(400, "This source comes from feeds.yml - disable it instead")
        cd.write_local([e for e in cd.read_local() if e.get("name") != name])
    con = db()
    try:
        with con:
            con.execute("DELETE FROM source_status WHERE name = ?", (name,))
    finally:
        con.close()
    return {"ok": True}


def api_update(p):
    only = p.get("source") or None
    if only and not find_source(only):
        raise ApiError(404, "Unknown source")
    start_update(only)
    return {"ok": True, "updating": True}


def known_sources():
    return {s["name"] for s in cd.load_config()}


def run_profiles(fn, *args):
    """Run a profiles.* / auth.* function in its own transaction and translate its errors to HTTP errors."""
    con = db()
    try:
        with con:
            return fn(con, *args)
    except LookupError as e:  # profiles.NotFound, unknown account
        raise ApiError(404, str(e))
    except ValueError as e:
        raise ApiError(400, str(e))
    finally:
        con.close()


def _uid(p):
    v = p.get("id")
    if isinstance(v, bool) or not isinstance(v, int):
        raise ApiError(400, "id must be a number")
    return v


def api_user_create(p, me):
    """Admin: a new account with an initial password (the user changes it in Config -> Account)."""
    role = p.get("role", "user")

    def create(con):
        auth.check_password(p.get("password"))
        uid = profiles.create_user(con, p.get("name"))
        auth.set_password(con, uid, p["password"])
        auth.set_role(con, uid, role)
        cd.log(con, "auth", "info", f"{me['name']} created the account {profiles.get_user(con, uid)['name']} ({role})")
        return uid

    return {"ok": True, "id": run_profiles(create)}


def api_user_rename(p, me):
    run_profiles(profiles.rename_user, _uid(p), p.get("name"))
    return {"ok": True}


def api_user_password(p, me):
    """Admin: reset somebody's password; all their sessions end."""
    uid = _uid(p)

    def reset(con):
        auth.set_password(con, uid, p.get("password"), me["session"] if uid == me["id"] else None)
        cd.log(con, "auth", "info", f"{me['name']} reset the password of {profiles.get_user(con, uid)['name']}")

    run_profiles(reset)
    return {"ok": True}


def api_user_role(p, me):
    uid = _uid(p)
    if uid == me["id"]:
        raise ApiError(400, "You cannot change your own role")
    run_profiles(auth.set_role, uid, p.get("role"))
    return {"ok": True}


def api_user_delete(p, me):
    uid = _uid(p)
    if uid == me["id"]:
        raise ApiError(400, "You cannot delete your own account")
    run_profiles(auth.check_delete, uid)
    run_alerts(alerts.delete_user, uid)  # tells the linked Telegram chat, if any
    run_profiles(profiles.delete_user, uid)
    run_profiles(auth.delete_user, uid)
    return {"ok": True}


def api_dash_create(p, uid):
    did = run_profiles(profiles.create_dashboard, uid, p.get("name"), bool(p.get("all")),
                       p.get("sources", []), known_sources(), bool(p.get("watch")))
    return {"ok": True, "id": did}


def api_dash_update(p, uid):
    run_profiles(profiles.update_dashboard, uid, int(p["id"]), p.get("name"), bool(p.get("all")),
                 p.get("sources", []), known_sources(), bool(p.get("watch")))
    return {"ok": True}


def api_dash_delete(p, uid):
    run_profiles(profiles.delete_dashboard, uid, int(p["id"]))
    return {"ok": True}


def api_watch(p, uid):
    terms = run_profiles(profiles.set_watch, uid, p.get("terms", ""))
    run_alerts(alerts.baseline, uid, current_kev())  # new terms do not resend the news of the last days
    threading.Thread(target=recount_trends, daemon=True).start()
    return {"ok": True, "terms": terms}


# ---------- own account ----------

def account_info(me):
    con = db()
    try:
        return dict(id=me["id"], name=me["name"], role=me["role"],
                    sessions=auth.list_sessions(con, me["id"], me["session"]))
    finally:
        con.close()


def api_account_password(p, me, ip):
    con = db()
    try:
        try:
            auth.verify_current(con, me["id"], p.get("current"), ip)
        except auth.Throttled as e:
            raise ApiError(429, str(e))
        except auth.AuthError as e:
            con.commit()  # keep the failed attempt
            raise ApiError(400, str(e))
        try:
            auth.set_password(con, me["id"], p.get("password"), me["session"])
        except ValueError as e:
            raise ApiError(400, str(e))
        cd.log(con, "auth", "info", f"{me['name']} changed their password (other sessions logged out)")
        con.commit()
    finally:
        con.close()
    return {"ok": True}


def api_account_logout_others(p, me):
    n = run_profiles(auth.logout_others, me["id"], me["session"])
    return {"ok": True, "count": n}


def api_account_end_session(p, me):
    run_profiles(auth.end_session, me["id"], p.get("id"))
    return {"ok": True}


# ---------- Telegram alerts ----------

def run_alerts(fn, *args):
    """Run an alerts.* function in its own transaction and translate its errors to HTTP errors."""
    con = db()
    try:
        with con:
            return fn(con, *args)
    except ValueError as e:
        raise ApiError(400, str(e))
    except tg.TelegramError as e:
        raise ApiError(502, f"Telegram: {e.description}")
    finally:
        con.close()


def _need_bot():
    if not tg.configured():
        raise ApiError(400, "Telegram is not set up: set TELEGRAM_BOT_TOKEN on the server and restart it (see README)")


def api_alerts_settings(p, me):
    if "base_url" in p and me["role"] != "admin":
        raise ApiError(403, "Only an admin can change the dashboard address")

    def save(con):
        if "base_url" in p:
            alerts.set_public_url(con, p["base_url"])
        alerts.save_settings(con, me["id"], p)
        alerts.baseline(con, me["id"], current_kev())  # changed rules apply to news from now on

    run_alerts(save)
    return dict(run_alerts(alerts.status, me["id"]), ok=True)


def api_alerts_link(p, uid):
    _need_bot()
    code = run_alerts(alerts.new_code, uid)
    try:
        url = alerts.link_url(code)
    except tg.TelegramError as e:
        raise ApiError(502, f"Telegram: {e.description}")
    return {"ok": True, "code": code, "url": url, "expires_in": alerts.CODE_TTL}


def api_alerts_unlink(p, uid):
    run_alerts(alerts.unlink, uid)
    return {"ok": True}


def api_alerts_test(p, uid):
    _need_bot()
    run_alerts(alerts.send_test, uid)
    return {"ok": True}


def api_alerts_report(p, uid):
    _need_bot()
    if p.get("kind") == "week":
        start = run_alerts(lambda con: alerts.send_week(con, uid, current_kev()))
        return {"ok": True, "week": start.isoformat()}
    day = run_alerts(lambda con: alerts.send_report(con, uid, current_kev()))
    return {"ok": True, "day": day.isoformat()}


def recount_trends():
    """In the background: new watchlist terms are counted over the news still in the database.
    Waits for a recount that is already running: it may have read the terms before the latest save."""
    TREND_LOCK.acquire()
    try:
        con = db()
        try:
            trends.rebuild(con)
            con.commit()
        finally:
            con.close()
    except Exception as e:
        print(f"[!] trends: {e}")
    finally:
        TREND_LOCK.release()


# path -> (handler, access). Access:
#   "user"  handler(body, user id): works on the caller's own data
#   "me"    handler(body, account): the caller's account (also gets the session)
#   "admin" handler(body) or handler(body, account): admins only
ROUTES = {
    "/api/read": (api_read, "user"), "/api/important": (api_important, "user"), "/api/watch": (api_watch, "user"),
    "/api/dashboards": (api_dash_create, "user"), "/api/dashboards/update": (api_dash_update, "user"),
    "/api/dashboards/delete": (api_dash_delete, "user"),
    "/api/alerts/settings": (api_alerts_settings, "me"), "/api/alerts/link": (api_alerts_link, "user"),
    "/api/alerts/unlink": (api_alerts_unlink, "user"), "/api/alerts/test": (api_alerts_test, "user"),
    "/api/alerts/report": (api_alerts_report, "user"),
    "/api/account/logout_others": (api_account_logout_others, "me"),
    "/api/account/end_session": (api_account_end_session, "me"),
    "/api/users": (api_user_create, "admin_me"), "/api/users/rename": (api_user_rename, "admin_me"),
    "/api/users/password": (api_user_password, "admin_me"), "/api/users/role": (api_user_role, "admin_me"),
    "/api/users/delete": (api_user_delete, "admin_me"),
    "/api/settings": (api_settings, "admin"), "/api/sources": (api_add, "admin"),
    "/api/sources/toggle": (api_toggle, "admin"), "/api/sources/remove": (api_remove, "admin"),
    "/api/update": (api_update, "admin"),
}
SECURITY_HEADERS = {
    "X-Frame-Options": "DENY", "Content-Security-Policy": "frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
}


def session_cookie(token, max_age=auth.SESSION_TTL):
    """HttpOnly: scripts cannot read it. SameSite=Lax: other sites cannot send it with requests that change
    anything, but links into the dashboard (e.g. "Open dashboard" in Telegram) still arrive logged in.
    Secure when COOKIE_SECURE=1 (served over HTTPS, e.g. with `tailscale serve`)."""
    cookie = f"{auth.COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    return cookie + ("; Secure" if os.environ.get("COOKIE_SECURE") == "1" else "")


def origin_allowed(origin, host, forwarded_host=None):
    """A POST must come from the dashboard itself (defence in depth next to SameSite and the JSON-only rule)."""
    if not origin:
        return True  # browsers send Origin with every fetch POST; other clients still need the session cookie
    oh = (urlparse(origin).hostname or "").lower()
    names = {(urlparse("//" + h).hostname or "").lower() for h in (host, forwarded_host) if h}
    names |= {h.strip().lower() for h in os.environ.get("ALLOWED_HOSTS", "").split(",") if h.strip()}
    return bool(oh) and oh in names


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json", headers=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in dict(SECURITY_HEADERS, **(headers or {})).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, where, headers=None):
        self._send(303, b"", "text/plain", dict(headers or {}, Location=where))

    def _guard(self):
        if host_allowed(self.headers.get("Host")):
            return True
        self._send(403, {"error": "Host not allowed. Set ALLOWED_HOSTS to add your hostname."})
        return False

    def _ip(self):
        """Client address; behind a local reverse proxy (e.g. tailscale serve) the one it forwards."""
        ip = self.client_address[0]
        fwd = self.headers.get("X-Forwarded-For")
        if fwd and ip in ("127.0.0.1", "::1"):
            ip = fwd.split(",")[-1].strip()
        return ip[:64]

    def _token(self):
        try:
            c = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        return c[auth.COOKIE].value if auth.COOKIE in c else None

    def _me(self):
        """The logged-in account, or None."""
        token = self._token()
        if not token:
            return None
        con = db()
        try:
            with con:
                return auth.session_user(con, token)
        finally:
            con.close()

    def do_GET(self):
        if not self._guard():
            return
        u = urlparse(self.path)
        try:
            self._get(u.path, parse_qs(u.query))
        except ApiError as e:
            self._send(e.code, {"error": str(e)})
        except (ValueError, KeyError, TypeError):
            self._send(400, {"error": "bad request"})

    def _get(self, path, qs):
        me = self._me()
        if path in ("/login", "/login.html"):
            if me:
                return self._redirect("/")
            con = db()
            try:
                ready = auth.any_password(con)
            finally:
                con.close()
            return self._send(200, LOGIN_PAGE.replace("__SETUP__", "" if ready else SETUP_NOTE).encode(),
                              "text/html; charset=utf-8")
        if path in ("/", "/index.html"):
            if not me:
                return self._redirect("/login")
            if not cd.OUT.exists():
                return self._send(503, b"Dashboard not built yet. Run: python cyber_dashboard.py", "text/plain")
            # every page load extends the cookie, like the session itself
            return self._send(200, cd.OUT.read_bytes(), "text/html; charset=utf-8",
                              {"Set-Cookie": session_cookie(self._token())})
        if not me:
            raise ApiError(401, "Not logged in")
        uid = me["id"]
        if path in ("/api/read", "/api/important"):
            table = "user_read" if path == "/api/read" else "user_important"
            con = db()
            try:
                urls = [r[0] for r in con.execute(f"SELECT url FROM {table} WHERE user_id = ?", (uid,))]
            finally:
                con.close()
            self._send(200, {("read" if path == "/api/read" else "important"): urls})
        elif path == "/api/me":
            self._send(200, account_info(me))
        elif path == "/api/watch":
            con = db()
            try:
                self._send(200, {"terms": profiles.get_watch(con, uid)})
            finally:
                con.close()
        elif path == "/api/trends":
            days = int(qs.get("days", ["30"])[0])
            if days not in trends.SERIES_DAYS:
                raise ApiError(400, "days must be one of " + ", ".join(map(str, trends.SERIES_DAYS)))
            con = db()
            try:
                self._send(200, trends.compute(con, series_days=days, watch_terms=profiles.get_watch(con, uid)))
            finally:
                con.close()
        elif path == "/api/alerts":
            self._send(200, run_alerts(alerts.status, uid))
        elif path == "/api/users":
            if me["role"] != "admin":
                raise ApiError(403, "Admins only")
            con = db()
            try:
                self._send(200, {"users": auth.list_accounts(con)})
            finally:
                con.close()
        elif path == "/api/dashboards":
            con = db()
            try:
                dashes = profiles.list_dashboards(con, uid)
                counts = cd.dashboard_unread(con, uid, dashes)
            finally:
                con.close()
            for d in dashes:
                d["unread"] = counts.get(d["id"], 0)
            self._send(200, {"dashboards": dashes})
        elif path == "/api/items":
            did = int(qs["dashboard"][0]) if "dashboard" in qs else None
            con = db()
            try:
                sources, watch = None, None
                if did is not None:
                    try:
                        sources, watch_only = profiles.dashboard_view(con, uid, did)
                    except profiles.NotFound as e:
                        raise ApiError(404, str(e))
                    if watch_only:
                        watch = profiles.get_watch(con, uid)
                payload = cd.items_payload(con, cd.cached_kev(), sources, uid, watch)
            finally:
                con.close()
            self._send(200, payload)
        elif path == "/api/config":
            con = db()
            try:
                snap = cd.config_snapshot(con)
            finally:
                con.close()
            snap["updating"] = UPDATE_LOCK.locked()
            if me["role"] != "admin":
                snap["log"] = []  # the log names accounts, chats and addresses
            self._send(200, snap)
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._guard():
            return
        path = self.path.split("?")[0]
        if path not in ROUTES and path not in ("/api/login", "/api/logout", "/api/account/password"):
            return self._send(404, {"error": "not found"})
        # Requiring JSON forces a CORS preflight, so other websites cannot call these endpoints.
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            return self._send(415, {"error": "expected application/json"})
        if not origin_allowed(self.headers.get("Origin"), self.headers.get("Host"), self.headers.get("X-Forwarded-Host")):
            return self._send(403, {"error": "Cross-origin request refused"})
        headers = None
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_BODY:
                raise ValueError("body too large")
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise TypeError("body must be an object")
            if path == "/api/login":
                out, headers = self._login(body)
            else:
                me = self._me()
                if not me:
                    raise ApiError(401, "Not logged in")
                if path == "/api/logout":
                    run_profiles(auth.logout, me["session"])
                    out, headers = {"ok": True}, {"Set-Cookie": session_cookie("", 0)}
                elif path == "/api/account/password":
                    out = api_account_password(body, me, self._ip())
                else:
                    handler, access = ROUTES[path]
                    if access.startswith("admin") and me["role"] != "admin":
                        raise ApiError(403, "Admins only")
                    out = (handler(body, me["id"]) if access == "user" else handler(body) if access == "admin"
                           else handler(body, me))
            code = 200
        except ApiError as e:
            code, out = e.code, {"error": str(e)}
        except (ValueError, KeyError, TypeError):
            code, out = 400, {"error": "bad request"}
        self._send(code, out, headers=headers)

    def _login(self, body):
        name, password = body.get("name"), body.get("password")
        if not isinstance(name, str) or not isinstance(password, str) or len(password) > auth.MAX_PASSWORD:
            raise ApiError(400, "Name and password are required")
        ip = self._ip()
        con = db()
        try:
            try:
                token, acc = auth.login(con, name, password, ip, self.headers.get("User-Agent", ""))
            except auth.Throttled as e:
                raise ApiError(429, str(e))
            except auth.AuthError:
                cd.log(con, "auth", "error", f"failed login as {name[:40]!r} from {ip}")
                con.commit()  # keep the failure count
                raise ApiError(401, "Wrong name or password")
            cd.log(con, "auth", "info", f"{acc['name']} logged in from {ip}")
            con.commit()
        finally:
            con.close()
        return {"ok": True, "name": acc["name"], "role": acc["role"]}, {"Set-Cookie": session_cookie(token)}


SETUP_NOTE = """<div class="note">No account has a password yet. On the server run
<code>python server.py --set-password Default</code> (or the name of your profile), then log in here.</div>"""

LOGIN_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Log in - Cyber News Dashboard</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1a1d21;--mute:#667;--bd:#dde1e6;--acc:#2563eb;--bad:#dc2626}
@media(prefers-color-scheme:dark){:root{--bg:#0f1216;--card:#171b21;--fg:#e6e9ee;--mute:#8b95a3;--bd:#2a313b;--acc:#60a5fa;--bad:#f87171}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh}
form{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:22px 24px;width:min(360px,92vw)}
h1{font-size:1.2rem;margin:0 0 14px}label{display:block;font-size:.85rem;color:var(--mute);margin:10px 0 4px}
input{width:100%;padding:10px 12px;border:1px solid var(--bd);border-radius:8px;background:var(--card);color:var(--fg);font:inherit}
button{margin-top:16px;width:100%;padding:10px;border:0;border-radius:8px;background:var(--acc);color:#fff;font:inherit;font-weight:600;cursor:pointer}
button:disabled{opacity:.6}.err{color:var(--bad);font-size:.88rem;margin-top:10px;min-height:1.2em}
.note{border:1px dashed var(--acc);color:var(--acc);border-radius:8px;padding:8px 12px;margin-bottom:12px;font-size:.85rem}
code{font-family:ui-monospace,monospace;font-size:.85em}
</style></head><body>
<form id="f"><h1>Cyber News Dashboard</h1>__SETUP__
<label for="n">User name</label><input id="n" name="username" autocomplete="username" required maxlength="40" autofocus>
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required maxlength="256">
<button id="b">Log in</button><div class="err" id="e" role="alert"></div></form>
<script>
document.getElementById("f").onsubmit=async ev=>{ev.preventDefault();const b=document.getElementById("b"),e=document.getElementById("e");
  b.disabled=true;e.textContent="";
  try{const r=await fetch("api/login",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({name:document.getElementById("n").value,password:document.getElementById("p").value})});
    let d={};try{d=await r.json()}catch(_){}
    if(r.ok){location.replace("./");return}
    e.textContent=d.error||("Error "+r.status)}
  catch(err){e.textContent="Cannot reach the server"}
  b.disabled=false;document.getElementById("p").select()};
</script></body></html>
"""


def rebuild_page():
    try:
        con = cd.init_db()
        try:
            cd.render(con, cd.load_kev())
        finally:
            con.close()
    except Exception as e:
        print(f"[!] could not rebuild the page at startup: {e}")


def scheduler():
    """Runs a full update whenever the configured interval has passed since the last run started."""
    time.sleep(5)
    while True:
        try:
            con = db()
            try:
                mins = cd.get_refresh_minutes(con)
                last = int(cd.get_setting(con, "last_run", 0) or 0)
            finally:
                con.close()
            if mins > 0 and time.time() - last >= mins * 60:
                try:
                    start_update()
                except ApiError:
                    pass  # an update is already running
            if tg.configured() and not REPORT_LOCK.locked():
                con = db()
                try:
                    due = [("day", u) for u in alerts.due_reports(con)] + [("week", u) for u in alerts.due_weeks(con)]
                finally:
                    con.close()
                if any(time.time() - _report_failed.get(k, 0) >= REPORT_RETRY for k in due):
                    threading.Thread(target=send_daily_reports, daemon=True).start()
        except Exception as e:
            print(f"[!] scheduler: {e}")
        time.sleep(SCHEDULER_TICK)


def send_daily_reports():
    """After midnight: fetch the news once more (if no update ran since midnight), then send the due daily and weekly reports."""
    if not REPORT_LOCK.acquire(blocking=False):
        return
    try:
        con = db()
        try:
            mins = cd.get_refresh_minutes(con)
            last = int(cd.get_setting(con, "last_run", 0) or 0)
        finally:
            con.close()
        if mins > 0 and last < alerts._midnight(alerts._day(time.time())) and UPDATE_LOCK.acquire(timeout=900):
            try:
                cd.run_update()
            except Exception as e:
                print(f"[!] update before the daily report failed: {e}")
            finally:
                UPDATE_LOCK.release()
        con = db()
        try:
            jobs = [("day", u) for u in alerts.due_reports(con)] + [("week", u) for u in alerts.due_weeks(con)]
            for key in jobs:
                kind, uid = key
                if time.time() - _report_failed.get(key, 0) < REPORT_RETRY:
                    continue
                name = "daily" if kind == "day" else "weekly"
                try:
                    if kind == "day":
                        sent = alerts.send_report(con, uid, current_kev(), scheduled=True)
                    else:
                        sent = alerts.send_week(con, uid, current_kev(), scheduled=True)
                    cd.log(con, "alerts", "info", f"{name} report for {sent.isoformat()} sent (user {uid})")
                    _report_failed.pop(key, None)
                except Exception as e:
                    _report_failed[key] = time.time()
                    cd.log(con, "alerts", "error", f"{name} report (user {uid}): {e}")
                con.commit()
        finally:
            con.close()
    finally:
        REPORT_LOCK.release()


def telegram_loop():
    """Long polling: receives /start codes, /raport and button presses. Outgoing HTTPS only, no open ports."""
    con = db()
    try:
        offset = int(cd.get_setting(con, "tg_offset", 0) or 0)
    finally:
        con.close()
    wait, last_error = 0, None
    while True:
        try:
            updates = tg.get_updates(offset, timeout=30)
            wait, last_error = 0, None
        except tg.TelegramError as e:
            if str(e) != last_error:  # log each new problem once, not every retry
                last_error = str(e)
                print(f"[!] telegram: {e}")
                con = db()
                try:
                    with con:
                        cd.log(con, "telegram", "error", f"getUpdates: {e}")
                finally:
                    con.close()
            wait = min(300, wait * 2 or 5)
            time.sleep(e.retry_after or wait)
            continue
        for upd in updates or []:
            offset = max(offset, int(upd.get("update_id", 0)) + 1)
            con = db()
            try:
                alerts.handle_update(con, upd, current_kev())
            except Exception as e:
                print(f"[!] telegram update: {type(e).__name__}: {e}")
            finally:
                cd.set_setting(con, "tg_offset", offset)
                con.commit()
                con.close()


def cli_set_password(name, admin=False):
    """Set a password from the server's console (the only way to set the first one). Creates the account if needed."""
    import getpass
    con = cd.init_db()
    try:
        acc = auth.user_by_name(con, name)
        uid = acc["id"] if acc else profiles.create_user(con, name)
        pw = getpass.getpass(f"New password for {name} (min {auth.MIN_PASSWORD} characters): ")
        if pw != getpass.getpass("Repeat it: "):
            print("The passwords differ - nothing changed.")
            return 1
        auth.set_password(con, uid, pw)
        if admin or auth.admins(con) == 0:
            auth.set_role(con, uid, "admin")
        cd.log(con, "auth", "info", f"password of {name} set on the server console")
        con.commit()
        role = auth.get_account(con, uid)["role"]
        print(f"{'Created the account' if not acc else 'Password set for'} {name} ({role}). Other sessions of it were logged out.")
        return 0
    except ValueError as e:
        print(f"Error: {e}")
        return 1
    finally:
        con.close()


def cli_users():
    con = cd.init_db()
    try:
        for a in auth.list_accounts(con):
            print(f"{a['name']:<40} {a['role']:<6} {'password set' if a['has_password'] else 'NO PASSWORD (cannot log in)'}")
    finally:
        con.close()
    return 0


def main():
    ap = argparse.ArgumentParser(description="Cyber news dashboard server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--set-password", metavar="NAME", help="set the password of an account (created if missing) and exit")
    ap.add_argument("--admin", action="store_true", help="with --set-password: make the account an admin")
    ap.add_argument("--users", action="store_true", help="list accounts and exit")
    args = ap.parse_args()
    if args.set_password:
        raise SystemExit(cli_set_password(args.set_password, args.admin))
    if args.users:
        raise SystemExit(cli_users())
    cd.init_db().close()  # make sure tables exist (and migrate an older database)
    # rebuild the page right away, so a new version of the UI is served without waiting for the next update
    threading.Thread(target=rebuild_page, daemon=True).start()
    if os.environ.get("NO_SCHEDULER") != "1":
        threading.Thread(target=scheduler, daemon=True).start()
    if tg.configured():
        threading.Thread(target=telegram_loop, daemon=True).start()
        print("Telegram alerts: on")
    con = cd.init_db()
    try:
        if not auth.any_password(con):
            print("[!] No account has a password yet, so nobody can log in. Run: python server.py --set-password NAME")
    finally:
        con.close()
    print(f"Serving on http://{args.host}:{args.port}")
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
