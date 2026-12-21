"""Telegram alerts and the daily report.

* Every user can link one Telegram chat (a private chat or a group) with a one-time code:
  the dashboard shows a t.me/<bot>?start=<code> link, the bot receives "/start <code>".
* After each update, every story of the last WINDOW seconds is checked against the user's rules
  (CVE in CISA KEV, watchlist hit, score >= threshold). One Telegram message = one story.
* Deduplication is per (story, reason): a story is announced once; when it later gets a new reason
  (e.g. its CVE is added to KEV) an update is sent as a reply to the first message.
  A story counts as announced when any of its article URLs was announced, because cluster ids
  can change when the stories are recomputed.
* "Baseline": when a chat is linked or the rules / watchlist change, everything that matches right
  now is marked as announced, so the chat is not flooded with older news.
* The buttons under a message (Important / Read) set the same flags as the dashboard, and changes
  made in the dashboard update the buttons in Telegram.
* A daily report (top stories of the previous day, plus what is rising) is sent after midnight, local time of
  the server, and on the /raport command. A weekly report (top stories of the week, trends, numbers) is sent
  on Monday after midnight and on the /tydzien command.

Who can use the bot: anybody on Telegram can write to it, so the server decides.
* Chats that are not linked get no answer at all, except to a valid link code.
* TELEGRAM_ALLOWED_CHATS (comma separated chat ids, set on the server) limits linking, alerts and
  reports to those chats, so even someone with access to the dashboard cannot link their own chat.
* At most START_LIMIT link attempts per chat and hour; rejected attempts are written to the log.
* When a profile is linked to another chat or disconnected, the previous chat is told.

Summaries are the RSS excerpts, cleaned up and cut to 1-2 sentences, in the language of the source.
The message language setting only changes the labels and buttons.

Functions take an open sqlite3 connection. Those that talk to Telegram commit after each message,
so the database is never locked while waiting for the network.
"""
import html
import json
import os
import re
import secrets
import time
from datetime import date, datetime, timedelta

import intel
import telegram as tg
import trends

WINDOW = 72 * 3600            # stories of the last 3 days are (re)checked on every update
REPORT_TOP = 10
CODE_TTL = 600                # link codes are valid for 10 minutes
CODE_LEN = 8
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
MAX_EXCERPT = 300
MSG_LIMIT = 3800              # Telegram allows 4096 characters per message
SEND_GAP = 1.0                # seconds between messages to one chat (Telegram: about 1 message/second)
BUTTON_DAYS = 7               # dashboard changes update the buttons of messages up to this age
KEEP_MESSAGES = 30 * 86400
LANGS = ("pl", "en")
DEFAULTS = dict(enabled=True, on_watch=True, on_kev=True, on_score=True, min_score=70, daily_cap=30,
                report=True, weekly=True, lang="pl")
FLAGS = ("enabled", "on_watch", "on_kev", "on_score", "report", "weekly")
TREND_LINE = 3                # rising names in the daily report
WEEK_TRENDS = 5               # rising / new names in the weekly report
START_LIMIT = 5               # /start attempts per chat ...
START_WINDOW = 3600           # ... per hour
_starts = {}                  # chat id -> times of recent /start attempts (memory of the server process)

T = {
    "pl": dict(
        score="Ocena", reason="Powód", also="Także", kev="CISA KEV", score_rule="ocena ≥ {min}",
        watch="watchlista", update="Aktualizacja", upd_kev="CVE trafiło do CISA KEV",
        upd_score="ocena wzrosła do {score} (próg {min})", upd_watch="pasuje do watchlisty: {hits}",
        btn_imp="Ważne", btn_read="Przeczytane", btn_dash="Otwórz dashboard",
        imp_on="Oznaczono jako ważne", imp_off="Usunięto oznaczenie „ważne”",
        read_on="Oznaczono jako przeczytane", read_off="Oznaczono jako nieprzeczytane",
        cap="Osiągnięto dzienny limit alertów ({cap}). Kolejne historie z dzisiaj znajdziesz w dashboardzie "
            "i w raporcie dziennym.",
        report_title="Raport dnia {day}", report_sub="Najważniejsze historie: {n} z {total}",
        report_empty="Tego dnia nie pojawiły się żadne nowe historie.",
        rising="📈 Rośnie", new="🆕 Nowe",
        week_title="Raport tygodnia {start} – {end}",
        week_stats="{articles} · {stories} · {sources} · watchlista: {watch}",
        week_trends="Trendy (vs poprzedni tydzień)", week_top="Najważniejsze historie: {n} z {total}",
        week_empty="W tym tygodniu nie pojawiły się żadne nowe historie.",
        test="✅ Test: powiadomienia z Cyber News Dashboard działają.",
        linked="✅ Połączono z profilem <b>{name}</b>. Tutaj będą przychodzić alerty i raport dzienny.\n\n"
               "Komendy: /raport – raport za poprzedni dzień, /tydzien – raport za poprzedni tydzień.",
        relinked="⚠️ Profil <b>{name}</b> został połączony z innym czatem Telegram. Tutaj nie będą już przychodzić "
                 "alerty. Jeśli to nie Ty, zmień hasło w dashboardzie i odłącz tamten czat.",
        unlinked="Ten czat został odłączony od profilu <b>{name}</b>. Alerty i raporty nie będą już tu przychodzić.",
        not_linked="Ten czat nie jest połączony z dashboardem. Połącz go w dashboardzie: Config → Telegram alerts.",
        help="Bot Cyber News Dashboard.\n\n/raport – raport za poprzedni dzień\n/tydzien – raport za poprzedni tydzień\n\n"
             "Ustawienia alertów zmienisz w dashboardzie: Config → Telegram alerts."),
    "en": dict(
        score="Score", reason="Why", also="Also", kev="CISA KEV", score_rule="score ≥ {min}",
        watch="watchlist", update="Update", upd_kev="the CVE was added to CISA KEV",
        upd_score="score rose to {score} (threshold {min})", upd_watch="matches the watchlist: {hits}",
        btn_imp="Important", btn_read="Read", btn_dash="Open dashboard",
        imp_on="Flagged as Important", imp_off="Important flag removed",
        read_on="Marked as read", read_off="Marked as unread",
        cap="Daily alert limit reached ({cap}). Today's other stories are in the dashboard and in the daily report.",
        report_title="Daily report {day}", report_sub="Top stories: {n} of {total}",
        report_empty="No new stories that day.",
        rising="📈 Rising", new="🆕 New",
        week_title="Weekly report {start} – {end}",
        week_stats="{articles} · {stories} · {sources} · watchlist: {watch}",
        week_trends="Trends (vs the week before)", week_top="Top stories: {n} of {total}",
        week_empty="No new stories this week.",
        test="✅ Test: Cyber News Dashboard notifications work.",
        linked="✅ Linked to the profile <b>{name}</b>. Alerts and the daily report will arrive here.\n\n"
               "Commands: /report – report for the previous day, /week – report for the previous week.",
        relinked="⚠️ The profile <b>{name}</b> was linked to another Telegram chat. Alerts will no longer arrive "
                 "here. If this was not you, change your dashboard password and disconnect that chat.",
        unlinked="This chat was disconnected from the profile <b>{name}</b>. Alerts and reports will no longer arrive here.",
        not_linked="This chat is not linked to the dashboard. Link it in the dashboard: Config → Telegram alerts.",
        help="Cyber News Dashboard bot.\n\n/report – report for the previous day\n/week – report for the previous week\n\n"
             "Alert settings are in the dashboard: Config → Telegram alerts."),
}


# ---------- schema ----------

def ensure_schema(con):
    con.execute("""CREATE TABLE IF NOT EXISTS alert_settings(
        user_id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
        on_watch INTEGER NOT NULL DEFAULT 1, on_kev INTEGER NOT NULL DEFAULT 1, on_score INTEGER NOT NULL DEFAULT 1,
        min_score INTEGER NOT NULL DEFAULT 70, daily_cap INTEGER NOT NULL DEFAULT 30,
        report INTEGER NOT NULL DEFAULT 1, lang TEXT NOT NULL DEFAULT 'pl', report_day TEXT, cap_day TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS telegram_chats(
        user_id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL, title TEXT, linked INTEGER, error TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS telegram_codes(
        code TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires INTEGER NOT NULL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS alert_sent(
        user_id INTEGER NOT NULL, url TEXT NOT NULL, reason TEXT NOT NULL, ts INTEGER NOT NULL,
        PRIMARY KEY(user_id, url, reason))""")
    con.execute("""CREATE TABLE IF NOT EXISTS alert_messages(
        chat_id INTEGER NOT NULL, message_id INTEGER NOT NULL, user_id INTEGER NOT NULL, kind TEXT NOT NULL,
        best_url TEXT, urls TEXT, imp INTEGER, read INTEGER, ts INTEGER NOT NULL,
        PRIMARY KEY(chat_id, message_id))""")
    cols = {r[1] for r in con.execute("PRAGMA table_info(alert_settings)")}
    if "weekly" not in cols:
        con.execute("ALTER TABLE alert_settings ADD COLUMN weekly INTEGER NOT NULL DEFAULT 1")
    if "week_day" not in cols:
        con.execute("ALTER TABLE alert_settings ADD COLUMN week_day TEXT")
    con.commit()


def cleanup(con, now=None):
    """Retention: called by every update after old items were deleted."""
    now = now or int(time.time())
    con.execute("DELETE FROM alert_sent WHERE url NOT IN (SELECT url FROM items)")
    con.execute("DELETE FROM alert_messages WHERE ts < ?", (now - KEEP_MESSAGES,))
    con.execute("DELETE FROM telegram_codes WHERE expires < ?", (now,))


def delete_user(con, uid):
    unlink(con, uid)
    for table in ("alert_settings", "telegram_chats", "telegram_codes", "alert_sent", "alert_messages"):
        con.execute(f"DELETE FROM {table} WHERE user_id = ?", (uid,))


# ---------- settings ----------

def get_settings(con, uid):
    row = con.execute("SELECT enabled, on_watch, on_kev, on_score, min_score, daily_cap, report, weekly, lang, "
                      "report_day, cap_day, week_day FROM alert_settings WHERE user_id = ?", (uid,)).fetchone()
    if not row:
        return dict(DEFAULTS, report_day=None, cap_day=None, week_day=None)
    out = dict(zip(("enabled", "on_watch", "on_kev", "on_score", "min_score", "daily_cap", "report", "weekly", "lang",
                    "report_day", "cap_day", "week_day"), row))
    for k in FLAGS:
        out[k] = bool(out[k])
    if out["lang"] not in LANGS:
        out["lang"] = DEFAULTS["lang"]
    return out


def _ensure_settings(con, uid):
    con.execute("INSERT OR IGNORE INTO alert_settings(user_id) VALUES (?)", (uid,))


def _int(p, key, lo, hi, label):
    raw = p.get(key)
    if isinstance(raw, bool):
        raise ValueError(f"{label} must be a number")
    try:
        v = int(raw)
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be a number")
    if not lo <= v <= hi:
        raise ValueError(f"{label}: choose {lo}-{hi}")
    return v


def save_settings(con, uid, p):
    """Validate and store the rules of `uid`. Missing keys keep their current value."""
    cur = get_settings(con, uid)
    new = {k: bool(p[k]) if k in p else cur[k] for k in FLAGS}
    new["min_score"] = _int(p, "min_score", 0, 100, "Score threshold") if "min_score" in p else cur["min_score"]
    new["daily_cap"] = _int(p, "daily_cap", 1, 200, "Daily limit") if "daily_cap" in p else cur["daily_cap"]
    lang = p.get("lang", cur["lang"])
    if lang not in LANGS:
        raise ValueError("Language must be pl or en")
    new["lang"] = lang
    _ensure_settings(con, uid)
    con.execute("UPDATE alert_settings SET enabled=?, on_watch=?, on_kev=?, on_score=?, min_score=?, daily_cap=?, "
                "report=?, weekly=?, lang=? WHERE user_id=?",
                (int(new["enabled"]), int(new["on_watch"]), int(new["on_kev"]), int(new["on_score"]),
                 new["min_score"], new["daily_cap"], int(new["report"]), int(new["weekly"]), new["lang"], uid))
    return get_settings(con, uid)


def public_url(con):
    row = con.execute("SELECT value FROM settings WHERE key = 'public_url'").fetchone()
    return row[0] if row and row[0] else ""


def set_public_url(con, raw):
    """Address of the dashboard for the 'Open dashboard' button ('' removes the button). Only a link: never fetched."""
    from urllib.parse import urlparse
    url = str(raw or "").strip()
    if url:
        u = urlparse(url)
        if u.scheme not in ("http", "https") or not u.hostname or len(url) > 200 or not url.isprintable():
            raise ValueError("Dashboard address must be an http:// or https:// URL")
    con.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('public_url', ?)", (url,))
    return url


# ---------- linking ----------

def allowed_chats():
    """Chat ids from TELEGRAM_ALLOWED_CHATS, or None when the variable is not set (every chat may link)."""
    ids = set()
    for part in re.split(r"[,;\s]+", os.environ.get("TELEGRAM_ALLOWED_CHATS", "")):
        try:
            ids.add(int(part))
        except ValueError:
            pass
    return ids or None


def chat_allowed(chat_id):
    allowed = allowed_chats()
    return allowed is None or chat_id in allowed


def _log(con, level, message):
    con.execute("INSERT INTO fetch_log(ts, source, level, message) VALUES (?,?,?,?)",
                (int(time.time()), "telegram", level, message[:500]))


def _user_name(con, uid):
    row = con.execute("SELECT name FROM users WHERE id = ?", (uid,)).fetchone()
    return row[0] if row else str(uid)


def _notify(con, chat_id, uid, key):
    """Tell a chat that it no longer belongs to the profile (best effort)."""
    try:
        tg.send_message(chat_id, T[get_settings(con, uid)["lang"]][key].format(name=_e(_user_name(con, uid))))
    except tg.TelegramError:
        pass


def chat_of(con, uid):
    row = con.execute("SELECT chat_id, title, linked, error FROM telegram_chats WHERE user_id = ?", (uid,)).fetchone()
    return dict(zip(("chat_id", "title", "linked", "error"), row)) if row else None


def new_code(con, uid, now=None):
    now = now or int(time.time())
    con.execute("DELETE FROM telegram_codes WHERE expires < ? OR user_id = ?", (now, uid))
    code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LEN))
    con.execute("INSERT INTO telegram_codes(code, user_id, expires) VALUES (?, ?, ?)", (code, uid, now + CODE_TTL))
    return code


def link_url(code):
    return f"https://t.me/{tg.get_me()['username']}?start={code}"


def link(con, code, chat_id, title, kev, now=None):
    """Link the chat to the owner of a valid code; returns the user id or None."""
    now = now or int(time.time())
    code = str(code or "").strip().upper()
    if not chat_allowed(chat_id) or len(code) != CODE_LEN or any(c not in CODE_ALPHABET for c in code):
        return None
    row = con.execute("SELECT user_id FROM telegram_codes WHERE code = ? AND expires >= ?", (code, now)).fetchone()
    if not row:
        return None
    uid = row[0]
    old = chat_of(con, uid)
    con.execute("DELETE FROM telegram_codes WHERE user_id = ?", (uid,))
    con.execute("INSERT OR REPLACE INTO telegram_chats(user_id, chat_id, title, linked, error) VALUES (?,?,?,?,NULL)",
                (uid, chat_id, title[:100], now))
    _ensure_settings(con, uid)
    st = get_settings(con, uid)
    if not st["report_day"]:  # the first report comes after the next midnight
        con.execute("UPDATE alert_settings SET report_day = ? WHERE user_id = ?",
                    ((_day(now) - timedelta(days=1)).isoformat(), uid))
    baseline(con, uid, kev, now)
    name = _user_name(con, uid)
    if old and old["chat_id"] != chat_id:
        _notify(con, old["chat_id"], uid, "relinked")
        _log(con, "info", f"profile {name}: Telegram moved from chat {old['chat_id']} ({old['title']}) "
                          f"to chat {chat_id} ({title[:100]})")
    else:
        _log(con, "info", f"profile {name}: linked to Telegram chat {chat_id} ({title[:100]})")
    return uid


def unlink(con, uid):
    old = chat_of(con, uid)
    con.execute("DELETE FROM telegram_chats WHERE user_id = ?", (uid,))
    con.execute("DELETE FROM telegram_codes WHERE user_id = ?", (uid,))
    if old:
        _notify(con, old["chat_id"], uid, "unlinked")
        _log(con, "info", f"profile {_user_name(con, uid)}: Telegram chat {old['chat_id']} disconnected")


def _set_chat_error(con, uid, error):
    con.execute("UPDATE telegram_chats SET error = ? WHERE user_id = ?", (error[:300] if error else None, uid))


# ---------- stories ----------

def _day(ts):
    return datetime.fromtimestamp(ts).date()


def _midnight(d):
    return int(datetime.combine(d, datetime.min.time()).timestamp())


def _watch(con, uid):
    return [t for (t,) in con.execute("SELECT term FROM user_watch WHERE user_id = ? ORDER BY pos", (uid,))]


def stories(con, kev, since, until=None):
    """Stories with an article published in [since, until): the same scoring and grouping as the dashboard."""
    rows = con.execute("SELECT id, title, url, source, published, summary, cves, tags, cluster FROM items "
                       "WHERE published >= ? AND published < ?", (since, until or 2 ** 62)).fetchall()
    cve_info = intel.cve_scores(con)
    counts = dict(con.execute("SELECT cluster, COUNT(DISTINCT source) FROM items WHERE cluster IS NOT NULL GROUP BY cluster"))
    ents = intel.load_entities()
    groups = {}
    for iid, title, url, source, ts, summary, cves, tags, cl in rows:
        cl = cl or iid
        cve_list = [c for c in (cves or "").split(",") if c]
        tag_list = [t for t in (tags or "").split(",") if t]
        in_kev = [c for c in cve_list if c in kev]
        if in_kev:
            tag_list.append("KEV")
        item = dict(id=iid, title=title or "", url=url, source=source, ts=ts, summary=summary or "", cves=cve_list,
                    kev=in_kev, tags=tag_list, cl=cl, ents=intel.extract_entities(f"{title} {summary}", ents))
        item["score"], item["why"] = intel.score(item, cve_info, counts.get(cl, 1))
        groups.setdefault(cl, []).append(item)
    # every article of these stories (also older ones), so deduplication sees all their URLs
    urls = {k: {i["url"] for i in v} for k, v in groups.items()}
    keys = list(groups)
    for n in range(0, len(keys), 500):
        part = keys[n:n + 500]
        for cl, url in con.execute(f"SELECT cluster, url FROM items WHERE cluster IN ({','.join('?' * len(part))})", part):
            urls[cl].add(url)
    out = []
    for k, ms in groups.items():
        ms.sort(key=lambda i: i["ts"])
        best = max(ms, key=lambda i: (i["score"], -i["ts"]))  # as on the card: highest score, earliest on a tie
        sources = list(dict.fromkeys(i["source"] for i in ms))
        out.append(dict(key=k, items=ms, best=best, score=best["score"], why=best["why"],
                        kev=sorted({c for i in ms for c in i["kev"]}), cves=sorted({c for i in ms for c in i["cves"]}),
                        sources=sources, n_sources=max(len(sources), counts.get(k, 1)),
                        first=ms[0]["ts"], urls=sorted(urls[k])))
    out.sort(key=lambda s: s["first"])
    return out


def story_hits(story, rx, terms=()):
    """Watchlist terms found in the story, spelled as in the watchlist."""
    canon = {t.lower(): t for t in terms}
    hits = []
    for i in story["items"]:
        for h in intel.watch_hits(i, rx):
            h = canon.get(h, h)
            if h not in hits:
                hits.append(h)
    return hits


def reasons(story, st, rx, terms=()):
    """(reasons that apply under the settings `st`, watchlist hits)."""
    hits = story_hits(story, rx, terms) if rx else []
    out = []
    if st["on_kev"] and story["kev"]:
        out.append("kev")
    if st["on_watch"] and hits:
        out.append("watch")
    if st["on_score"] and story["score"] >= st["min_score"]:
        out.append("score")
    return out, hits


def _sent(con, uid, urls):
    q = ",".join("?" * len(urls))
    return {r for (r,) in con.execute(f"SELECT DISTINCT reason FROM alert_sent WHERE user_id = ? AND url IN ({q})",
                                      [uid, *urls])}


def _mark(con, uid, urls, rs, now):
    con.executemany("INSERT OR IGNORE INTO alert_sent(user_id, url, reason, ts) VALUES (?,?,?,?)",
                    [(uid, u, r, now) for u in urls for r in rs])


def baseline(con, uid, kev, now=None):
    """Mark everything that matches now as announced (all reasons, whatever is switched on)."""
    now = now or int(time.time())
    st = dict(get_settings(con, uid), on_kev=True, on_watch=True, on_score=True)
    rx = intel.watch_regex(_watch(con, uid))
    n = 0
    for s in stories(con, kev, now - WINDOW):
        rs, _ = reasons(s, st, rx)
        if rs:
            _mark(con, uid, s["urls"], rs, now)
            n += 1
    return n


# ---------- excerpts ----------

_BOILER = [re.compile(p, re.I) for p in (
    r"\bThe post\b.{0,300}?\bappeared first on\b.*$",
    r"\b(?:Read more|Continue reading|Read the full (?:story|article|post)|Czytaj dalej|Czytaj więcej)\b.*$",
    r"\[(?:…|\.\.\.|&hellip;)\]",
)]
_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[\"'„“(]?[A-ZĄĆĘŁŃÓŚŹŻ0-9])")


def _norm(s):
    return re.sub(r"\W+", " ", s or "").strip().lower()


def tidy(text, title="", sentences=2):
    """A feed excerpt cut to whole sentences: no boilerplate, no repeated headline. '' if nothing useful is left."""
    t = " ".join((text or "").split())
    for rx in _BOILER:
        t = rx.sub("", t).strip()
    nt = _norm(title)
    if nt and _norm(t).startswith(nt) and t.lower().startswith(title.strip().lower()):
        t = t[len(title.strip()):].lstrip(" .:-–—|")  # feeds that repeat the headline first
    if len(_norm(t)) < 20 or (nt and _norm(t) == nt):
        return ""
    truncated = t.endswith("…")
    parts = [p for p in _SENTENCE.split(t.rstrip("… ").rstrip()) if p]
    if truncated and len(parts) > 1:
        parts, truncated = parts[:-1], False  # drop the sentence the feed cut off
    out = ""
    for n, p in enumerate(parts[:sentences]):
        cand = f"{out} {p}".strip()
        if n and len(cand) > MAX_EXCERPT:
            break
        out = cand
    if len(out) > MAX_EXCERPT:
        return out[:MAX_EXCERPT].rsplit(" ", 1)[0].rstrip(",;:") + "…"
    return out + "…" if truncated and len(parts) == 1 else out


def excerpt(story, fetch_desc=None, sentences=2):
    """The most informative excerpt of the story's articles; the article's meta description when the feeds have none."""
    cands = [tidy(i["summary"], i["title"], sentences) for i in story["items"]]
    cands = [c for c in cands if c]
    if cands:
        return max(cands, key=len)
    if fetch_desc:
        b = story["best"]
        try:
            return tidy(fetch_desc(b["url"]), b["title"], sentences)
        except Exception:
            return ""
    return ""


# ---------- messages ----------

def _e(s):
    return html.escape(str(s or ""), quote=True)


WORDS = {
    "pl": dict(source=("źródło", "źródła", "źródeł"), article=("artykuł", "artykuły", "artykułów"),
               story=("historia", "historie", "historii")),
    "en": dict(source=("source", "sources", "sources"), article=("article", "articles", "articles"),
               story=("story", "stories", "stories")),
}


def _count(n, word, lang):
    """'1 źródło', '3 źródła', '5 źródeł' / '1 source', '3 sources'."""
    one, few, many = WORDS[lang][word]
    if n == 1:
        return f"1 {one}"
    if lang == "pl" and n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return f"{n} {few}"
    return f"{n} {many}"


def _n_sources(n, lang):
    return _count(n, "source", lang)


def _meta(story, lang):
    L = T[lang]
    meta = [f"{L['score']} {story['score']}"]
    if story["kev"]:
        meta.append("KEV")
    meta += story["cves"][:3]
    meta.append(_n_sources(story["n_sources"], lang))
    return " · ".join(meta)


def _link(item):
    return f'<a href="{_e(item["url"])}">{_e(item["title"] or item["url"])}</a>'


def story_text(story, rs, hits, st, summary="", update=False):
    L = T[st["lang"]]
    b = story["best"]
    if update:
        what = {"kev": L["upd_kev"], "score": L["upd_score"].format(score=story["score"], min=st["min_score"]),
                "watch": L["upd_watch"].format(hits=", ".join(hits))}
        lines = [f"⬆️ <b>{_e(L['update'])}:</b> {_e('; '.join(what[r] for r in rs))}", f"<b>{_link(b)}</b>"]
        return "\n".join(lines + ["", _e(_meta(story, st["lang"]))])
    why = {"kev": L["kev"], "watch": "👁 " + ", ".join(hits), "score": L["score_rule"].format(min=st["min_score"])}
    lines = [f"<b>{_link(b)}</b>"]
    if summary:
        lines.append(_e(summary))
    lines += ["", _e(_meta(story, st["lang"])), f"{_e(L['reason'])}: {_e(' · '.join(why[r] for r in rs))}"]
    others = []
    for i in story["items"]:
        if i is not b and i["source"] != b["source"] and i["source"] not in [o["source"] for o in others]:
            others.append(i)
    if others:
        lines.append(f"{_e(L['also'])}: " + ", ".join(f'<a href="{_e(o["url"])}">{_e(o["source"])}</a>' for o in others[:5]))
    return "\n".join(lines)


def keyboard(lang, imp, read, base_url=""):
    L = T[lang]
    rows = [[{"text": ("★ " if imp else "☆ ") + L["btn_imp"], "callback_data": "imp"},
             {"text": ("✓ " if read else "○ ") + L["btn_read"], "callback_data": "read"}]]
    if base_url:
        rows.append([{"text": L["btn_dash"], "url": base_url}])
    return rows


def _flags(con, uid, urls):
    """(Important, read) of a story, the same rule as the dashboard card: Important if any article is, read if all are."""
    if not urls:
        return False, False
    q = ",".join("?" * len(urls))
    imp = con.execute(f"SELECT 1 FROM user_important WHERE user_id = ? AND url IN ({q}) LIMIT 1", [uid, *urls]).fetchone()
    nread = con.execute(f"SELECT COUNT(DISTINCT url) FROM user_read WHERE user_id = ? AND url IN ({q})",
                        [uid, *urls]).fetchone()[0]
    return imp is not None, nread >= len(set(urls))


def _msg_urls(con, stored, best_url):
    """Current articles of a message's story: the ones it was sent with plus those that joined the story since."""
    urls = set(json.loads(stored or "[]"))
    row = con.execute("SELECT cluster FROM items WHERE url = ?", (best_url,)).fetchone()
    if row and row[0]:
        urls |= {u for (u,) in con.execute("SELECT url FROM items WHERE cluster = ?", (row[0],))}
    urls = sorted(urls)
    if not urls:
        return []
    q = ",".join("?" * len(urls))
    known = [u for (u,) in con.execute(f"SELECT url FROM items WHERE url IN ({q})", urls)]
    return sorted(known) or urls  # articles removed by retention no longer count


def _retry(fn, sleep):
    try:
        return fn()
    except tg.TelegramError as e:
        if e.code == 429 and e.retry_after and e.retry_after <= 60:
            sleep(e.retry_after + 1)
            return fn()
        raise


def _send_story(con, uid, chat_id, story, text, lang, base, reply_to, kind, now):
    imp, read = _flags(con, uid, story["urls"])
    try:
        res = tg.send_message(chat_id, text, keyboard(lang, imp, read, base), reply_to)
    except tg.TelegramError as e:
        if not (base and e.code == 400 and "button" in e.description.lower()):
            raise
        res = tg.send_message(chat_id, text, keyboard(lang, imp, read), reply_to)  # Telegram refused the dashboard URL
    con.execute("INSERT OR REPLACE INTO alert_messages(chat_id, message_id, user_id, kind, best_url, urls, imp, read, ts) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (chat_id, res["message_id"], uid, kind, story["best"]["url"], json.dumps(story["urls"]),
                 int(imp), int(read), now))


def _find_message(con, uid, chat_id, urls):
    want = set(urls)
    for mid, stored in con.execute("SELECT message_id, urls FROM alert_messages WHERE user_id = ? AND chat_id = ? "
                                   "AND kind = 'alert' ORDER BY ts", (uid, chat_id)):
        if want & set(json.loads(stored or "[]")):
            return mid
    return None


def sent_today(con, uid, now=None):
    now = now or int(time.time())
    return con.execute("SELECT COUNT(*) FROM alert_messages WHERE user_id = ? AND kind IN ('alert', 'update') "
                       "AND ts >= ?", (uid, _midnight(_day(now)))).fetchone()[0]


def process(con, kev, fetch_desc=None, sleep=time.sleep, now=None):
    """Send the alerts that are due. Returns (number sent, [errors]); does nothing without a bot token."""
    if not tg.configured():
        return 0, []
    now = now or int(time.time())
    chats = con.execute("SELECT user_id, chat_id FROM telegram_chats").fetchall()
    if not chats:
        return 0, []
    all_stories = stories(con, kev, now - WINDOW)
    base = public_url(con)
    total, errors = 0, []
    for uid, chat_id in chats:
        st = get_settings(con, uid)
        if not st["enabled"] or not chat_allowed(chat_id):
            continue
        terms = _watch(con, uid)
        rx = intel.watch_regex(terms)
        count, today = sent_today(con, uid, now), _day(now).isoformat()
        for s in all_stories:
            rs, hits = reasons(s, st, rx, terms)
            done = _sent(con, uid, s["urls"]) if rs else set()
            new = [r for r in rs if r not in done]
            if not new:
                continue
            if count >= st["daily_cap"]:
                # over the limit: not sent, but it stays in the dashboard and the daily report
                _mark(con, uid, s["urls"], rs, now)
                if st["cap_day"] != today:
                    try:
                        tg.send_message(chat_id, _e(T[st["lang"]]["cap"].format(cap=st["daily_cap"])))
                    except tg.TelegramError as e:
                        errors.append(f"user {uid}: {e}")
                    con.execute("UPDATE alert_settings SET cap_day = ? WHERE user_id = ?", (today, uid))
                    st["cap_day"] = today
                con.commit()
                continue
            prev = _find_message(con, uid, chat_id, s["urls"]) if done else None
            if prev:
                text = story_text(s, new, hits, st, update=True)
            else:
                text = story_text(s, rs, hits, st, excerpt(s, fetch_desc))
            if total:
                sleep(SEND_GAP)
            try:
                _retry(lambda: _send_story(con, uid, chat_id, s, text, st["lang"], base, prev,
                                           "update" if prev else "alert", now), sleep)
            except tg.TelegramError as e:
                errors.append(f"user {uid}: {e}")
                _set_chat_error(con, uid, str(e))
                con.commit()
                break  # not marked as sent: tried again after the next update
            _mark(con, uid, s["urls"], rs, now)
            _set_chat_error(con, uid, None)
            con.commit()
            count += 1
            total += 1
    return total, errors


def _linked_chat(con, uid):
    chat = chat_of(con, uid)
    if not chat:
        raise ValueError("No Telegram chat is linked")
    if not chat_allowed(chat["chat_id"]):
        raise ValueError("The linked chat is not in TELEGRAM_ALLOWED_CHATS")
    return chat


def send_test(con, uid):
    chat = _linked_chat(con, uid)
    try:
        tg.send_message(chat["chat_id"], _e(T[get_settings(con, uid)["lang"]]["test"]))
    except tg.TelegramError as e:
        _set_chat_error(con, uid, str(e))
        raise
    _set_chat_error(con, uid, None)


# ---------- daily report ----------

def _fmt_day(d, lang):
    return d.strftime("%d.%m.%Y") if lang == "pl" else d.isoformat()


def report_chunks(con, kev, day, lang):
    """The report for one local calendar day, as message texts of at most MSG_LIMIT characters."""
    L = T[lang]
    all_stories = stories(con, kev, _midnight(day), _midnight(day + timedelta(days=1)))
    top = sorted(all_stories, key=lambda s: (-s["score"], -s["n_sources"], s["first"]))[:REPORT_TOP]
    head = f"📰 <b>{_e(L['report_title'].format(day=_fmt_day(day, lang)))}</b>"
    if not top:
        return [f"{head}\n\n{_e(L['report_empty'])}"]
    head += "\n" + _e(L["report_sub"].format(n=len(top), total=len(all_stories)))
    line = trend_line(con, day, lang)
    if line:
        head += "\n" + line
    chunks, cur = [], head
    for n, s in enumerate(top, 1):
        ex = excerpt(s, sentences=1)
        block = f"{n}. <b>{_link(s['best'])}</b>\n" + (f"{_e(ex)}\n" if ex else "") + f"<i>{_e(_meta(s, lang))}</i>"
        if len(cur) + 2 + len(block) > MSG_LIMIT:
            chunks.append(cur)
            cur = block
        else:
            cur += "\n\n" + block
    chunks.append(cur)
    return chunks


def _names(rows, show_delta):
    return ", ".join(_e(r["label"]) + (f" ({trends.delta(r)})" if show_delta else f" ({r['cur']})") for r in rows)


def trend_line(con, day, lang):
    """'📈 Rising: Ivanti (+5), Akira (+3)' for the week ending with `day`, or '' when nothing rises."""
    try:
        t = trends.compute(con, day + timedelta(days=1), series_days=0, top=TREND_LINE)
    except Exception:  # a report without the line is better than no report
        return ""
    return f"{T[lang]['rising']}: {_names(t['rising'], True)}" if t["rising"] else ""


def _chunked(head, blocks):
    chunks, cur = [], head
    for block in blocks:
        if len(cur) + 2 + len(block) > MSG_LIMIT:
            chunks.append(cur)
            cur = block
        else:
            cur += "\n\n" + block
    chunks.append(cur)
    return chunks


def monday(d):
    return d - timedelta(days=d.weekday())


def last_week(now=None):
    """Monday of the last complete week (Monday - Sunday)."""
    return monday(_day(now or time.time())) - timedelta(days=7)


def week_chunks(con, kev, start, lang, uid=None):
    """The weekly report for the week starting on Monday `start`."""
    L = T[lang]
    end = start + timedelta(days=7)
    all_stories = stories(con, kev, _midnight(start), _midnight(end))
    head = f"🗓 <b>{_e(L['week_title'].format(start=_fmt_day(start, lang), end=_fmt_day(end - timedelta(days=1), lang)))}</b>"
    if not all_stories:
        return [f"{head}\n\n{_e(L['week_empty'])}"]
    rx, terms = None, []
    if uid is not None:
        terms = _watch(con, uid)
        rx = intel.watch_regex(terms)
    watched = sum(1 for s in all_stories if rx and story_hits(s, rx, terms))
    articles = sum(len(s["items"]) for s in all_stories)
    sources = len({i["source"] for s in all_stories for i in s["items"]})
    head += "\n" + _e(L["week_stats"].format(articles=_count(articles, "article", lang),
                                             stories=_count(len(all_stories), "story", lang),
                                             sources=_count(sources, "source", lang), watch=watched if terms else "–"))
    try:
        t = trends.compute(con, end, series_days=0, top=WEEK_TRENDS)
    except Exception:
        t = dict(rising=[], new=[])
    if t["rising"] or t["new"]:
        lines = [f"<b>{_e(L['week_trends'])}</b>"]
        if t["rising"]:
            lines.append(f"{L['rising']}: {_names(t['rising'], True)}")
        if t["new"]:
            lines.append(f"{L['new']}: {_names(t['new'], False)}")
        head += "\n\n" + "\n".join(lines)
    top = sorted(all_stories, key=lambda s: (-s["score"], -s["n_sources"], s["first"]))[:REPORT_TOP]
    head += f"\n\n<b>{_e(L['week_top'].format(n=len(top), total=len(all_stories)))}</b>"
    blocks = []
    for n, s in enumerate(top, 1):
        ex = excerpt(s, sentences=1)
        blocks.append(f"{n}. <b>{_link(s['best'])}</b>\n" + (f"{_e(ex)}\n" if ex else "") + f"<i>{_e(_meta(s, lang))}</i>")
    return _chunked(head, blocks)


def send_week(con, uid, kev, start=None, scheduled=False, now=None, sleep=time.sleep):
    """Send the weekly report (default: the last complete week). A scheduled one records the week as done."""
    now = now or int(time.time())
    chat = _linked_chat(con, uid)
    start = start or last_week(now)
    st = get_settings(con, uid)
    for n, text in enumerate(week_chunks(con, kev, start, st["lang"], uid)):
        if n:
            sleep(SEND_GAP)
        _retry(lambda: tg.send_message(chat["chat_id"], text), sleep)
    if scheduled:
        _ensure_settings(con, uid)
        con.execute("UPDATE alert_settings SET week_day = ? WHERE user_id = ?", (start.isoformat(), uid))
    con.commit()
    return start


def due_weeks(con, now=None):
    """Users whose report for the last complete week has not been sent yet."""
    week = last_week(now).isoformat()
    due = []
    for uid, chat_id in con.execute("SELECT user_id, chat_id FROM telegram_chats").fetchall():
        st = get_settings(con, uid)
        if not st["weekly"] or not chat_allowed(chat_id):
            continue
        if not st["week_day"]:  # never set: start with the next Monday
            _ensure_settings(con, uid)
            con.execute("UPDATE alert_settings SET week_day = ? WHERE user_id = ?", (week, uid))
            con.commit()
        elif st["week_day"] < week:
            due.append(uid)
    return due


def send_report(con, uid, kev, day=None, scheduled=False, now=None, sleep=time.sleep):
    """Send the report of `day` (default: yesterday). A scheduled report also records the day as done."""
    now = now or int(time.time())
    chat = _linked_chat(con, uid)
    day = day or _day(now) - timedelta(days=1)
    st = get_settings(con, uid)
    for n, text in enumerate(report_chunks(con, kev, day, st["lang"])):
        if n:
            sleep(SEND_GAP)
        _retry(lambda: tg.send_message(chat["chat_id"], text), sleep)
    if scheduled:
        _ensure_settings(con, uid)
        con.execute("UPDATE alert_settings SET report_day = ? WHERE user_id = ?", (day.isoformat(), uid))
    con.commit()
    return day


def due_reports(con, now=None):
    """Users whose report for yesterday has not been sent yet."""
    now = now or int(time.time())
    yesterday = (_day(now) - timedelta(days=1)).isoformat()
    due = []
    for uid, chat_id in con.execute("SELECT user_id, chat_id FROM telegram_chats").fetchall():
        st = get_settings(con, uid)
        if not st["report"] or not chat_allowed(chat_id):
            continue
        if not st["report_day"]:  # never set: start with the next midnight
            _ensure_settings(con, uid)
            con.execute("UPDATE alert_settings SET report_day = ? WHERE user_id = ?", (yesterday, uid))
            con.commit()
        elif st["report_day"] < yesterday:
            due.append(uid)
    return due


# ---------- buttons ----------

def _update_buttons(con, uid, chat_id, message_id, urls, old, base, lang):
    imp, read = _flags(con, uid, urls)
    if old == (imp, read):
        return False
    try:
        tg.edit_keyboard(chat_id, message_id, keyboard(lang, imp, read, base))
    except tg.TelegramError as e:
        if "not modified" not in e.description:
            if not (base and e.code == 400 and "button" in e.description.lower()):
                return False
            tg.edit_keyboard(chat_id, message_id, keyboard(lang, imp, read))
    con.execute("UPDATE alert_messages SET imp = ?, read = ? WHERE chat_id = ? AND message_id = ?",
                (int(imp), int(read), chat_id, message_id))
    con.commit()
    return True


def refresh_buttons(con, uid, urls, now=None):
    """After the dashboard changed flags of `urls`: update the buttons of the messages about those stories."""
    if not tg.configured():
        return 0
    now = now or int(time.time())
    changed = set(urls)
    rows = con.execute("SELECT chat_id, message_id, best_url, urls, imp, read FROM alert_messages WHERE user_id = ? "
                       "AND kind IN ('alert', 'update') AND ts >= ?", (uid, now - BUTTON_DAYS * 86400)).fetchall()
    st, base, n = get_settings(con, uid), public_url(con), 0
    for chat_id, mid, best, stored, imp, read in rows:
        murls = _msg_urls(con, stored, best)
        if changed & set(murls):
            try:
                n += _update_buttons(con, uid, chat_id, mid, murls, (bool(imp), bool(read)), base, st["lang"])
            except tg.TelegramError:
                pass
    return n


def _on_callback(con, cq):
    msg = cq.get("message") or {}
    chat_id, mid = (msg.get("chat") or {}).get("id"), msg.get("message_id")
    row = con.execute("SELECT user_id, best_url, urls, imp, read FROM alert_messages WHERE chat_id = ? AND message_id = ?",
                      (chat_id, mid)).fetchone()
    linked = row and con.execute("SELECT 1 FROM telegram_chats WHERE user_id = ? AND chat_id = ?",
                                 (row[0], chat_id)).fetchone()
    if not linked:
        tg.answer_callback(cq["id"], T["pl"]["not_linked"] if not row else T[get_settings(con, row[0])["lang"]]["not_linked"])
        return
    uid, best, stored, old_imp, old_read = row
    st = get_settings(con, uid)
    L = T[st["lang"]]
    urls = _msg_urls(con, stored, best)
    imp, read = _flags(con, uid, urls)
    q = ",".join("?" * len(urls))
    data = cq.get("data")
    if data == "imp":
        if imp:
            con.execute(f"DELETE FROM user_important WHERE user_id = ? AND url IN ({q})", [uid, *urls])
        else:
            con.execute("INSERT OR IGNORE INTO user_important(user_id, url) VALUES (?, ?)", (uid, best))
        toast = L["imp_off"] if imp else L["imp_on"]
    elif data == "read":
        if read:
            con.execute(f"DELETE FROM user_read WHERE user_id = ? AND url IN ({q})", [uid, *urls])
        else:
            con.executemany("INSERT OR IGNORE INTO user_read(user_id, url) VALUES (?, ?)", [(uid, u) for u in urls])
        toast = L["read_off"] if read else L["read_on"]
    else:
        tg.answer_callback(cq["id"])
        return
    con.commit()
    tg.answer_callback(cq["id"], toast)
    _update_buttons(con, uid, chat_id, mid, urls, (bool(old_imp), bool(old_read)), public_url(con), st["lang"])


def _chat_title(chat):
    name = " ".join(x for x in (chat.get("first_name"), chat.get("last_name")) if x)
    return chat.get("title") or name or ("@" + chat["username"] if chat.get("username") else str(chat.get("id")))


def _start_attempt(chat_id, now):
    """'ok', 'limited' (the attempt that hits the limit: logged once) or 'blocked' (ignored silently)."""
    recent = [t for t in _starts.get(chat_id, []) if now - t < START_WINDOW]
    if len(_starts) > 10000:  # bound the memory a flood of chats could use
        _starts.clear()
    recent.append(now)
    _starts[chat_id] = recent
    return "ok" if len(recent) <= START_LIMIT else "limited" if len(recent) == START_LIMIT + 1 else "blocked"


def handle_update(con, upd, kev, now=None):
    """One update from getUpdates: a button press or a command (/start CODE, /raport, /help).
    Chats that are not linked get no answer, except to a valid link code."""
    now = now or time.time()
    if upd.get("callback_query"):
        return _on_callback(con, upd["callback_query"])
    msg = upd.get("message") or {}
    text, chat = (msg.get("text") or "").strip(), msg.get("chat") or {}
    if not text.startswith("/") or "id" not in chat:
        return
    cmd, _, arg = text.partition(" ")
    cmd = cmd.split("@")[0].lower()
    chat_id, title = chat["id"], _chat_title(chat)
    if cmd == "/start" and arg.strip():
        if not chat_allowed(chat_id):
            _log(con, "error", f"chat {chat_id} ({title}) tried to link a profile: not in TELEGRAM_ALLOWED_CHATS")
            con.commit()
            return
        attempt = _start_attempt(chat_id, now)
        if attempt != "ok":
            if attempt == "limited":
                _log(con, "error", f"chat {chat_id} ({title}): too many link attempts, ignoring it for an hour")
                con.commit()
            return
        uid = link(con, arg, chat_id, title, kev)
        con.commit()
        if uid:
            tg.send_message(chat_id, T[get_settings(con, uid)["lang"]]["linked"].format(name=_e(_user_name(con, uid))))
        else:
            _log(con, "error", f"chat {chat_id} ({title}): invalid or expired link code")
            con.commit()
        return
    users = [u for (u,) in con.execute("SELECT user_id FROM telegram_chats WHERE chat_id = ? ORDER BY user_id", (chat_id,))]
    if not users or not chat_allowed(chat_id):
        return  # not linked: stay silent
    if cmd in ("/raport", "/report"):
        for uid in users:
            send_report(con, uid, kev)
    elif cmd in ("/tydzien", "/tydzień", "/week"):
        for uid in users:
            send_week(con, uid, kev)
    elif cmd in ("/start", "/help"):
        tg.send_message(chat_id, _e(T[get_settings(con, users[0])["lang"]]["help"]))


# ---------- status for the Config tab ----------

def status(con, uid):
    bot, bot_error = None, None
    if tg.configured():
        try:
            bot = tg.get_me().get("username")
        except tg.TelegramError as e:
            bot_error = str(e)
    st = get_settings(con, uid)
    chat = chat_of(con, uid)
    return dict(configured=tg.configured(), bot=bot, bot_error=bot_error,
                chat=dict(title=chat["title"], linked=chat["linked"], error=chat["error"], id=chat["chat_id"],
                          allowed=chat_allowed(chat["chat_id"])) if chat else None,
                allowlist=allowed_chats() is not None,
                settings={k: v for k, v in st.items() if k not in ("report_day", "cap_day", "week_day")},
                report_day=st["report_day"], base_url=public_url(con), sent_today=sent_today(con, uid))
