"""Telegram alerts: rules, deduplication, buttons and the daily report, against a fake Bot API."""
import json
import os
import sys
import time
from datetime import timedelta

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import alerts  # noqa: E402
import cyber_dashboard as cd  # noqa: E402
import profiles  # noqa: E402
import telegram as tg  # noqa: E402

CHAT = 555
NOW = int(time.time())


class FakeBot:
    def __init__(self):
        self.calls, self.next_id, self.fail = [], 100, None

    def __call__(self, method, payload=None, timeout=20):
        if self.fail:
            raise self.fail
        self.calls.append((method, payload or {}))
        if method == "sendMessage":
            self.next_id += 1
            return {"message_id": self.next_id}
        if method == "getMe":
            return {"username": "test_cti_bot"}
        return True

    def sent(self):
        return [p for m, p in self.calls if m == "sendMessage"]


@pytest.fixture
def bot(monkeypatch):
    fake = FakeBot()
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123:test")
    monkeypatch.setattr(tg, "call", fake)
    tg._ME.clear()
    return fake


@pytest.fixture
def con(tmp_path):
    c = cd.init_db(str(tmp_path / "t.db"))
    yield c
    c.close()


def add(con, url, title, summary="", source="Src A", ago=3600, cluster=None):
    cd.store(con, source, [dict(title=title, url=url, summary=summary, published=NOW - ago)])
    if cluster:
        con.execute("UPDATE items SET cluster = ? WHERE url = ?", (cluster, url))
    con.commit()


def link_user(con, uid=1, now=NOW):
    code = alerts.new_code(con, uid, now)
    assert alerts.link(con, code, CHAT, "Me", set(), now) == uid
    con.commit()


# ---------- excerpts ----------

def test_tidy_cleans_feed_boilerplate():
    t = "Attackers chain two flaws. The patch is out. Admins should update. The post X appeared first on Blog."
    assert alerts.tidy(t) == "Attackers chain two flaws. The patch is out."
    assert alerts.tidy("Short teaser [...]") == ""
    assert alerts.tidy("Big news today", "Big news today") == ""


def test_tidy_drops_repeated_headline_and_cut_sentence():
    title = "Ivanti VPN zero-day exploited"
    t = f"{title}. Attackers chain an authentication bypass with command injection on VPN appliances. More det…"
    assert alerts.tidy(t, title) == "Attackers chain an authentication bypass with command injection on VPN appliances."


def test_tidy_limits_length():
    out = alerts.tidy("word " * 200)
    assert len(out) <= alerts.MAX_EXCERPT + 1 and out.endswith("…")


# ---------- alerts ----------

def test_link_baseline_then_alert_once(con, bot):
    profiles.set_watch(con, 1, "Ivanti")
    add(con, "https://a/old", "Old Ivanti story about VPN appliances")
    link_user(con)
    assert alerts.process(con, set(), sleep=lambda s: None) == (0, [])  # existing news are not resent

    add(con, "https://a/1", "Ivanti Connect Secure flaw exploited", "Attackers chain two flaws on VPN appliances.",
        cluster="s1")
    add(con, "https://b/1", "Ivanti VPN bug under attack", "Second outlet.", source="Src B", cluster="s1")
    sent, errors = alerts.process(con, set(), sleep=lambda s: None)
    assert (sent, errors) == (1, [])
    msg = bot.sent()[0]
    assert msg["chat_id"] == CHAT and "Ivanti" in msg["text"] and "Attackers chain two flaws" in msg["text"]
    assert "👁 Ivanti" in msg["text"] and "2 źródła" in msg["text"]
    assert [b["callback_data"] for b in msg["reply_markup"]["inline_keyboard"][0]] == ["imp", "read"]

    assert alerts.process(con, set(), sleep=lambda s: None) == (0, [])  # deduplicated


def test_new_reason_is_sent_as_reply(con, bot):
    link_user(con)
    profiles.set_watch(con, 1, "Fortinet")
    add(con, "https://a/2", "Fortinet fixes FortiOS bug CVE-2026-1111", "Details of the fix are public now.")
    alerts.process(con, set(), sleep=lambda s: None)
    first = bot.sent()[-1]
    assert "reply_parameters" not in first
    alerts.process(con, {"CVE-2026-1111"}, sleep=lambda s: None)  # the CVE is added to KEV later
    upd = bot.sent()[-1]
    assert upd["reply_parameters"]["message_id"] == bot.next_id - 1
    assert "KEV" in upd["text"] and "Aktualizacja" in upd["text"]


def test_rules_can_be_switched_off(con, bot):
    link_user(con)
    alerts.save_settings(con, 1, {"on_kev": False})
    add(con, "https://a/3", "Exploited bug CVE-2026-2222", "Patch now please, admins.")
    assert alerts.process(con, {"CVE-2026-2222"}, sleep=lambda s: None)[0] == 0  # KEV 40 < 70, KEV rule off
    alerts.save_settings(con, 1, {"enabled": False, "on_kev": True})
    assert alerts.process(con, {"CVE-2026-2222"}, sleep=lambda s: None)[0] == 0
    alerts.save_settings(con, 1, {"enabled": True})
    assert alerts.process(con, {"CVE-2026-2222"}, sleep=lambda s: None)[0] == 1


def test_daily_cap(con, bot):
    link_user(con)
    alerts.save_settings(con, 1, {"daily_cap": 1})
    profiles.set_watch(con, 1, "Lazarus")
    add(con, "https://a/4", "Lazarus targets developers with fake jobs")
    add(con, "https://a/5", "Lazarus steals crypto from an exchange")
    assert alerts.process(con, set(), sleep=lambda s: None)[0] == 1
    texts = [m["text"] for m in bot.sent()]
    assert len(texts) == 2 and "limit" in texts[1]
    add(con, "https://a/6", "Lazarus again in the news")
    alerts.process(con, set(), sleep=lambda s: None)
    assert len(bot.sent()) == 2  # over the limit, the notice is sent once a day


def test_failed_send_is_retried(con, bot):
    link_user(con)
    profiles.set_watch(con, 1, "Akira")
    add(con, "https://a/7", "Akira ransomware hits a hospital")
    bot.fail = tg.TelegramError(0, "network error")
    sent, errors = alerts.process(con, set(), sleep=lambda s: None)
    assert sent == 0 and errors and alerts.chat_of(con, 1)["error"]
    bot.fail = None
    assert alerts.process(con, set(), sleep=lambda s: None)[0] == 1
    assert alerts.chat_of(con, 1)["error"] is None


# ---------- buttons ----------

def press(con, data, mid):
    alerts.handle_update(con, {"update_id": 1, "callback_query": {
        "id": "cb", "data": data, "message": {"message_id": mid, "chat": {"id": CHAT}}}}, set())


def test_buttons_set_dashboard_flags(con, bot):
    link_user(con)
    profiles.set_watch(con, 1, "Qilin")
    add(con, "https://a/8", "Qilin ransomware claims attack", cluster="s8")
    add(con, "https://b/8", "Qilin hits a city", source="Src B", cluster="s8")
    alerts.process(con, set(), sleep=lambda s: None)
    mid = bot.next_id
    press(con, "read", mid)
    assert {u for (u,) in con.execute("SELECT url FROM user_read")} == {"https://a/8", "https://b/8"}
    edit = [p for m, p in bot.calls if m == "editMessageReplyMarkup"][-1]
    assert edit["reply_markup"]["inline_keyboard"][0][1]["text"].startswith("✓")
    press(con, "imp", mid)
    assert con.execute("SELECT COUNT(*) FROM user_important").fetchone()[0] == 1
    press(con, "imp", mid)
    assert con.execute("SELECT COUNT(*) FROM user_important").fetchone()[0] == 0


def test_dashboard_changes_update_buttons(con, bot):
    link_user(con)
    profiles.set_watch(con, 1, "Volt Typhoon")
    add(con, "https://a/9", "Volt Typhoon in US utilities")
    alerts.process(con, set(), sleep=lambda s: None)
    con.execute("INSERT INTO user_important(user_id, url) VALUES (1, 'https://a/9')")
    con.commit()
    assert alerts.refresh_buttons(con, 1, ["https://a/9"]) == 1
    assert alerts.refresh_buttons(con, 1, ["https://a/9"]) == 0  # nothing changed since


def test_button_from_unlinked_chat_is_refused(con, bot):
    link_user(con)
    profiles.set_watch(con, 1, "Mirai")
    add(con, "https://a/10", "Mirai variant spreads")
    alerts.process(con, set(), sleep=lambda s: None)
    alerts.unlink(con, 1)
    press(con, "read", bot.next_id)
    assert con.execute("SELECT COUNT(*) FROM user_read").fetchone()[0] == 0


# ---------- linking + commands ----------

@pytest.fixture(autouse=True)
def fresh_limits(monkeypatch):
    monkeypatch.delenv("TELEGRAM_ALLOWED_CHATS", raising=False)
    alerts._starts.clear()


def cmd(con, text, chat_id, n=1, **chat):
    alerts.handle_update(con, {"update_id": n, "message": {"text": text, "chat": dict(id=chat_id, **chat)}}, set())


def log_lines(con):
    return [m for (m,) in con.execute("SELECT message FROM fetch_log WHERE source = 'telegram' ORDER BY id")]


def test_start_command_links_chat(con, bot):
    code = alerts.new_code(con, 1)
    con.commit()
    cmd(con, "/start nope", 9)
    assert bot.sent() == [] and alerts.chat_of(con, 1) is None  # a wrong code gets no answer
    assert "invalid or expired" in log_lines(con)[-1]
    cmd(con, f"/start {code}", 9, first_name="Wo")
    assert alerts.chat_of(con, 1)["chat_id"] == 9 and "Default" in bot.sent()[-1]["text"]
    # a code works once
    cmd(con, f"/start {code}", 10)
    assert alerts.chat_of(con, 1)["chat_id"] == 9


def test_unlinked_chats_get_no_answer(con, bot):
    for text in ("/start", "/help", "/raport", "/report", "hello"):
        cmd(con, text, 77)
    assert bot.sent() == []


def test_allowlist(con, bot, monkeypatch):
    monkeypatch.setenv("TELEGRAM_ALLOWED_CHATS", "9, 11")
    code = alerts.new_code(con, 1)
    con.commit()
    cmd(con, f"/start {code}", 10)
    assert alerts.chat_of(con, 1) is None and bot.sent() == []
    assert "not in TELEGRAM_ALLOWED_CHATS" in log_lines(con)[-1]
    cmd(con, f"/start {code}", 9)
    assert alerts.chat_of(con, 1)["chat_id"] == 9
    # a chat removed from the list later gets nothing more
    monkeypatch.setenv("TELEGRAM_ALLOWED_CHATS", "11")
    profiles.set_watch(con, 1, "Akira")
    add(con, "https://a/al", "Akira ransomware again")
    assert alerts.process(con, set(), sleep=lambda s: None)[0] == 0
    with pytest.raises(ValueError):
        alerts.send_test(con, 1)
    assert alerts.status(con, 1)["chat"]["allowed"] is False


def test_link_attempts_are_limited(con, bot):
    for n in range(alerts.START_LIMIT + 3):
        cmd(con, "/start WRONGCOD", 50, n)
    code = alerts.new_code(con, 1)
    con.commit()
    cmd(con, f"/start {code}", 50, 99)
    assert alerts.chat_of(con, 1) is None  # even a valid code is ignored for an hour
    assert sum("too many link attempts" in m for m in log_lines(con)) == 1


def test_relink_and_unlink_notify_the_old_chat(con, bot):
    link_user(con)
    code = alerts.new_code(con, 1)
    con.commit()
    cmd(con, f"/start {code}", 888)
    to_old = [m for m in bot.sent() if m["chat_id"] == CHAT]
    assert to_old and "innym czatem" in to_old[-1]["text"]
    alerts.unlink(con, 1)
    assert bot.sent()[-1]["chat_id"] == 888 and "odłączony" in bot.sent()[-1]["text"]
    assert any("moved from chat" in m for m in log_lines(con))


def test_expired_code(con, bot):
    code = alerts.new_code(con, 1, NOW - alerts.CODE_TTL - 5)
    assert alerts.link(con, code, CHAT, "x", set()) is None


# ---------- report ----------

def test_report_top_stories_of_the_day(con, bot):
    day = alerts._day(NOW) - timedelta(days=1)
    start = alerts._midnight(day)
    for n in range(14):
        cd.store(con, "Src", [dict(title=f"Story {n} about ransomware CVE-2026-{1000 + n}", url=f"https://r/{n}",
                                   summary="Something happened. More text here.", published=start + 3600 + n)])
    cd.store(con, "Src", [dict(title="Today", url="https://r/today", summary="", published=NOW)])
    chunks = alerts.report_chunks(con, {"CVE-2026-1003"}, day, "pl")
    text = "\n".join(chunks)
    assert "Raport dnia" in text and "10 z 14" in text and "Today" not in text
    assert text.index("Story 3") < text.index("Story 0")  # the KEV story ranks first
    assert all(len(c) <= alerts.MSG_LIMIT for c in chunks)
    assert "Brak" not in text
    assert "nie pojawiły" in alerts.report_chunks(con, set(), day - timedelta(days=5), "pl")[0]


def test_long_report_is_split(con, bot):
    day = alerts._day(NOW) - timedelta(days=1)
    for n in range(10):
        cd.store(con, "Src", [dict(title=f"T{n} " + "x" * 190, url=f"https://l/{n}", summary="y" * 250 + ".",
                                   published=alerts._midnight(day) + 60)])
    monkey = alerts.MSG_LIMIT
    alerts.MSG_LIMIT = 1500
    try:
        chunks = alerts.report_chunks(con, set(), day, "en")
    finally:
        alerts.MSG_LIMIT = monkey
    assert len(chunks) > 1 and "Daily report" in chunks[0]


def test_due_reports(con, bot):
    link_user(con)
    assert alerts.due_reports(con, NOW) == []  # linked today: the first report comes after midnight
    assert alerts.due_reports(con, NOW + 86400) == [1]
    alerts.send_report(con, 1, set(), scheduled=True, now=NOW + 86400)
    assert alerts.due_reports(con, NOW + 86400) == []
    alerts.save_settings(con, 1, {"report": False})
    assert alerts.due_reports(con, NOW + 3 * 86400) == []


def test_settings_validation(con):
    with pytest.raises(ValueError):
        alerts.save_settings(con, 1, {"min_score": 101})
    with pytest.raises(ValueError):
        alerts.save_settings(con, 1, {"lang": "de"})
    with pytest.raises(ValueError):
        alerts.set_public_url(con, "javascript:alert(1)")
    assert alerts.set_public_url(con, "http://pi.tail1234.ts.net:8080") == "http://pi.tail1234.ts.net:8080"


def test_messages_escape_html(con, bot):
    link_user(con)
    profiles.set_watch(con, 1, "Evil")
    # store() strips tags, so write the row directly: the message must be safe whatever the database holds
    con.execute("INSERT INTO items(id, title, url, source, published, summary, cves, tags) VALUES (?,?,?,?,?,?,'','')",
                ("x1", "Evil <script> & co", "https://a/x?a=1&b=2", "Src", NOW - 60, "Text with <i> & ampersands in it."))
    con.commit()
    alerts.process(con, set(), sleep=lambda s: None)
    text = bot.sent()[-1]["text"]
    assert "&lt;script&gt;" in text and "&amp;b=2" in text and "<script>" not in text
    assert json.dumps(text)
