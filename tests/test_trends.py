"""Trends: daily counts, rising / new / loudest, and the weekly report."""
import os
import sys
from datetime import timedelta

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import alerts  # noqa: E402
import cyber_dashboard as cd  # noqa: E402
import profiles  # noqa: E402
import trends  # noqa: E402
from test_alerts import CHAT, bot, link_user  # noqa: E402,F401  (fixtures)

TODAY = trends._day(1_800_000_000)  # a fixed day keeps the week boundaries stable
NOW = trends._midnight(TODAY) + 12 * 3600


@pytest.fixture
def con(tmp_path):
    c = cd.init_db(str(tmp_path / "t.db"))
    yield c
    c.close()


def put(con, n, title, days_ago, source="Src A", summary="", cluster=None, hour=10):
    ts = trends._midnight(TODAY - timedelta(days=days_ago)) + hour * 3600
    cd.store(con, source, [dict(title=title, url=f"https://x/{n}", summary=summary, published=ts)])
    if cluster:
        con.execute("UPDATE items SET cluster = ? WHERE url = ?", (cluster, f"https://x/{n}"))


def counts(con, kind, name):
    return {d: (s, a, src) for d, s, a, src in con.execute(
        "SELECT day, stories, articles, sources FROM trend_daily WHERE kind = ? AND name = ?", (kind, name))}


def test_a_story_counts_once_however_many_outlets(con):
    put(con, 1, "Ivanti Connect Secure zero-day exploited", 1, "Src A", cluster="s1")
    put(con, 2, "Ivanti VPN flaw under attack", 1, "Src B", cluster="s1")
    put(con, 3, "Ivanti patches the exploited flaw", 0, "Src C", cluster="s1")
    put(con, 4, "Ivanti story began long ago", 20, "Src A", cluster="s1")
    trends.rebuild(con, NOW)
    c = counts(con, "vendor", "ivanti")
    day1, day0 = (TODAY - timedelta(days=1)).isoformat(), TODAY.isoformat()
    assert c[day1] == (1, 2, 2)    # per day: stories with an article that day, articles, sources
    assert c[day0] == (1, 1, 1)
    t = trends.compute(con, TODAY + timedelta(days=1), series_days=0)
    ivanti = next(r for r in t["loudest"] if r["name"] == "ivanti")
    # in the week: one story, however many outlets and however long ago it began
    assert (ivanti["cur"], ivanti["articles"], ivanti["sources"]) == (1, 3, 3)


def test_cves_tags_techniques_and_watch_terms(con):
    profiles.set_watch(con, 1, "Connect Secure")
    put(con, 1, "Phishing (T1566) leads to ransomware via CVE-2026-1234 in Connect Secure", 0)
    trends.rebuild(con, NOW)
    kinds = {(k, n): lbl for k, n, lbl in con.execute("SELECT kind, name, label FROM trend_daily")}
    assert kinds[("cve", "CVE-2026-1234")] == "CVE-2026-1234"
    assert ("tag", "ransomware") in kinds and ("tag", "phishing") in kinds
    assert kinds[("technique", "T1566")].startswith("T1566")
    assert kinds[("watch", "connect secure")] == "Connect Secure"


def test_new_watch_terms_are_counted_back(con):
    put(con, 1, "Akira ransomware hits a hospital", 20)
    trends.rebuild(con, NOW)
    assert not counts(con, "watch", "akira")
    profiles.set_watch(con, 1, "Akira")
    trends.rebuild(con, NOW)  # the watch terms changed: the whole history still in the database is recounted
    assert sum(s for s, _, _ in counts(con, "watch", "akira").values()) == 1


def test_counts_outlive_the_articles(con):
    put(con, 1, "Lazarus steals crypto", 5)
    trends.rebuild(con, NOW)
    con.execute("DELETE FROM items")
    trends.rebuild(con, NOW + 20 * 86400)  # those days are no longer recounted
    assert counts(con, "actor", "lazarus")


def test_rising_new_and_loudest(con):
    n = 0
    for d in (8, 9, 10):                      # the week before: one Ivanti story
        if d == 9:
            put(con, n := n + 1, "Ivanti Connect Secure flaw", d)
    for d in range(5):                        # this week: five Ivanti stories
        put(con, n := n + 1, f"Ivanti EPMM bug number {d}", d)
    put(con, n := n + 1, "Akira ransomware strikes again", 2)   # Akira: first time
    for s in "BCDEF":                         # Lazarus: one story, many outlets
        put(con, n := n + 1, "Lazarus heist", 1, f"Src {s}", cluster="laz")
    trends.rebuild(con, NOW)
    t = trends.compute(con, TODAY + timedelta(days=1), series_days=30)
    rising = {(r["kind"], r["name"]): r for r in t["rising"]}
    assert rising[("vendor", "ivanti")]["cur"] == 5 and rising[("vendor", "ivanti")]["prev"] == 1
    assert ("malware", "akira") not in rising               # below MIN_STORIES, and listed as new
    assert any(r["name"] == "akira" for r in t["new"])
    assert all(r["name"] != "ivanti" for r in t["new"])     # seen in the 30 days before
    assert t["loudest"][0]["name"] == "ivanti"              # 5 articles
    assert any(r["name"] == "lazarus" and r["articles"] == 5 and r["cur"] == 1 for r in t["loudest"])
    s = next(r for r in t["rising"] if r["name"] == "ivanti")["series"]
    assert len(s) == 30 and sum(s[-7:]) == 5 and sum(s) == 6


def test_watchlist_in_trends(con):
    put(con, 1, "Akira ransomware hits a hospital", 0)
    profiles.set_watch(con, 1, "Akira, Mirai")
    trends.rebuild(con, NOW)
    t = trends.compute(con, TODAY + timedelta(days=1), series_days=0, watch_terms=["Akira", "Mirai"])
    assert [(r["label"], r["cur"]) for r in t["watch"]] == [("Akira", 1), ("Mirai", 0)]


def test_a_first_time_name_is_new_not_rising(con):
    for d in range(4):
        put(con, d, f"Akira ransomware attack {d}", d)
        put(con, 10 + d, f"Exploited CVE-2026-7777 case {d}", d)
    trends.rebuild(con, NOW)
    t = trends.compute(con, TODAY + timedelta(days=1), series_days=0)
    assert [r["name"] for r in t["new"]] == ["akira"]
    rising = [r["name"] for r in t["rising"]]
    assert "akira" not in rising and "CVE-2026-7777" in rising   # CVEs are never "new", so they rise


def test_rebuild_after_update_and_empty_database(con):
    assert trends.rebuild(con, NOW) == 0
    t = trends.compute(con, TODAY + timedelta(days=1))
    assert t["rising"] == [] and t["history_days"] == 0 and t["warm_days"] == trends.WEEK + trends.NEW_LOOKBACK


# ---------- reports ----------

def _week_of_news(con):
    start = alerts.last_week(NOW)
    n = 0
    for d in range(7):
        for k in range(2):
            ts = alerts._midnight(start + timedelta(days=d)) + 3600 * (k + 1)
            cd.store(con, f"Src {k}", [dict(title=f"Ivanti EPMM bug {d}-{k}", url=f"https://w/{n}",
                                            summary="Attackers exploit it. Patch now.", published=ts)])
            n += 1
    cd.store(con, "Src", [dict(title="Before the week", url="https://w/old", summary="",
                               published=alerts._midnight(start) - 60)])
    cd.store(con, "Src", [dict(title="Ivanti EPMM, two weeks earlier", url="https://w/month", summary="",
                               published=alerts._midnight(start) - 10 * 86400)])
    trends.rebuild(con, NOW)
    return start


def test_weekly_report(con, bot):
    start = _week_of_news(con)
    profiles.set_watch(con, 1, "Ivanti")
    text = "\n".join(alerts.week_chunks(con, set(), start, "pl", 1))
    assert "Raport tygodnia" in text and start.strftime("%d.%m.%Y") in text
    assert "14 artykułów · 14 historii · 2 źródła · watchlista: 14" in text
    assert alerts._count(22, "story", "pl") == "22 historie" and alerts._count(1, "article", "pl") == "1 artykuł"
    assert alerts._count(12, "source", "pl") == "12 źródeł" and alerts._count(3, "story", "en") == "3 stories"
    assert "Rośnie: Ivanti (+14)" in text
    assert "10 z 14" in text and "Before the week" not in text
    assert "nie pojawiły" in alerts.week_chunks(con, set(), start - timedelta(days=70), "pl")[0]


def test_weekly_report_schedule_and_command(con, bot):
    _week_of_news(con)
    link_user(con, now=NOW)
    assert alerts.due_weeks(con, NOW) == []          # the first Monday after linking starts the schedule
    con.execute("UPDATE alert_settings SET week_day = '2000-01-03'")
    assert alerts.due_weeks(con, NOW) == [1]
    alerts.send_week(con, 1, set(), scheduled=True, now=NOW, sleep=lambda s: None)
    assert alerts.due_weeks(con, NOW) == [] and "Raport tygodnia" in bot.sent()[-1]["text"]
    alerts.save_settings(con, 1, {"weekly": False})
    con.execute("UPDATE alert_settings SET week_day = '2000-01-03'")
    assert alerts.due_weeks(con, NOW) == []
    n = len(bot.sent())
    alerts.handle_update(con, {"update_id": 1, "message": {"text": "/tydzien", "chat": {"id": CHAT}}}, set())
    assert len(bot.sent()) > n and "Raport tygodnia" in bot.sent()[-1]["text"]


def test_daily_report_has_a_trend_line(con, bot):
    for d in range(5):
        put(con, d, f"Ivanti EPMM bug {d}", d + 1)
    put(con, 9, "Ivanti EPMM, weeks ago", 20)
    trends.rebuild(con, NOW)
    text = "\n".join(alerts.report_chunks(con, set(), TODAY - timedelta(days=1), "en"))
    assert "Rising: Ivanti (+5)" in text
