"""Trends: what is rising, what is new, what is loudest.

Every update records which names each article mentions (trend_items): vendors, threat actors, malware,
ATT&CK techniques, CVEs, tags and the watchlist terms of all users. The numbers of a week come straight from
the articles, so a story (articles of several outlets grouped together) counts once in a week, however many
outlets cover it and however long it runs; how widely it was covered shows in the article and source counts.

The articles are deleted after KEEP_DAYS of cyber_dashboard (30), so every update also keeps per-day counts
(trend_daily: stories with an article that day, articles, sources) for a year: the charts and the "seen before"
check of new names read those.

    rising   last 7 days vs the 7 days before, at least MIN_STORIES stories and growing (names listed as new
             are left out, so each name shows up once)
    new      actors, malware and vendors not seen in the 30 days before the week
    loudest  most articles in the week
"""
import time
from datetime import date, datetime, timedelta

import intel

KEEP_DAYS = 365
REBUILD_DAYS = 10           # every update recounts the last days (stories are regrouped over 10 days)
BACKFILL_DAYS = 30          # first run, or new watchlist terms: count everything still in the database
WEEK = 7
NEW_LOOKBACK = 30
MIN_STORIES = 3
TOP = 10
KINDS = ("actor", "malware", "vendor", "technique", "cve", "tag", "watch")
NEW_KINDS = ("actor", "malware", "vendor")
SERIES_DAYS = (30, 90, 365)
STORY = "COALESCE(i.cluster, i.id)"


def ensure_schema(con):
    con.execute("""CREATE TABLE IF NOT EXISTS trend_items(
        item_id TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, label TEXT,
        PRIMARY KEY(item_id, kind, name))""")
    con.execute("CREATE INDEX IF NOT EXISTS trend_items_name ON trend_items(kind, name)")
    con.execute("""CREATE TABLE IF NOT EXISTS trend_daily(
        kind TEXT NOT NULL, name TEXT NOT NULL, day TEXT NOT NULL, label TEXT,
        stories INTEGER NOT NULL DEFAULT 0, articles INTEGER NOT NULL DEFAULT 0, sources INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(kind, name, day))""")
    con.execute("CREATE INDEX IF NOT EXISTS trend_daily_day ON trend_daily(day)")


def _day(ts):
    return datetime.fromtimestamp(ts).date()


def _midnight(d):
    return int(datetime.combine(d, datetime.min.time()).timestamp())


def all_watch_terms(con):
    """{lower case term: spelling} of every user's watchlist."""
    out = {}
    for (t,) in con.execute("SELECT term FROM user_watch ORDER BY user_id, pos"):
        out.setdefault(t.lower(), t)
    return out


def names_of(item, terms_rx, terms):
    """{(kind, name): label} that one article mentions."""
    out = {}
    for cat, vals in item["ents"].items():
        for v in vals:
            if cat == "technique":
                tid, label = v[0], v[1]
                out[("technique", tid)] = f"{tid} · {label}" if label else tid
            else:
                out[(cat, v.lower())] = v
    for c in item["cves"]:
        out[("cve", c.upper())] = c.upper()
    for t in item["tags"]:
        out[("tag", t.lower())] = t
    for h in intel.watch_hits(item, terms_rx):
        out[("watch", h)] = terms.get(h, h)
    return out


def rebuild(con, now=None, days=None):
    """Re-read the articles of the last `days` days (REBUILD_DAYS; BACKFILL_DAYS on the first run or when the
    watch terms changed) and recount those days."""
    now = now or int(time.time())
    terms = all_watch_terms(con)
    key = "\n".join(sorted(terms))
    stored = con.execute("SELECT value FROM settings WHERE key = 'trend_watch'").fetchone()
    empty = con.execute("SELECT 1 FROM trend_items LIMIT 1").fetchone() is None
    if days is None:
        days = BACKFILL_DAYS if empty or stored is None or stored[0] != key else REBUILD_DAYS
    today = _day(now)
    first_day = today - timedelta(days=days - 1)
    since = _midnight(first_day)
    rx = intel.watch_regex(list(terms.values()))
    ents = intel.load_entities()
    con.execute("DELETE FROM trend_items WHERE item_id NOT IN (SELECT id FROM items) "
                "OR item_id IN (SELECT id FROM items WHERE published >= ?)", (since,))
    rows = []
    for iid, title, summary, cves, tags in con.execute(
            "SELECT id, title, summary, cves, tags FROM items WHERE published >= ?", (since,)).fetchall():
        item = dict(title=title or "", summary=summary or "", cves=[c for c in (cves or "").split(",") if c],
                    tags=[t for t in (tags or "").split(",") if t],
                    ents=intel.extract_entities(f"{title} {summary}", ents))
        rows += [(iid, k, n, label) for (k, n), label in names_of(item, rx, terms).items()]
    con.executemany("INSERT OR REPLACE INTO trend_items(item_id, kind, name, label) VALUES (?,?,?,?)", rows)
    # per-day counts of the recounted days; older days stay as they were (their articles may be gone)
    con.execute("DELETE FROM trend_daily WHERE day >= ?", (first_day.isoformat(),))
    con.execute("DELETE FROM trend_daily WHERE day < ?", ((today - timedelta(days=KEEP_DAYS)).isoformat(),))
    by_day = {}
    for kind, name, label, ts, story, source in con.execute(
            f"SELECT t.kind, t.name, t.label, i.published, {STORY}, i.source FROM trend_items t "
            "JOIN items i ON i.id = t.item_id WHERE i.published >= ?", (since,)):
        d = by_day.setdefault((kind, name, _day(ts).isoformat()), [label, set(), 0, set()])
        d[1].add(story)
        d[2] += 1
        d[3].add(source)
    con.executemany("INSERT OR REPLACE INTO trend_daily(kind, name, day, label, stories, articles, sources) "
                    "VALUES (?,?,?,?,?,?,?)",
                    [(k, n, d, v[0], len(v[1]), v[2], len(v[3])) for (k, n, d), v in by_day.items()])
    con.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('trend_watch', ?)", (key,))
    return len(rows)


# ---------- reading ----------

def series(con, kind, name, end, days):
    """Stories per day for the `days` days before `end` (exclusive), oldest first."""
    start = end - timedelta(days=days)
    got = dict(con.execute("SELECT day, stories FROM trend_daily WHERE kind = ? AND name = ? AND day >= ? AND day < ?",
                           (kind, name, start.isoformat(), end.isoformat())))
    return [got.get((start + timedelta(days=n)).isoformat(), 0) for n in range(days)]


def compute(con, end=None, series_days=30, watch_terms=None, top=TOP):
    """Trends of the week ending before `end` (a date, exclusive; default: tomorrow, so the week includes today)."""
    end = end or _day(time.time()) + timedelta(days=1)
    cur, prev = end - timedelta(days=WEEK), end - timedelta(days=2 * WEEK)
    look = cur - timedelta(days=NEW_LOOKBACK)
    rows = con.execute(
        f"SELECT t.kind, t.name, MAX(t.label), "
        f"COUNT(DISTINCT CASE WHEN i.published >= :cur THEN {STORY} END), "
        f"COUNT(DISTINCT CASE WHEN i.published < :cur THEN {STORY} END), "
        "SUM(i.published >= :cur), COUNT(DISTINCT CASE WHEN i.published >= :cur THEN i.source END) "
        "FROM trend_items t JOIN items i ON i.id = t.item_id "
        "WHERE i.published >= :prev AND i.published < :end GROUP BY t.kind, t.name",
        dict(cur=_midnight(cur), prev=_midnight(prev), end=_midnight(end))).fetchall()
    seen = set(con.execute("SELECT DISTINCT kind, name FROM trend_daily WHERE day >= ? AND day < ? AND articles > 0",
                           (look.isoformat(), cur.isoformat())))
    stats = [dict(kind=k, name=n, label=lbl or n, cur=c or 0, prev=p or 0, articles=a or 0, sources=s or 0,
                  seen=int((k, n) in seen)) for k, n, lbl, c, p, a, s in rows]
    is_new = lambda r: r["kind"] in NEW_KINDS and r["cur"] and not r["seen"]
    rising = sorted((r for r in stats if r["kind"] != "watch" and r["cur"] >= MIN_STORIES and r["cur"] > r["prev"]
                     and not is_new(r)), key=lambda r: (-(r["cur"] - r["prev"]), -r["cur"], r["label"].lower()))[:top]
    new = sorted((r for r in stats if is_new(r)), key=lambda r: (-r["cur"], -r["articles"], r["label"].lower()))[:top]
    loudest = sorted((r for r in stats if r["kind"] not in ("tag", "watch") and r["articles"]),
                     key=lambda r: (-r["articles"], -r["cur"], r["label"].lower()))[:top]
    by_key = {(r["kind"], r["name"]): r for r in stats}
    watch = []
    for t in watch_terms or []:
        r = by_key.get(("watch", t.lower()))
        watch.append(dict(r, label=t) if r else dict(kind="watch", name=t.lower(), label=t, cur=0, prev=0, articles=0,
                                                     sources=0, seen=0))
    oldest = con.execute("SELECT MIN(day) FROM trend_daily").fetchone()[0]
    history = (end - date.fromisoformat(oldest)).days if oldest else 0
    # "new" looks NEW_LOOKBACK days back from the start of the week: with less history it may list older names
    out = dict(end=end.isoformat(), cur=cur.isoformat(), prev=prev.isoformat(), history_days=history,
               warm_days=WEEK + NEW_LOOKBACK,
               series_days=series_days, rising=rising, new=new, loudest=loudest, watch=watch)
    if series_days:
        for lst in (rising, new, loudest, watch):
            for r in lst:
                r["series"] = series(con, r["kind"], r["name"], end, series_days)
    return out


def delta(r):
    d = r["cur"] - r["prev"]
    return f"+{d}" if d > 0 else str(d)


def demo(now=None):
    """Made-up trends for the --sample preview (365 days of series; the page cuts them to the chosen range)."""
    import random
    rnd = random.Random(7)
    end = _day(now or time.time()) + timedelta(days=1)

    def row(kind, name, label, cur, prev, articles, sources, base=0.4, burst=0):
        s = [max(0, int(rnd.random() * base * 3 - 0.6)) for _ in range(365)]
        for n in range(burst):
            s[-1 - rnd.randrange(WEEK)] += 1
        s[-WEEK:] = _spread(cur, rnd)
        s[-2 * WEEK:-WEEK] = _spread(prev, rnd)
        return dict(kind=kind, name=name, label=label, cur=cur, prev=prev, articles=articles, sources=sources, seen=1,
                    series=s)

    rising = [row("vendor", "ivanti", "Ivanti", 12, 3, 31, 6), row("actor", "lazarus group", "Lazarus Group", 7, 2, 15, 4),
              row("tag", "ransomware", "ransomware", 18, 11, 40, 7, base=1.5),
              row("cve", "CVE-2026-00001", "CVE-2026-00001", 6, 0, 19, 6, base=0),
              row("technique", "T1566", "T1566 · Phishing", 5, 2, 9, 4)]
    new = [dict(row("actor", "unc5221", "UNC5221", 3, 0, 5, 3, base=0), seen=0),
           dict(row("malware", "dragonforce", "DragonForce", 2, 0, 4, 2, base=0), seen=0)]
    loudest = [rising[0], rising[3], rising[1], row("vendor", "microsoft", "Microsoft", 9, 10, 14, 5, base=1.2),
               row("malware", "lumma stealer", "Lumma Stealer", 3, 4, 6, 3, base=0.6)]
    watch = {"1": [row("watch", "lazarus", "Lazarus", 7, 2, 15, 4), row("watch", "scattered spider", "Scattered Spider", 2, 3, 4, 2),
                   row("watch", "ivanti", "Ivanti", 12, 3, 31, 6)],
             "2": [row("watch", "phishing", "phishing", 6, 5, 11, 5, base=0.9), row("watch", "mirai", "Mirai", 1, 0, 1, 1)]}
    return dict(end=end.isoformat(), cur=(end - timedelta(days=WEEK)).isoformat(),
                prev=(end - timedelta(days=2 * WEEK)).isoformat(), history_days=365, series_days=365,
                rising=rising, new=new, loudest=loudest, watch=watch)


def _spread(total, rnd):
    days = [0] * WEEK
    for _ in range(total):
        days[rnd.randrange(WEEK)] += 1
    return days
