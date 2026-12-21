# Cyber News Dashboard

A self-hosted aggregator for cybersecurity news. It collects articles from RSS feeds, sitemaps and plain HTML pages, ranks them by importance, groups duplicate stories and highlights the threat actors, malware and topics you follow.

**[Live demo](https://wchecinski.github.io/CTI-news/)** with sample data: switch users, dashboards and filters, click entities. Changes are not saved in the demo.

![example](example.png)

## Features

- **Any source:** RSS/Atom (with auto-discovery), sitemaps or CSS-selector scraping, all configured in `feeds.yml` or from the UI.
- **Importance score (0-100):** CISA KEV, EPSS, CVSS (NVD), zero-day wording, named threat actors and how many outlets cover the story. Sort by score or show the top 10 of the last 24 hours.
- **One card per story:** the same news from several outlets is grouped, with links to every source.
- **Entities:** threat actors (with aliases), malware, vendors and MITRE ATT&CK techniques, from an editable `entities.yml`. Click one to filter and see its 30-day timeline.
- **Watchlist:** your keywords (`Lazarus, Scattered Spider, php2shell`) are highlighted everywhere and can get their own dashboard.
- **Telegram alerts:** one message per story (CISA KEV, watchlist match or high score) with a short summary, ★ Important / ✓ Read buttons that sync with the dashboard, and a daily report of the previous day after midnight.
- **Users and dashboards:** profiles with their own source selections, read and Important (★) flags, synced across devices.
- **Config tab:** per-source status, error messages and fetch log; add sources and set the refresh interval from the browser.

## Quick start

Requires Python 3.9+.

```bash
git clone https://github.com/wchecinski/CTI-news.git
cd CTI-news
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python cyber_dashboard.py      # fetch news and build public/index.html
python server.py               # http://localhost:8080
```

`python cyber_dashboard.py --sample` renders a preview with fake data, no network needed.

## Adding sources

Add them in the **Config** tab, or in `feeds.yml`:

```yaml
- name: Example Blog
  type: rss                    # rss | auto | sitemap | scrape
  url: https://example.com/feed

- name: Plain HTML news page
  type: scrape
  url: https://example.com/news
  item: "article.post"         # CSS selectors
  title: "h2 a"
  link: "h2 a"
```

`auto` finds the feed from a site URL; `sitemap` accepts `url_contains` to pick article pages. Every source accepts `limit` and `enabled: false`.

## How the score works

| Signal | Points |
|--------|--------|
| CVE in CISA KEV | +40 |
| EPSS (probability of exploitation) | up to +30 |
| CVSS ≥ 9.0 / ≥ 7.0 | +15 / +8 |
| "zero-day", "exploited in the wild" | +15 |
| threat actor named, ransomware | +5 each |
| each extra outlet covering the story (max 3) | +7 |

EPSS comes from FIRST.org and CVSS from NVD, cached in `news.db`. Without an NVD API key a run looks up 8 new CVEs; set `NVD_API_KEY` for 40, or `CVE_ENRICH=0` to skip lookups.

## Telegram alerts

1. In Telegram, talk to **@BotFather**, send `/newbot` and copy the token.
2. Give the token to the server: `deploy/install.sh` asks for it, or put `TELEGRAM_BOT_TOKEN=...` in `/etc/cyber-dashboard.env` (or in the environment of `python server.py`) and restart.
3. In the dashboard: **Config → Telegram alerts → Connect Telegram**, open the link and press **Start**. Every user links their own chat; a group works too (`/start@your_bot CODE`).

What you get:

- **One message per story** when its CVE is in CISA KEV, it matches your watchlist or its score is at least the threshold (70 by default). Each rule can be switched off.
- The summary is the feed excerpt, cleaned and cut to 1-2 sentences, in the language of the source. The message language setting (Polish or English) changes the labels and buttons only.
- **No duplicates:** a story is announced once, however many outlets cover it. If it later gets a new reason (its CVE is added to KEV, the score rises) an update is sent as a reply to the first message. Linking a chat or changing the rules or the watchlist never resends older news.
- **★ Important / ✓ Read buttons** set the same flags as the dashboard, and changes made in the dashboard update the buttons.
- **Daily report** after midnight (server time zone): the top 10 stories of the previous day. `/raport` (or `/report`) in the chat sends it on demand.
- A daily limit (30 by default) stops floods; stories over the limit stay in the dashboard and the report.

The server only makes outgoing HTTPS requests to `api.telegram.org` (long polling): no open ports, public address or Tailscale Funnel needed. Messages pass through Telegram's servers (bot chats are not end-to-end encrypted). The token is read from the environment only; it is never stored in the database or shown in the UI. Set **Dashboard address** in the alert settings (for example your Tailscale name, `http://pi.tail1234.ts.net:8080`) to get an "Open dashboard" button.

## Deployment

**Raspberry Pi / any Debian box (private, synced):**

```bash
sudo apt install -y python3-venv git
git clone https://github.com/wchecinski/CTI-news.git && cd CTI-news
bash deploy/install.sh         # systemd service on port 8080, refreshes news by itself
```

To reach it from your phone, install [Tailscale](https://tailscale.com/) on both devices and open `http://<pi-name>:8080`.

**Live demo on GitHub Pages:** set **Settings → Pages → Source: GitHub Actions**. On every push to `main`, `.github/workflows/update.yml` publishes the sample-data preview (`--sample`); it fetches nothing from news sites.

## Security

The server has **no authentication**: keep it on your LAN or tailnet, never port-forward it or expose it with Tailscale Funnel. User profiles only separate views: anyone who can open the page can change any profile's alert settings or link a chat to it. Built in: SSRF guard for UI-added sources, Host header check against DNS rebinding (extra names via `ALLOWED_HOSTS`), JSON-only writes.

## Project layout

```
cyber_dashboard.py   collect, store, render (also the CLI)
intel.py             entities, CVE scores, importance score, story grouping, watchlist
profiles.py          users, dashboards, watchlists
alerts.py            Telegram alerts, deduplication, buttons, daily report
telegram.py          minimal Telegram Bot API client (stdlib only)
server.py            web server, API, scheduler, Telegram polling (stdlib only)
tests/               pytest tests (pip install pytest; python -m pytest)
feeds.yml            sources        entities.yml   names to recognise
```

---

Headlines belong to their publishers; the dashboard stores short excerpts and links to the originals. This product uses data from the NVD API but is not endorsed or certified by the NVD.
