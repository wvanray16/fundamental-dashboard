# Deploying the Fundamentals Dashboard to a permanent URL (Render)

One Node server serves BOTH the dashboard page AND its data. Data comes from
**Finnhub** (current prices, metrics, peers, news — free API key) and **SEC EDGAR**
(historical statements, F-Score, RPO — no key). US-listed companies. One deployment
= one permanent link.

## Environment variables (set BOTH in Render → your service → Environment tab)

The repo is public, so secrets live in Render env vars, never in the code:

- **FINNHUB_API_KEY** — your free key from finnhub.io. Without it, no market data loads.
      Key:   FINNHUB_API_KEY
      Value: <your finnhub key>   (no quotes)
- **APP_PASSWORD** — the shared class login.
      Key:   APP_PASSWORD
      Value: kingdom come         (the two words with a space, NO quotes)

Save. Render redeploys. To change either later, just edit the value. (If APP_PASSWORD
is removed the login gate turns off; if FINNHUB_API_KEY is missing, data won't load.)

**ALPHA_VANTAGE_API_KEY is not used by the live server** and can be deleted from Render.
It fed the old insider/institutional-ownership tiles, but its free tier allows only 25
requests a DAY, so those tiles were blank for almost every lookup. Insider buying and
selling now come from Finnhub (free, uncapped), and institutional ownership comes from
a snapshot file (see below). Nothing breaks if you leave the variable in place — the
deployed code never reads it. You DO still need the key on your own machine, in
`local.env`, to refresh that snapshot.

---

## Did my deploy actually land? (check this FIRST)

Render's Auto-Deploy is **off**, so pushing to GitHub does not deploy. A push that was
never deployed looks exactly like one that was — which is why a working change has
twice looked broken. Before debugging anything, confirm which build is live:

    https://fundamental-dashboard.onrender.com/health

It needs no password and answers something like:

    {"ok":true,"port":"10000","commit":"1d1f04e","branch":"main",
     "started":"2026-12-26T23:04:11.000Z",
     "snapshot":{"tickers":20,"generated":"2026-12-26"}}

- **`commit`** is the build that is actually running. Compare it with the latest commit
  on GitHub. If they differ, the deploy never happened — go to Render and click
  **Manual Deploy → Deploy latest commit**. Nothing else is wrong.
- **`snapshot.tickers`** is how many tickers have institutional data in the build being
  served. A ticker not in that file shows "—" on its tile, which is correct, not a bug.
- **`started`** is when the instance booted. It also changes when the service wakes from
  sleep, so a recent time does NOT prove a fresh deploy — only `commit` does.

(Running on your own machine, `commit` and `branch` both read `local`.)

---

## The institutional-ownership snapshot

`institutional-ownership.json` is a small data file that ships with the app. The server
reads it once at startup and uses it to fill the "Institutional own." tile. **The live
server never calls Alpha Vantage** — that is the whole point of the file.

Why a file instead of a live lookup: institutional holdings come from SEC 13F filings,
which are published once a quarter. There is nothing to gain from fetching them on every
page view, and the free Alpha Vantage key (25 requests a day) would be exhausted a few
lookups into a class.

### Refreshing it

Run this on your own machine, not on Render:

    node tools/refresh-institutional.mjs

It fetches the stalest tickers first, up to 20 per run, pausing 2 seconds between calls
(Alpha Vantage asks for no more than 1 per second). The free key allows 25 requests a
day, so covering all ~168 tickers takes about a week of once-a-day runs. It is
resumable — just run it again tomorrow; it skips what it already has and tells you how
many are left. Useful flags:

    --limit 5          fetch fewer (spend less of the daily 25)
    --only AAPL,MSFT   refresh specific tickers
    --max-age 80       re-fetch anything older than N days (default 80)
    --dry-run          show what it would do, spend nothing

Then upload the changed `institutional-ownership.json` and redeploy. Realistically this
is worth doing once a quarter, a few weeks after each quarter ends, since that is when
new 13Fs land.

A ticker that is not in the file simply shows "—" on that tile. Nothing breaks, and the
file can be missing entirely.

---

## Files that get deployed (upload these SIX; nothing else)

    stock-dashboard.html          (the dashboard)
    stock-dashboard-server.js     (the server: page + Finnhub + SEC data)
    institutional-ownership.json  (13F snapshot — the server reads it at startup)
    package.json                  (start script: npm start)
    package-lock.json
    .gitignore                    (keeps node_modules out)

`tools/refresh-institutional.mjs` lives in the repo for the record but is never run by
the live server — it is a laptop tool. Harmless either way.

Do NOT upload: node_modules, index.html, app.js, styles.css. They aren't used by
the live dashboard.

### Plus one file that is not part of the app

    .github/workflows/keep-warm.yml

Render's free tier puts the service to sleep after 15 minutes with no traffic, and
waking it takes about 50 seconds — long enough that the first student of the day
thinks the site is broken. This file is a GitHub Action that pings `/health` every
5 minutes on weekday market hours so the service is already awake. Render never sees
it; it runs on GitHub.

Two things to know about it:

- GitHub switches scheduled workflows off automatically after **60 days with no
  commits to the repo**. If the dashboard starts feeling slow again months from now,
  check the Actions tab — that is almost certainly why. Re-enable it there.
- Render's free plan allows 750 instance-hours a month across the whole account.
  This keeps one service awake about 9 hours × 22 weekdays ≈ 200 hours a month, so
  it is well inside the limit on its own, but it adds up if several free services
  are kept warm at once.

## Step 1 — Put the code on GitHub (no command line needed)

1. Go to https://github.com → "+" (top right) → "New repository".
2. Name it e.g. `fundamentals-dashboard`. Public. Do NOT add a README. Create.
3. Click the "uploading an existing file" link.
4. Open `C:\stock-dashboard` in File Explorer, select the SIX files listed above, and
   drag them onto the GitHub page. Wait, then "Commit changes".

## Step 2 — Deploy on Render

1. https://render.com → sign in with GitHub.
2. "New +" → "Web Service" → pick your `fundamentals-dashboard` repo.
3. Confirm: Runtime **Node**, Build **npm install**, Start **npm start**, Instance **Free**.
4. "Create Web Service". First build ~2-3 min. You get a URL like
   `https://fundamentals-dashboard.onrender.com`.

## Step 3 — Test it live

Open the URL, log in with the class password, and look up a ticker (e.g. AAPL). The
full dashboard should load. If you see "Could not load market data," double-check that
**FINNHUB_API_KEY** is set correctly in Render.

---

## Good to know

- FREE TIER SLEEP: after 15 min idle the server sleeps; next visitor waits ~50s for it
  to wake, then it's fast. Upgrade to a paid instance (~$7/mo) to avoid this.
- SCREENER first scan: the Nasdaq/S&P 100 screener paces itself under Finnhub's free
  60-calls/minute limit, so the first scan after a 6-hour idle takes a few minutes
  (progress bar shows). After that it's cached and instant. Live single-ticker lookups
  always take priority, so they stay fast even while a screener scan is running.
- To update later: upload the changed file to GitHub, then in Render use
  Manual Deploy → "Deploy latest commit".
