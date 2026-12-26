#!/usr/bin/env node
//
// Refreshes institutional-ownership.json from Alpha Vantage.
//
// WHY A SNAPSHOT AND NOT A LIVE CALL
// Institutional holdings come from 13F filings, which are published quarterly.
// There is nothing to gain from fetching them per page-view, and a great deal
// to lose: the free Alpha Vantage key allows 25 requests a DAY, so a single
// class period would exhaust it and blank the tile for everyone. Instead this
// script runs on a laptop, writes a small JSON file, and that file ships with
// the app. The deployed server never talks to Alpha Vantage at all.
//
// RESUMABLE BY DESIGN
// ~180 tickers / 25 per day means full coverage takes about a week. Each run
// takes the stalest tickers first and stops at --limit, so you can run it once
// a day until it reports nothing left to do.
//
// USAGE
//   node tools/refresh-institutional.mjs                 # up to 20 tickers
//   node tools/refresh-institutional.mjs --limit 5       # spend less quota
//   node tools/refresh-institutional.mjs --only AAPL,MSFT
//   node tools/refresh-institutional.mjs --max-age 80    # re-fetch older than N days
//
// The API key is read from the same local env file the dev server uses and is
// never written into the snapshot or printed.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");
const SNAPSHOT = path.join(REPO, "institutional-ownership.json");
const ENV_FILE = process.env.FUNDAMENTALS_ENV
  || path.join(process.env.USERPROFILE || process.env.HOME || "",
               ".config", "fundamentals-dashboard", "local.env");

// Union of the two screener universes, which is every ticker the dashboard can
// show a tile for. Keep in step with NASDAQ_100 / SP_100 in the server.
const TICKERS = [...new Set([
  "AAPL","MSFT","AMZN","NVDA","GOOGL","GOOG","META","AVGO","TSLA","COST",
  "NFLX","TMUS","ASML","CSCO","ADBE","AMD","PEP","LIN","AZN","INTU",
  "TXN","ISRG","QCOM","BKNG","AMGN","HON","CMCSA","AMAT","PANW","ADP",
  "GILD","VRTX","MU","ADI","SBUX","MELI","REGN","LRCX","INTC","KLAC",
  "MDLZ","SNPS","CDNS","PYPL","CRWD","MAR","CTAS","ORLY","ABNB","CEG",
  "PDD","MRVL","FTNT","DASH","ADSK","WDAY","NXPI","ROP","CHTR","AEP",
  "PCAR","MNST","PAYX","CPRT","ROST","KDP","FANG","ODFL","BKR","EA",
  "VRSK","EXC","CSGP","XEL","CCEP","DDOG","IDXX","TTWO","GEHC","ON",
  "TEAM","GFS","DXCM","BIIB","WBD","MDB","ZS","TTD","ARM","LULU",
  "MRNA","APP","PLTR","MSTR","AXON","KHC","CDW","FAST","CTSH","TER",
  "ABBV","ABT","ACN","AIG","AMT","AXP","BA","BAC","BK","BLK",
  "BMY","BRK-B","C","CAT","CL","COF","COP","CRM","CVS","CVX",
  "DE","DHR","DIS","DUK","EMR","F","FDX","GD","GE","GM",
  "GS","HD","IBM","JNJ","JPM","KO","LLY","LMT","LOW","MA",
  "MCD","MDT","MET","MMM","MO","MRK","MS","NEE","NKE","ORCL",
  "PFE","PG","PM","RTX","SCHW","SO","T","TGT","TMO","UNH",
  "UNP","UPS","USB","V","VZ","WFC","WMT","XOM",
])];

// ---- args ------------------------------------------------------------------
const argv = process.argv.slice(2);
const arg = (name, fallback) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : fallback;
};
const LIMIT = Number(arg("limit", 20));
const MAX_AGE_DAYS = Number(arg("max-age", 80));   // just under a quarter
const ONLY = arg("only", "").split(",").map(s => s.trim().toUpperCase()).filter(Boolean);
const DRY = argv.includes("--dry-run");

// ---- key -------------------------------------------------------------------
function readKey() {
  if (process.env.ALPHA_VANTAGE_API_KEY) return process.env.ALPHA_VANTAGE_API_KEY.trim();
  if (!fs.existsSync(ENV_FILE)) {
    console.error(`No API key. Set ALPHA_VANTAGE_API_KEY, or create ${ENV_FILE}`);
    process.exit(1);
  }
  const m = fs.readFileSync(ENV_FILE, "utf8").match(/^ALPHA_VANTAGE_API_KEY=(.*)$/m);
  // Values in that file are quoted; --env-file strips quotes, so we must too.
  const key = m && m[1].trim().replace(/^["']|["']$/g, "");
  if (!key) { console.error(`ALPHA_VANTAGE_API_KEY not found in ${ENV_FILE}`); process.exit(1); }
  return key;
}

// ---- snapshot --------------------------------------------------------------
function loadSnapshot() {
  if (!fs.existsSync(SNAPSHOT)) {
    return {
      source: "Alpha Vantage INSTITUTIONAL_HOLDINGS (13F filings)",
      note: "Refreshed by tools/refresh-institutional.mjs. 13Fs are quarterly, "
          + "so these figures are as of each holder's last filing, not today.",
      generated: null,
      data: {},
    };
  }
  return JSON.parse(fs.readFileSync(SNAPSHOT, "utf8"));
}

// Never-fetched sorts as "staler than anything real" but stays FINITE: two
// Infinities in the comparator below would subtract to NaN, and a NaN
// comparator result silently abandons the ordering we want.
const NEVER = 1e9;
const daysSince = (iso) => iso
  ? (Date.now() - new Date(iso + "T12:00:00Z").getTime()) / 86400000
  : NEVER;

// ---- fetch -----------------------------------------------------------------
const pctToDec = (v) => {
  const n = Number(String(v ?? "").replace("%", ""));
  return Number.isFinite(n) ? n / 100 : null;
};
const int = (v) => { const n = Number(v); return Number.isFinite(n) ? n : null; };

async function fetchOne(symbol, key) {
  const url = "https://www.alphavantage.co/query"
    + `?function=INSTITUTIONAL_HOLDINGS&symbol=${encodeURIComponent(symbol)}&apikey=${key}`;
  const r = await fetch(url, { signal: AbortSignal.timeout(30000) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const j = await r.json();

  // Alpha Vantage signals two very different things through the same field.
  //   "1 request per second" / "spreading out"  -> per-second throttle, retryable
  //   "per day" / "daily"                       -> quota spent, fatal
  // Treating the first as fatal (as this script originally did) stops a run
  // after one ticker for no reason.
  if (j.Note || j.Information) {
    const msg = String(j.Note || j.Information);
    const err = new Error(msg.slice(0, 160));
    if (/per day|daily/i.test(msg)) err.quota = true;
    else err.throttled = true;
    throw err;
  }
  if (j.ErrorMessage || j["Error Message"]) throw new Error(j.ErrorMessage || j["Error Message"]);
  if (j.total_institutional_ownership_percentage == null && !Array.isArray(j.holdings)) {
    throw new Error("unexpected shape: " + Object.keys(j).join(",").slice(0, 120));
  }

  // Each holder files on its own schedule, so the snapshot's "as of" is the
  // most recent filing date across all of them.
  let asOf = null;
  for (const h of j.holdings || []) {
    const d = h && h.last_reported;
    if (d && (!asOf || d > asOf)) asOf = d;
  }

  // Keep the summary only. The holdings array can be 6,000+ rows per ticker
  // (AAPL is ~460k tokens of JSON); none of it is shown on a tile.
  return {
    pct: pctToDec(j.total_institutional_ownership_percentage),
    holders: int(j.total_institutional_holders),
    increased: int(j.holders_with_increased_holdings),
    decreased: int(j.holders_with_decreased_holdings),
    asOf,
    fetched: new Date().toISOString().slice(0, 10),
  };
}

// ---- main ------------------------------------------------------------------
const key = readKey();
const snap = loadSnapshot();

const pool = ONLY.length ? ONLY : TICKERS;
const due = pool
  .filter(t => ONLY.length || daysSince((snap.data[t] || {}).fetched) > MAX_AGE_DAYS)
  .sort((a, b) => daysSince((snap.data[b] || {}).fetched) - daysSince((snap.data[a] || {}).fetched));

const covered = TICKERS.filter(t => snap.data[t]).length;
console.log(`snapshot: ${covered}/${TICKERS.length} tickers covered`);
console.log(`due for refresh: ${due.length}   fetching: ${Math.min(LIMIT, due.length)}`);
if (DRY) { console.log("dry run, stopping"); process.exit(0); }
if (!due.length) { console.log("nothing to do"); process.exit(0); }

const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const GAP_MS = Number(arg("gap", 2000));   // AV asks for <=1 req/sec; double it

let ok = 0, failed = 0, stopped = null, first = true;
for (const sym of due.slice(0, LIMIT)) {
  if (!first) await sleep(GAP_MS);
  first = false;

  // Up to 3 tries, backing off, but only for the per-second throttle. A daily
  // quota message breaks out immediately — retrying that just wastes requests.
  let rec = null, lastErr = null;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try { rec = await fetchOne(sym, key); break; }
    catch (e) {
      lastErr = e;
      if (e.quota) break;
      if (e.throttled && attempt < 3) { await sleep(GAP_MS * attempt * 2); continue; }
      break;
    }
  }

  if (rec) {
    snap.data[sym] = rec;
    ok++;
    const pct = rec.pct == null ? "—" : (rec.pct * 100).toFixed(1) + "%";
    console.log(`  ${sym.padEnd(6)} ${pct.padStart(7)}  ${String(rec.holders ?? "?").padStart(6)} holders  as of ${rec.asOf || "?"}`);
  } else if (lastErr && lastErr.quota) {
    stopped = lastErr.message; break;
  } else {
    failed++;
    console.log(`  ${sym.padEnd(6)} FAILED: ${lastErr ? lastErr.message : "unknown"}`);
  }
}

if (ok > 0) {
  snap.generated = new Date().toISOString();
  // sort keys so the committed file diffs cleanly
  snap.data = Object.fromEntries(Object.entries(snap.data).sort(([a], [b]) => a.localeCompare(b)));
  fs.writeFileSync(SNAPSHOT, JSON.stringify(snap, null, 2) + "\n");
}

const nowCovered = TICKERS.filter(t => snap.data[t]).length;
console.log(`\nfetched ${ok}, failed ${failed}`);
if (stopped) console.log(`STOPPED — daily quota: ${stopped}`);
console.log(`coverage now ${nowCovered}/${TICKERS.length}; ${TICKERS.length - nowCovered} still to do`);
if (ok > 0) console.log(`wrote ${SNAPSHOT} (${(fs.statSync(SNAPSHOT).size / 1024).toFixed(1)} KB)`);
