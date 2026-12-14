# AdwareGuard (Flask + Playwright)
Defensive adware-indicator scanner: HTML analysis **plus real Chromium inspection** (Playwright), evidence timeline, threat radar, Simulation Lab, history and PDF reports.

## Install (Windows, VS Code terminal)
```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
playwright install chromium
python check_browser.py
python app.py
```
`check_browser.py` must print `True Chromium launched and executed JavaScript.` Then open http://127.0.0.1:5000

If your network blocks the Chromium download, set `CHROMIUM_PATH` to an installed Chrome/Chromium executable (this also switches on `--no-sandbox`, intended for containers only).

## Tests
```
python -m pytest -q tests
```
132 tests (22 original + 110 added): SSRF rules, scoring, static analysis, mocked VirusTotal/Safe Browsing error handling, website comparison, redirect chains, evidence export, Simulation Lab guarantees, and browser tests that launch real Chromium against the local demo pages (those are skipped, with a reason, if Chromium cannot launch). Network-dependent behaviour is tested with mocked responses; see "Verification status" below.

## What the browser inspection really does
Stage 9 launches headless Chromium via Playwright in a fresh, permission-less context (service workers blocked, downloads off) and:
- **Executes the page's JavaScript.** Proof is stored: `window.__ag_ran`, the rendered text (text written by JS appears in it) and scripts present in the rendered DOM but not in the downloaded HTML.
- **Observes popups.** `window.open` is hooked; the call is logged with the calling script (from the JS stack trace) and Playwright's popup event. Popups are closed without interaction.
- **Records redirects:** every HTTP 3xx hop and client-side navigations (JS / meta refresh; the initiating script is reported as undetermined).
- **Records every network request** (timestamp, method, type, status, domain, third-party flag, requesting frame) and builds timestamped events: page loaded, script requested, third-party domain contacted, redirect, popup, dialog dismissed, download blocked.
- **Enforces safety:** every request, including redirects and popups, is re-validated against the SSRF rules; downloads are cancelled; nothing is clicked.
Results are stored in `browser_inspection`, `network_requests` (origin=browser), and `scan_events` (source=browser) and shown on each scan page and in the PDF findings. If Chromium cannot start, the scan still completes with HTML analysis and says plainly "browser inspection unavailable" in coverage.

## Other features
Dashboard from stored live scans, scan history (filters, delete), Simulation Lab (six harmless local pages, labelled DEMO MODE; external hosts are never contacted in demo mode), VirusTotal / Google Safe Browsing (Settings or `VT_API_KEY` / `GSB_API_KEY`; shown as "unavailable" if not configured), per-scan PDF report. Scoring rules are on the About page.

## Exhibition tips
Run all six demos beforehand; each takes about 5 s. Chart.js loads from a CDN (needs internet once).

## Known limitations
- Observation window is about 4 s after load; later behaviour is missed. Ads/popups that require a user click are not triggered, by design.
- Popup/redirect attribution only when evidence exists (stack trace); otherwise reported as not determined.
- SSRF checks resolve DNS before the browser does, so DNS-rebinding is not fully excluded.
- Ad-network list is a small local sample. The tool is rule-based, not AI.
- Standalone Threat Intelligence / Reports pages do not exist; forensics, radar, redirect chain and domain investigation appear inside each scan page (redirect chain also has its own page).
- Tested here with Chromium 131 on Linux; Windows is untested by me.

## Environment variables and API keys
Copy `.env.example` to `.env` (same folder as `app.py`) and fill in, or set them in the terminal (Windows: `set VT_API_KEY=your_key`). Keys saved on the Settings page take priority over environment variables. Settings shows where each key comes from and has "Test key" buttons that perform a real lookup.
| Variable | Purpose | Required? |
|---|---|---|
| `VT_API_KEY` | VirusTotal domain reputation | Optional - without it VirusTotal shows "unavailable" |
| `GSB_API_KEY` | Google Safe Browsing URL lookup | Optional - without it Safe Browsing shows "unavailable" |
| `CHROMIUM_PATH` | Use an installed Chrome/Chromium instead of Playwright's | Optional |
"unavailable" (no key, invalid key, timeout, rate limit, outage, unexpected reply) is never displayed as "clean". Keys are never written to logs, pages, PDFs or exports.

## What was added in this version
**Member 1 - detection:** hidden-iframe detection by size/style/attribute and protocol-relative sources; meta-refresh and `location` redirect patterns; extra obfuscation indicators; `javascript:` popup links; all download links; raw-IP and plain-http external scripts; duplicate-evidence rule in scoring with a per-scan "how calculated" table; robust VirusTotal / Safe Browsing handling (invalid key, 403, 404, rate limit, 5xx, timeout, malformed reply) with key redaction; Settings key source display, removal and test buttons.
**Member 2 - forensics:** Website Comparison (`/compare`); redirect chain visualisation (`/scan/<id>/redirects`, also embedded in each scan; HTTP vs client-side, status codes, timestamps, blocked and incomplete hops); Threat Radar detail panel and legend; third-party domain investigation; evidence export (`/scan/<id>/evidence.json` and `.zip` with CSVs, PDF, manifest hashes, README of missing evidence); timeline with categories, static/browser filter; PDF report gained browser, redirect and domain sections.
**Integration/fixes:** demo mode no longer calls reputation services or follows off-host redirects; scans left "Running" after a restart are marked Failed; SSRF check also refuses non-global ranges (e.g. 100.64.0.0/10); mobile layout overflow fixed; new tables/columns are added by safe migration (existing scans are kept).

## Verification status
Verified here (windows, Chromium via Playwright): all automated tests, all six demos, every route, JavaScript errors on the new pages (none), layout at 390 px and 768 px.

## Project Information

**Project Name:** AdwareGuard  
**Project Type:** Group Semester Project  
**Degree Program:** BS Information Technology  
**University:** Khwaja Fareed University of Engineering & IT  
**Year:** 2026

### Team Members

1. Hira Rehman 
2. Maheen Azam 
3. Amna Sajjad 

### Project Supervisor

Mr.Huzaifa Maqbool

### Student Declaration

This project was developed collaboratively by the team members as part of our BS Information Technology semester project.

