# DEQUAD trigger server

Receives the anonymous, randomised weekly triggers from the DEQUAD app. It turns them into **cohort-level
estimates** for university support teams, and never holds anything about an individual student.

Node ≥ 22.13 (uses built-in `node:sqlite`), [Hono](https://hono.dev).

```bash
cd server
npm install
cp .env.example .env    # set real keys
```
```bash
node --env-file=.env --import tsx src/index.ts
```
```bash
npm test
```

Point the app at it with build-time env vars (in the app root):

```bash
EXPO_PUBLIC_TRIGGER_ENDPOINT=https://triggers.example.ac.uk EXPO_PUBLIC_INGEST_KEY=... npx expo start
```

## API

| Method & path | Auth | Purpose |
|---|---|---|
| `POST /v1/triggers` | ingest key | Body `{ "triggers": [NudgeTrigger, …] }`, 1–10 items, ≤ 8 KB. All-or-nothing. Returns `202 {accepted}`. |
| `GET /v1/cohorts/:cohort/weeks/:isoWeek/summary` | staff key | Debiased estimates, with 95% confidence intervals, of risk bands, main factors and chosen interventions. |
| `GET /v1/cohorts/:cohort/trend?weeks=8` | staff key | Week-by-week estimated share of students in the "elevated" and "emerging" bands. Unpublished weeks are marked, not skipped. |
| `GET /v1/cohorts` | staff key | Cohorts that have met the reporting threshold at least once (smaller ones aren't listed). |
| `GET /healthz` | none | Liveness check. |
| `GET /dashboard` | page is public, data needs a staff key | Staff dashboard (see below). |

Add `?window=4` to the summary and trend endpoints to pool the 4 weeks up to and including the given week.

Example summary (abridged):

```json
{
  "published": true, "cohortBucket": "FT-UG-Y1", "isoWeek": "2026-W48", "epsilon": 3, "reports": 3000,
  "riskBand": { "elevated": { "estimate": 297.4, "share": 0.099, "ci95": [0.072, 0.126] }, "…": {} }
}
```

## Staff dashboard

Open `http://localhost:8787/dashboard` and sign in with a staff key. The key is kept only in that browser tab's
`sessionStorage`. The dashboard has:

- **Summary tiles:** estimated share of the cohort "harder than usual" and with "some changes", each with a 95%
  range. A change is only called a change when it's bigger than the noise; otherwise it says "no clear change".
- **Trend chart:** both measures over 8, 12 or 26 weeks, with shaded confidence bands. Weeks below the threshold
  are shown as gaps. Hover for details, and click a week to see its breakdown.
- **Breakdowns:** main area of change and suggestions offered, with confidence whiskers and an "even split"
  reference line.
- **Accessibility:** a table view for every chart, keyboard navigation, light and dark mode, and screen-reader
  summaries.
- **Estimate choice:** 4-week rolling (the default) or single week.

**Why the default is 4-week rolling:** at ε = 3, split across three fields, a cohort of about 400 students gives
a single-week 95% range of roughly ±11 percentage points. That's too noisy to act on. Pooling 4 weeks roughly
halves the range and costs no extra privacy, because each report was randomised once, on the device. Small
cohorts (under about 100) stay too noisy to be useful even when pooled. See the note on ε in "Known limitations".

Demo data (synthetic, clearly labelled, refuses to write to a path without "demo", "test" or "tmp" in it):

```bash
DB_PATH=./data/demo.db npm run seed:demo
```
```bash
INGEST_KEYS=dev-ingest STAFF_KEYS=dev-staff DB_PATH=./data/demo.db npm start
```

The dashboard is three static files in `public/dashboard/`, with no build step and no dependencies. It's served
with a strict CSP: no inline script or style, same-origin requests only, no framing. All data is inserted as text,
never as HTML.

## Privacy and security design

- **Nothing identifying is stored.** Each row holds only the 7 privatised fields. There's no IP address, user
  agent, device ID or arrival timestamp, and there's deliberately no request logger.
- **Strict schema.** Unknown fields are rejected, not stripped, so a modified client can't smuggle in a student
  ID. Enums, cohort format, ε and the ISO week are all checked, and only the last `MAX_WEEK_AGE` weeks are
  accepted, which stops back-filling old weeks.
- **Minimum reporting size.** A cohort-week with fewer than `MIN_REPORTS` reports (default 50) isn't published,
  and the exact count isn't revealed either.
- **Statistically honest output.** Each field is inverted from k-ary randomised response at ε/3, which matches
  `privatiseTrigger` in the app. Every estimate carries a confidence interval. Reports with different ε are
  never pooled.
- **Two separate key roles.** The ingest key ships inside the app, so it's public in practice. It can only write
  and can never read. Staff keys can only read. The server won't start if a key appears in both lists.
  Comparison is timing-safe (Hono `bearerAuth`).
- **Abuse limits.** A per-client rate limit is held in memory only, with client addresses hashed using a random
  per-process salt. There are also body-size and batch limits. `X-Forwarded-For` is ignored unless
  `TRUST_PROXY=true`.

## Known limitations (be upfront about these with assessors)

- **Poisoning.** Anyone who extracts the ingest key can submit fake but well-formed triggers. Rate limits slow
  this down but don't stop it. Before production, add device attestation (Apple App Attest / Google Play
  Integrity) or anonymous credentials (for example Privacy Pass tokens) issued once per student per week. That
  would also allow de-duplication, which the server can't currently do.
- **Network metadata.** The server doesn't log IPs, but a hosting provider or reverse proxy might. Configure
  infrastructure logging to match. Batching submissions or routing through an oblivious relay (OHTTP) would
  remove the link entirely.
- **SQLite row order** reflects arrival order. The API never exposes it, but anyone with database-level access
  could use it. Shuffling at write time, or storing per-week counts instead of rows, would remove this.
- The `primaryFactor` and `intervention` estimates include a uniform background from students with nothing to
  report. Compare them across categories and weeks rather than reading them as absolute numbers.
- There's no federated-learning aggregation endpoint yet. Model updates stay queued on the device, capped at
  the 4 newest.
- **The privacy budget sets how useful the numbers are.** ε = 3 is split evenly across risk band, factor and
  intervention, so the risk band, the field staff care about most, gets only ε = 1. Options are to give the risk
  band a larger share (for example 2 / 0.5 / 0.5), drop the intervention field, or use a shuffler. This is a
  privacy-versus-usefulness decision for the project's ethics and DPIA process, not a code default to change
  quietly.
- The dashboard has no per-user staff accounts or audit log yet; staff keys are shared secrets. Put it behind the
  university's SSO before a trial.
