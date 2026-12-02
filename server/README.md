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
| `GET /healthz` | none | Liveness check. |

Example summary (abridged):

```json
{
  "published": true, "cohortBucket": "FT-UG-Y1", "isoWeek": "2026-W48", "epsilon": 3, "reports": 3000,
  "riskBand": { "elevated": { "estimate": 297.4, "share": 0.099, "ci95": [0.072, 0.126] }, "…": {} }
}
```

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
- No dashboard UI; the API returns JSON only.
