# DEQUAD server

Two services in one small server: (1) the **trigger service** receives the anonymous, randomised weekly triggers from the DEQUAD app. It turns them into **cohort-level
estimates** for university support teams, and never holds anything about an individual student. (2) The **federated learning service**
improves the shared risk model from noisy on-device updates, with a person approving every release.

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
| `GET /v1/model` | ingest, staff or admin key | Active model `{version, weights, dp, aggregation}` for apps to download. `aggregation` is `plain` or `secure`. |
| `POST /v1/model-updates` | ingest key | Plain mode only (`410` in secure mode). Body `{ "updates": [FederatedUpdate, …] }`, 1–5 items. `202`, or `409 {activeVersion}` if computed against an old model. |
| `GET /v1/secagg/round` | ingest key | Secure mode: the round to join, `{round: {id, phase, modelVersion, dim, secondsLeft}}` or `{round: null}`. |
| `POST /v1/secagg/rounds/:id/advertise` · `GET …/roster` · `POST …/shares` · `GET …/inbox` · `POST …/masked` · `GET …/survivors` · `POST …/unmask` | ingest key + `x-round-token` | The phases of a secure aggregation round (see below). `425` means "not yet, poll again"; `410` means the round has moved on without you. In signed rounds, `advertise` also needs `{token, epochKey, sig}` (an anonymous credential). |
| `POST /v1/secagg/rounds/:id/consistency` · `GET …/consistency` | ingest key + `x-round-token` | Signed rounds only: submit your signature on the survivor list; fetch everyone's signatures before unmasking. |
| `POST /v1/enrol` (enrolment authority, separate service) | one-time code | `{code, devicePk}` → `201 {cert}`; `403` if the code is unknown or used. `GET /v1/authority` returns the public key. |
| `POST /v1/tokens` (enrolment authority) | device certificate + signature | Blind-signs anonymous round credentials, at most one per device per (day, slot). |
| `POST /ohttp` · `GET /ohttp-keys` | none (the encapsulated request carries its own auth) | Oblivious HTTP gateway, when `OHTTP_KEY` is set. Only reached through the relay. |
| `POST /ohttp` · `GET /ohttp-keys` (relay, separate service) | none | Forwards encrypted requests to the gateway; serves one cached copy of its key config. |
| `GET /v1/model/status` | staff or admin key | Active model, candidate, updates waiting, version history, privacy settings, and secure-round progress (counts only). |
| `POST /v1/model/candidates/:v/promote` · `/reject` | admin key | Release or reject the candidate. |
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

## Federated learning

How a round works:

1. The app downloads the active model (`GET /v1/model`). It only accepts a model that passes `isValidModel`:
   right shape, finite weights, |w| ≤ 10. It only adopts a server DP policy that is **at least as private** as
   its built-in clip 1 / noise ×1, so a compromised server can't weaken it.
2. Each week, consenting devices compute a gradient on their own labelled weeks (labels come from the
   student's own later check-ins), clip it, add Gaussian noise and upload it. **Each device sends at most one
   update per model version.**
3. The server rejects updates that are malformed, carry extra fields, claim different DP settings, target an
   old model version (`409`), or have a norm that's implausibly large for an honest clipped-and-noised update.
4. When `FL_ROUND_SIZE` updates are waiting, the server combines them with a **coordinate-wise trimmed mean**
   (10% trimmed from each end), which limits the influence of fake updates. That produces a **candidate**. A
   candidate that moves too far (`FL_MAX_STEP_NORM`) or has out-of-range weights is automatically rejected and
   recorded.
5. **Apps keep using the active model until an admin approves the candidate** on the dashboard. The server
   never sees student data, so it can't evaluate the candidate. Approval is where the fairness audit on
   consented trial data belongs. While a candidate is waiting, updates keep arriving (up to `FL_MAX_PENDING`)
   but no new round runs. Rejecting the candidate lets the waiting updates form the next round. Approving it
   discards them, because they were computed against the now-old model.

Measured in `test/federated.test.ts` (synthetic ground truth):

| Check | Result |
|---|---|
| 4 attackers in a round of 50 (8%), each sending the largest update the server accepts | intercept moves 0.06 with the trimmed mean, against 0.31 with a plain mean |
| 8 approved rounds of 200 devices | held-out log-loss 0.598 → 0.548 (true model 0.532): about 75% of the gap closed |

**Limits to be upfront about:**
- **Learning is slow and levels off.** Clipping and noise bias each update towards zero. In the test, the
  under-weighted mood signal moved from 0.80 to about 1.0 against a true 1.6. Fixes include larger rounds,
  adaptive clipping, or more examples per update. Tuning these is real R&D.
- **The privacy guarantee is local and modest.** Noise ×1 costs ε ≈ 11.7 per update at δ = 10⁻⁶, from the
  Rényi DP accountant each phone runs (see "Privacy budget ledger" below). That counts the update as if the
  server saw it on its own; secure aggregation (below) means it only ever sees sums, but using that to lower the
  per-device noise is a separate decision (see "What it does not change").
- Fake updates are limited, not prevented: the same device-attestation gap as for triggers applies.
- A compromised server could still release harmful weights inside the allowed bounds. Signing models (for
  example with an offline key the app pins) would close that gap.

## Secure aggregation (`FL_MODE=secure`)

With `FL_MODE=secure` the server **never sees an individual phone's update, only the total for each round**. It
implements the protocol of Bonawitz et al. (CCS 2017), in its honest-but-curious version or, with
`SECAGG_AUTHORITY_KEY` set, its malicious-server version with signed messages (see "Signed rounds" below). The
shared code is in
`src/core/secagg/`, the server coordinator is `src/secagg.ts`, and the app side is `src/state/secaggClient.ts`.

How a round works (each phase waits up to `SECAGG_PHASE_SECONDS`, default 300):

1. **Join.** Phones that have an update for the current model version send two fresh X25519 public keys. The
   round closes when `FL_ROUND_SIZE` phones have joined (at most 255), or at the deadline. Fewer than
   `SECAGG_MIN_CLIENTS` (default 20, never below 10) cancels it.
2. **Share keys.** Each phone splits its masking secret, and a fresh self-mask seed, into Shamir shares (more
   than half are needed to rebuild either). It sends each other phone one share pair, encrypted with
   ChaCha20-Poly1305 under a key only those two phones can derive. The server relays them but can't read them.
3. **Masked update.** Each phone adds masks to its (already noised) update. One mask is agreed with each other
   phone and cancels in the sum; one is its own self mask. What the server receives looks uniformly random.
4. **Unmask.** For each phone that sent an update, the others reveal a share of its self mask. For each phone
   that dropped out after step 2, they reveal a share of its masking secret, so its pairwise masks can be removed.
   A phone **never reveals both for the same peer**, and refuses if asked to unmask for a different set of
   survivors. The server then has the exact sum of the survivors' updates, divides it by their count, and applies
   it with the same step-size and weight checks as plain mode, producing a candidate for admin review.

Rounds tolerate phones dropping out at any point, as long as more than half of those that joined stay to the
end. Phones must be online during the round: the app takes part while it's open, polling every 15 seconds, and
keeps its round secrets encrypted at rest under a key in the device keychain (`expo-secure-store`). After a
round, the server deletes every key, share and masked input it held and keeps only the counts shown on the
dashboard. Each update appears in at most one completed sum; if a round is cancelled the phone retries the same
update in a later round (up to 3 times), which is safe because a cancelled round reveals nothing.

Measured in `test/secagg.test.ts` and `src/core/__tests__/secagg.test.ts`:

| Check | Result |
|---|---|
| 12 phones; 10 with one dropping out after sharing keys and two after sending updates | candidate equals the mean of the survivors' updates exactly (to 4 d.p.) |
| Too few phones join, or more than half vanish mid-round | round cancelled, nothing revealed, new round opens |
| Tampered or misaddressed share; unsafe roster (low threshold, duplicate keys); unmask request for a different survivor set | refused by the phone |
| One phone adds a huge value to its masked update | sum is outside what honest phones can produce, so the candidate is auto-rejected |
| One phone in 12 shifts its update by the maximum the clamp allows | intercept moves ≈ 0.3 (trimmed mean in plain mode: ≈ 0.06 with four such attackers in 50) |
| The real web app as one of 10 phones against a running server | completes all four phases; candidate built from all 10 |

**The trade-off, which is a governance decision:** the trimmed-mean defence against fake updates needs to see
individual updates, which secure aggregation hides. In secure mode a phone that ignores the protocol's ±8
clamp can push the candidate by up to the step limit (`FL_MAX_STEP_NORM`) per round. Gross tampering is
caught, admin review still applies, and the dashboard warns when a candidate was built this way, but this is
weaker than plain mode. Closing the gap needs per-update range proofs or a secure robust aggregation protocol
(R&D, not engineering). That's why secure mode is opt-in and `plain` is the default.

**Threat model and limits:**
- **Without signing, the server is trusted to run the protocol honestly.** Two attacks by a server that lies are
  demonstrated in `src/core/__tests__/secagg.test.ts`, and both recover one phone's exact update:
  - *key substitution*: show a phone a roster in which every peer's keys are the server's own, then decrypt
    all of its shares. No colluding phones needed.
  - *two stories*: with 2 colluding phones out of 9, tell some phones the target dropped out and others that it
    survived, collecting both kinds of share.
  Signed rounds (below) stop both.
- **Sybils.** Without signing, the ingest key ships in the app, so an attacker could join a round with many fake
  phones. If fake phones are more than half of a round, together with the server they could rebuild a real
  phone's secrets. Signed rounds limit each enrolled student to one seat per round.
- **What it does not change.** Each update still carries the same local noise (×1), so the per-update ε shown is
  unchanged and conservative. Secure aggregation would justify **less** noise per phone (distributed DP, where
  the noise in the sum, not each update, gives the guarantee). That changes the privacy budget, so it's a
  decision for the ethics/DPIA process, not a code default.
- **Prototype cryptography.** The primitives come from the audited `@noble` libraries, but this protocol code
  has not been independently reviewed. Get a security review before using it with real student data.
- **No protection against a server that just refuses to finish.** A malicious server can always cancel rounds
  (denial of service). Signing protects privacy, not availability.
- Cost per phone in a round of 100 (measured): about 20 KB up and 36 KB down, and about 0.25 s of crypto on a
  laptop. Expect a few seconds on a phone (not yet measured on a device). It runs on the JavaScript thread, so it
  may cause a brief stutter; moving it off the UI thread is a to-do. A round is limited to 255 phones (the size
  of the Shamir field).

## Signed rounds (malicious-server model)

Set `SECAGG_AUTHORITY_KEY` on the aggregation server and `EXPO_PUBLIC_SECAGG_AUTHORITY_KEY` in the app build to
run the malicious-server version of the protocol. Phones then stop trusting the aggregation server about who
else is in the round:

1. **Device certificates.** Each phone makes a long-term Ed25519 signing key (kept in the keychain) and has it
   certified once per term by the **enrolment authority** (`npm run enrol`, below). The app pins the authority's
   public key at build time. The certificate is only ever shown to the authority, never in a round.
2. **Anonymous round credentials.** Ahead of time, the phone uses its certificate to collect one credential per
   round slot from the authority, by blind signature (details below). In a round it shows only that credential:
   a fresh, single-use key that the authority signed without seeing.
3. **Signed adverts.** When joining a round, a phone signs its two round keys and the round ID with the
   credential's key. Every phone checks every roster entry: a valid credential for *this* round's slot under
   the authority's published key, a valid signature for *this* round, and no credential appearing twice. A fake
   or substituted participant fails these checks, and the phone leaves the round.
4. **Consistency check.** A new phase between "masked update" and "unmask": each phone signs the survivor list
   U3 it was given, and signs only one per round. It reveals shares only for that same U3, and only after it
   holds valid signatures on that same list from at least `threshold` roster members.
5. **Higher threshold.** Signed rounds need more than **two-thirds** of the phones that joined to stay (instead
   of half). Two different survivor stories would each need that many signatures. Honest phones sign only one,
   so with fewer than a third of phones colluding, one of the stories must fail.

A phone built with the authority key **never accepts a downgrade**: it won't join an unsigned round and never
sends a plain update, whatever the server says.

**Enrolment authority** (`src/enrolment.ts`). This is a separate service with its own key and database, and the
separation is the point. If the aggregation server could issue certificates, it could invent participants and
the signatures would prove nothing. Each service refuses to start with the other's configuration. Students get
their certificate by signing in with their university email (next section). One-time codes still work for
trials without email:

```bash
npm run authority:keygen -- ./authority/authority.key   # prints the public key
```

```bash
ENROL_DB_PATH=./data/enrolment.db npm run enrol:codes -- 30   # one code per consenting student
```

```bash
AUTHORITY_SECRET_KEY=$(cat ./authority/authority.key) npm run enrol   # POST /v1/enrol {code, devicePk} → {cert}
```

Codes are about 59 bits, stored only as hashes, usable once, and rate-limited (10 attempts a minute per
address). The authority stores **which codes were used, not which device key it certified**. Certificates last
`CERT_VALID_DAYS` (default 120, about a term).

### Student sign-in (only students can use the app)

The app opens on a sign-in screen. A student types their university email, the enrolment authority emails a
6-digit code, and entering it gets the phone its device certificate. Until then the app shows nothing else, and
it asks again when the certificate expires (`CERT_VALID_DAYS`). Signing out deletes everything on the phone.

Turn it on for the enrolment service:

| Variable | Meaning |
|---|---|
| `STUDENT_EMAIL_DOMAINS` | Comma-separated domains that count as students, e.g. `student.uni.ac.uk`. Subdomains are accepted too. Use the domain only students have, not the staff one. |
| `RESEND_API_KEY`, `MAIL_FROM` | Sends codes through [Resend](https://resend.com). `MAIL_FROM` must be on a domain you verified there, e.g. `DEQUAD <login@dequad.uni.ac.uk>`. |
| `MAIL_PROVIDER` | `resend` (default when a key is set) or `log`, which prints codes to the console for local testing. `log` is refused when `NODE_ENV=production`. |
| `MAX_DEVICES_PER_STUDENT` | Phones one email can sign in, default 3. |
| `LOGIN_RATE_LIMIT_PER_MINUTE` | Sign-in requests a minute per address, default 60. |
| `LOGIN_DEMO_ACCOUNT` | Optional `email:123456` login that needs no email, for App Store review. Remove it after review. |

```bash
AUTHORITY_SECRET_KEY=$(cat ./authority/authority.key) STUDENT_EMAIL_DOMAINS=student.uni.ac.uk \
  RESEND_API_KEY=re_... MAIL_FROM="DEQUAD <login@dequad.uni.ac.uk>" NODE_ENV=production npm run enrol
```

The app build needs `EXPO_PUBLIC_ENROL_ENDPOINT` (this service's URL) and `EXPO_PUBLIC_SECAGG_AUTHORITY_KEY`
(its public key). A development build without them skips sign-in so you can try the app in Expo Go; a release
build without them can't be signed in to.

Endpoints: `GET /v1/login` (`{enabled, domains}`), `POST /v1/login/start {email}` and
`POST /v1/login/verify {email, code, devicePk}` → `{cert}`.

What it keeps, and limits:
- **No email addresses are stored.** The authority keeps a keyed hash (HMAC with its secret) of each email, for
  rate limits and the device count, and a keyed hash of each code. The certificate doesn't contain the email,
  and the aggregation server never sees either. The email proves "is a student"; it isn't linked to what a
  phone later shares. Resend does see the address and the code in transit.
- Codes last 10 minutes, work once, and allow 5 tries. A student can ask for 5 codes an hour.
- Wrong domain → "use your university email"; too many phones → refused until older certificates expire.
- On web, the signing key is kept in memory, so a page reload signs you out. Phones keep it in the Keychain
  (iOS) or Keystore (Android).

Measured in the real web app against the service: a Gmail address is refused, a wrong code is refused, the
emailed code signs in and onboarding appears; signing out returns to the sign-in screen.

### Anonymous credentials (unlinkable participation)

With certificates alone, the aggregation server would see the same device key in every round a phone joins.
Instead, rounds use one-time credentials made with **blind BLS signatures** on BLS12-381
(`src/core/secagg/tokens.ts`, `@noble/curves`):

- **Slots.** Rounds are numbered by day (UTC) and slot: at most `TOKEN_SLOTS` (6) signed rounds a day. The
  authority has a separate BLS key for every (day, slot), derived from its secret, and signs each public key
  with its pinned Ed25519 key so phones can check it.
- **Issuing** (`POST /v1/tokens` on the authority). For each upcoming slot, the phone makes a throwaway Ed25519
  key, hashes (day, slot, key) to a curve point, multiplies it by a random secret, and sends only the result,
  signed with its certified device key. The authority signs each blinded point with that slot's key, at most
  once per device per slot. The phone removes the blinding, checks the result against the published slot key,
  and stores it in an encrypted wallet. It asks for a week ahead (`TOKEN_DAYS_AHEAD`) and tops up when fewer
  than 3 days are covered, while the app is open rather than right before a round.
- **Using.** For a round in slot *s* on day *d*, the phone takes the matching credential out of its wallet
  before sending anything (so it is never shown twice) and uses it as above. The server learns "some enrolled
  student holds slot *s*", and nothing that repeats between rounds.
- **One seat per student per round.** The authority signs each slot at most once per device, and a credential
  for one slot doesn't verify under another slot's key. So a student can't bring two credentials into one
  round, and a repeated credential is refused.
- **What each party keeps.** The authority stores only a hash of the device key with the (day, slot) pairs it
  has served, and forgets them when the day passes. It never stores the blinded points or what it sent back. The
  aggregation server never sees a certificate.

Rounds and slots, from the server's side: a round opened for slot *s* waits for enough devices rather than
failing (everyone who joined has spent their credential for *s*), until the day ends. A round that fails after
devices joined still uses up its slot. After 6 slots, no signed round opens until the next day.

Cost (measured on a laptop): blinding, signing and checking a credential is about 30 ms in total; a refill for
a week (48 credentials) is about 1.5 s of crypto on the phone, run in small steps so the UI stays responsive.
In a round, every phone checks all credentials at once (a random linear combination, two pairings), about
0.1 s for 50 phones. Expect several times slower on a phone.

Measured (core tests, `test/signed.test.ts`, and a browser run):

| Check | Result |
|---|---|
| Key-substitution attack | succeeds without signing; signed phones refuse the roster |
| Two-stories attack with 2 of 9 phones colluding | succeeds without signing; signed phones refuse to unmask |
| Credential from a made-up authority, credential for another slot, advert replayed from another round, same credential twice | refused by phones; turned away by the server at join time |
| Authority asked twice for the same slot by one device (even from a fresh install) | issues nothing the second time |
| Values the server receives from 5 phones in two consecutive rounds | none repeat |
| Authority's database after issuing | contains no device key, blinded point, signature or credential |
| A credential signed under a different key from the published one (tagging) | the phone rejects it |
| A phone signs two different survivor lists | refused |
| 12 enrolled phones with credentials from the authority, one dropping out mid-round | exact sum of the 11 survivors; each phone spent exactly one credential |
| Phone built for signed rounds, server running unsigned rounds | phone waits and sends nothing |
| Real web app: enrol with a code (a wrong code is refused), collect anonymous credentials, then one of 10 phones in a signed round | 48 credentials (8 days × 6 slots); all five phases complete; candidate built from all 10. The authority's table holds only device hashes and (day, slot) pairs |

**What signing costs, and what it still trusts:**
- **The enrolment authority must stay separate.** If it colludes with the aggregation server, or is breached,
  it can mint fake phones and the protection is gone. Run it on different infrastructure under different
  administrators, for example inside the university's identity team rather than the analytics team.
- **More than two-thirds of phones must finish a round** (versus half), so rounds tolerate fewer dropouts, and
  the guarantee assumes fewer than a third of the enrolled phones in a round collude with the server.
- **Unlinkability has limits.** Credentials stop the aggregation server linking rounds by what phones *send*,
  and the authority never learns which rounds a phone joined. They don't hide the network: a server that logs
  IP addresses, or timing, could still link rounds. The OHTTP relay (next section) closes the address part.
  Also:
  - *Authority and server colluding.* Blinding means even together they can't match a credential to the
    request it came from. But the authority could hand one student a slot key nobody else has (key tagging).
    Phones only take part with others who hold the same published key, so the server would then have to fill
    that round entirely with fake phones, which the authority could also mint. A separate authority remains the
    key assumption, as above.
  - *Fewer phones per round.* An anonymity set is the phones in that slot. Small rounds give small sets.
  - *Slots are spent.* A phone that loses its wallet (reinstall, web reload) can't get the same slots again
    until the authority forgets them after that day, so it sits out for up to a week.
- **Poisoning is unchanged.** Signing makes phones accountable for *joining*, not for what they put inside their
  masked update, so the trade-off above still applies. It does help indirectly: one credential per student per
  slot means an attacker can no longer flood a round. Because credentials are anonymous, a phone that sent a bad
  update can't be traced or banned either.
- On web, the signing key and wallet are kept in memory only, so a page reload means enrolling again (with a
  new code).

## Network-level unlinkability (Oblivious HTTP)

Anonymous credentials stop the server linking a phone's rounds by *content*. A phone's network address would
still link them. With Oblivious HTTP ([RFC 9458](https://www.rfc-editor.org/rfc/rfc9458)), every request the app
makes to this server (triggers, model download, every secure-aggregation message) is:

1. encoded as a Binary HTTP message (RFC 9292) and padded with zeros to a coarse size (1 KiB, then powers of two);
2. encrypted with HPKE (RFC 9180: X25519, HKDF-SHA256, ChaCha20-Poly1305 or AES-128-GCM) to this server's gateway
   key;
3. sent to a **relay** run by someone else, which forwards it to the gateway (`POST /ohttp`) and sends back the
   encrypted reply.

The relay sees the phone's address but only ciphertext. The gateway sees the request but only the relay's address.
Unless the two operators collude, nobody can tie a request to an address, or tell that two requests came from the
same address.

```bash
npm run ohttp:keygen -- ./secrets/ohttp.key        # prints the key config to pin in the app
```

```bash
OHTTP_KEY=$(cat ./secrets/ohttp.key) npm start     # gateway: POST /ohttp, GET /ohttp-keys
```

```bash
RELAY_GATEWAY_URL=https://dequad.example.ac.uk/ohttp npm run relay   # on the relay operator's infrastructure
```

Build the app with `EXPO_PUBLIC_OHTTP_RELAY=https://relay.example.org` and `EXPO_PUBLIC_OHTTP_KEYS=<key config>`.

Design choices:
- **No downgrade.** An app built with a relay never contacts the server directly. If the relay is down,
  requests fail and are retried later.
- **Pinned key.** A gateway that gave each phone its own key could tell phones apart by key. The app pins the
  key config at build time. Without a pinned key, it fetches the config from the relay, which caches one copy and
  serves it to everyone. If the gateway rotates its key, it answers with the standard "key unknown" problem and an
  unpinned app refetches once.
- **The gateway is not an open proxy.** It runs decrypted requests against this server's own `/v1/` API only, and
  passes on only `authorization`, `content-type`, `accept` and `x-round-token`, so a request can't smuggle in an
  `X-Forwarded-For`.
- **Abuse limits move to the relay.** The relay rate-limits per client address (in memory, salted hashes, no
  logs). The gateway can't, so each request that comes through OHTTP is rate-limited on its own, plus a large
  per-address budget on `POST /ohttp` itself. Secure-aggregation messages are still limited per round token.
- **Timing jitter.** Otherwise someone watching both sides of the relay could match requests by time. The relay
  holds each request for a random time before forwarding it, and each reply for another before returning it. The
  delays are exponentially distributed (memoryless, as in Poisson mix networks), mean `RELAY_JITTER_MEAN_MS`
  (default 1 s) each way, capped at `RELAY_JITTER_MAX_MS` (default 5 s). Requests that arrive close together leave
  in an unpredictable order. Random draws come from the OS CSPRNG, not `Math.random`. At most `RELAY_MAX_PENDING`
  (default 1000) requests are held at once; more get `503`, so held requests can't exhaust memory.
- **The relay forwards only the media type.** No cookies, user agent or forwarding headers reach the gateway.
  It passes back only encrypted replies and the gateway's key-problem reports.
- **Separation is enforced at start-up.** The relay refuses to start with the server's or the authority's
  settings, and vice versa.

Measured (`test/ohttp.test.ts`):

| Check | Result |
|---|---|
| Our client with an independent implementation's gateway (`@hpke/ohttp`), AES-128-GCM and ChaCha20-Poly1305 | works both ways; the gateway sees exactly the request sent |
| That implementation's client through our relay and gateway, both ciphers | works |
| 10 phones run a whole secure round through the relay | completes; the relay saw no ingest key, path, key or round ID, only the `content-type` header, and at most 3 distinct request sizes |
| Gateway rotated its key | the phone refetches the config through the relay and retries once |
| Encapsulated request for the dashboard or `/ohttp-keys`, or with a spoofed `X-Forwarded-For` | refused (403), or the header is dropped |
| Gateway unreachable | the relay keeps serving its cached key config, and answers 502 to requests |
| Jitter: 20,000 sampled delays (mean 1 s, cap 5 s) | mean within 4% of the expected 993 ms; none over the cap |
| Jitter: one request | held before forwarding and again before replying |
| Jitter: two requests arriving together | can reach the gateway in the opposite order |
| Jitter: more requests held than allowed | `503` for the extra one; the held ones complete |
| Browser run with default jitter, signed round of 10 phones | completes |

What it doesn't do:
- **Timing jitter helps only as much as traffic allows.** A delay hides a request among the others that pass
  through the relay in the same few seconds. With little traffic, an observer of both sides can still match
  requests. More students (or a relay shared with other services) gives more cover. Jitter also doesn't hide
  *when* a phone is active: a phone that polls every 15 s during a round still shows that pattern at the relay.
  It adds about 2 s per request on average (up to 10 s), which rounds' 5-minute phases absorb easily, but which
  makes the app slower to report progress.
- **Collusion.** If the relay operator and the university share logs, addresses can be linked to requests again.
  The relay is only worth running if someone independent runs it: for example a students' union, or a commercial
  OHTTP relay service.
- **The enrolment authority still sees addresses.** It knows who you are anyway (that's its job). Credentials are
  blind, so its address logs can't be matched to rounds.
- **Within one round, requests are linkable** by the round token. They have to be: the server needs to know which
  messages belong to which participant.
- **Cost.** Padding and encryption add about 1 KiB per small request, and one X25519 operation per request.

## Accountability features

Three features turn "trust us" into things a student, a regulator or an outside auditor can check. Each one is
built from published standards and research, put together in a way we have not seen in student-support tools.

### Privacy budget ledger (on the phone)

`src/core/ledger.ts`. Each phone keeps its own ledger of every payload it lets out, and works out its **total**
privacy loss over a rolling 28 days with a Rényi differential privacy (RDP) accountant (Mironov 2017; conversion
to (ε, δ) by Canonne, Kamath & Steinke 2020, δ = 10⁻⁶):

| Payload | Mechanism | ε on its own |
|---|---|---|
| Weekly trigger (ε = 3 randomised response) | pure ε-LDP | 3 |
| Model update, noise ×1 (Δ = 2·clip) | Gaussian | 11.7 |
| Model update, noise ×2 | Gaussian | 5.2 |
| Fairness-audit contribution (Δ/σ = 1) | Gaussian | 5.2 |

RDP composes far more tightly than adding ε values up: four noise-×1 updates cost about 28, not 47. Before
anything is queued, the app checks that it fits the budget (default ε = 30 per 28 days; a build can set
`EXPO_PUBLIC_PRIVACY_BUDGET` lower, never higher). Triggers are checked first, then the update. Anything that
doesn't fit is held back, and the Privacy screen says so. The screen shows ε used against the budget, and what
each recent payload cost.

The accounting is deliberately pessimistic. It treats the server as seeing every payload on its own, takes no
credit for secure aggregation or the crowd, and charges at queue time, even if an item is later discarded
unsent. With the default settings a phone that shares both a weekly summary and a model update each week fits four
summaries and two updates in any 28 days (ε ≈ 30), so it holds back about every other update. That is the honest
cost of noise ×1. Raising the noise multiplier is the lever: at ×2 every update fits.

`GET /v1/model/status` reports `privacy.epsilonPerUpdate` and `privacy.epsilonPerAudit` from the same code, so
staff and students see the same number.

### Federated fairness audit (before a candidate is released)

`src/core/audit.ts`. The server never sees student data, so it can't test a new model for bias itself. Instead,
while a candidate waits for review, the coordinator runs **audit rounds** (`purpose: 'audit'` in
`GET /v1/secagg/round`), up to `AUDIT_ROUNDS` (default 3; secure mode only):

1. `GET /v1/model` includes `audit: { version, weights }`, the candidate. Each consenting phone scores both the
   candidate and the current model on its own most recent 8 labelled weeks. For each student group it belongs to
   (all students, commuters, part-time or carers, neurodivergent, first in family), it counts weeks where the
   student was fine and weeks where they were struggling, and how many of each the model flagged. That makes a
   40-number vector of counts ÷ 8.
2. The phone checks the round's noise level `sigma` is at least what its privacy ledger charged for
   (Δ/σ ≤ 1, Δ = 4√5 covers any change to its data *and* its group memberships). Once it knows the round's size
   n and threshold t, it adds Gaussian noise with σ/√H, where H = t − ⌈n/3⌉ + 1 is the number of phones
   guaranteed to be both honest and in the final sum. The noise from the honest phones alone then gives the
   released sum the full σ (**distributed differential privacy**), so no single phone carries all the noise.
3. The vectors are combined with secure aggregation (signed, anonymous and over OHTTP, exactly like training
   rounds). The server adds each round's sum to the candidate's report (`fairness_reports`) and tracks the noise
   variance it has accumulated.
4. Staff see per-group "flagged but fine" (false-positive) and "struggling and caught" (true-positive) rates for
   the current model and the candidate. Each rate has a 95% range that includes both sampling error and the DP
   noise. A group is marked `over_flagged` or `under_served` only if the candidate is outside the
   four-fifths-style ratio limits against all students **and** the difference is statistically significant.
   Groups with too little data say so.
5. Promoting a candidate that failed returns 409 unless the admin adds `?acknowledge=fairness`. The dashboard
   asks for a second confirmation.

Each phone contributes at most once per candidate. Training rounds pause while audits run. The noise is real:
with 12 phones per round, counts carry about ±100–125 weeks of noise. So audits need rounds of a few hundred phones,
or several rounds, before the ranges are narrow enough to show differences. The report says how wide they are.

| Variable | Default | Meaning |
|---|---|---|
| `AUDIT_ROUNDS` | `3` | Audit rounds per candidate (0 = off) |
| `AUDIT_NOISE_RATIO` | `1` | Δ/σ for audits (≤ 1; lower = more noise, cheaper for phones' budgets) |

### Transparency log (so nobody gets a one-off model or key)

`src/core/transparency/`, `src/translog.ts`, `src/witness.ts`. A server can undermine all of the above without
breaking any signature, simply by showing **different things to different phones**. For example, it could send
one student a model tuned to single them out, or give one phone a round key no one else has, so that phone's
"anonymous" credentials identify it. This is the same split-view problem that Certificate Transparency solved
for TLS certificates, and the log uses the same design (RFC 9162):

- With `LOG_KEY` set, the server appends to an append-only Merkle log every released model and every candidate
  sent out for audit (version and weights hash), every signed round's slot key (when the first phone joins), and
  its OHTTP gateway key. After every append it signs a checkpoint (size, root, time).
- **Witnesses**, run by someone other than the university (the students' union, the relay operator, an external
  auditor), poll `GET /v1/log/checkpoint`. A witness checks the log's signature and a consistency proof
  (`GET /v1/log/consistency`) that the new tree extends the last one it cosigned, then posts a cosignature
  (`POST /v1/log/cosign`). If it ever sees a fork or a rollback, it raises an alarm and stops cosigning.
- **Phones** built with `EXPO_PUBLIC_LOG_KEY` and `EXPO_PUBLIC_LOG_WITNESSES` only use a model, audit a
  candidate, use a fetched OHTTP key, or join a signed round when they have an inclusion proof that the item is
  in a checkpoint cosigned by enough of those witnesses (`EXPO_PUBLIC_LOG_WITNESS_THRESHOLD`, default all).
  Proofs come with the data: `log` and `auditLog` in `GET /v1/model`, `epochKeyLog` in the round roster, and
  `GET /v1/log/ohttp-key`. A phone never asks for a proof about something in particular, so asking reveals
  nothing. Each phone remembers the largest checkpoint it accepted. If it is shown the same size with a
  different root, it keeps that as evidence, stops trusting new items, and says so on the Privacy screen.
- **Anyone** can download the log (`GET /v1/log/entries`) and check that each round slot has one key and each
  model version one set of weights (`auditEntries`). The staff dashboard runs the same check.

So targeting a student now needs a log entry every auditor can see, or a witness that lies, instead of nothing.
Phones wait for a round's slot key to be cosigned before they share keys, so witnesses must poll faster than
`SECAGG_PHASE_SECONDS`.

```bash
npm run log:keygen -- ./secrets/log.key           # LOG_KEY; prints EXPO_PUBLIC_LOG_KEY
npm run log:keygen -- ./secrets/witness.key       # on the witness's own machine
WITNESS_KEY=$(cat ./secrets/witness.key) WITNESS_LOG_URL=https://dequad.example.ac.uk \
  WITNESS_LOG_PK=<log public key> npm run witness
```

| Variable | Where | Meaning |
|---|---|---|
| `LOG_KEY` | server | Log signing key (Ed25519 secret, hex). Unset = no log |
| `LOG_WITNESS_KEYS` | server | Witness public keys whose cosignatures count |
| `WITNESS_KEY`, `WITNESS_LOG_URL`, `WITNESS_LOG_PK` | witness | The witness's key, the log to watch, its pinned key |
| `WITNESS_STATE_PATH`, `WITNESS_INTERVAL_SECONDS` | witness | Default `./data/witness.json`, 30 s |

Limits: the log proves *what* phones were shown, not that it was good, so staff review and the fairness audit
still matter. A witness that colludes with the server can cosign a split view. Use several independent witnesses
and a threshold above one. The log server can refuse to log something, but then phones refuse it too.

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
- **The privacy budget sets how useful the numbers are.** ε = 3 is split evenly across risk band, factor and
  intervention, so the risk band, the field staff care about most, gets only ε = 1. Options are to give the risk
  band a larger share (for example 2 / 0.5 / 0.5), drop the intervention field, or use a shuffler. This is a
  privacy-versus-usefulness decision for the project's ethics and DPIA process, not a code default to change
  quietly.
- The dashboard has no per-user staff accounts or audit log yet; staff keys are shared secrets. Put it behind the
  university's SSO before a trial.
