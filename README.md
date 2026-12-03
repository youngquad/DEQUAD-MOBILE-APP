# DEQUAD – privacy-first student success companion

A working prototype of the mobile app described in [`docs/innovate-uk-proposal-draft.md`](docs/innovate-uk-proposal-draft.md).
Expo / React Native (SDK 58), TypeScript, Expo Router.

All behavioural analysis runs **on the student's phone**. The university only ever receives
randomised, anonymous weekly summaries, and only with the student's consent.

## Run it

```bash
npm install
npx expo start          # then press i (iOS simulator), a (Android) or scan the QR code with Expo Go
npm test                # engine unit tests + feasibility simulation
npm run simulate        # prints the fairness comparison table
npm run typecheck
```

Only students can use the app: it opens on a sign-in screen where they enter their university email and a
6-digit code (set up in [server/README.md](server/README.md#student-sign-in-only-students-can-use-the-app)).
A development build without `EXPO_PUBLIC_ENROL_ENDPOINT` and `EXPO_PUBLIC_SECAGG_AUTHORITY_KEY` skips sign-in,
so Expo Go works without a server.

New users see onboarding and consent first. On the **Today** tab, tap **Load demo data** to fill the app with
ten weeks of a student whose routine starts to drift.

## How the four differentiators map to code

| Proposal differentiator | Where | What it does |
|---|---|---|
| **Privacy-preserving edge AI** | `src/core/privacy.ts`, `src/core/federated.ts` | Weekly triggers go through k-ary randomised response (local differential privacy, ε split across fields). Null fields are randomised too, so "nothing to report" can't be told apart from a real report. The model learns through DP-FedAvg-style updates: clipped and Gaussian-noised gradients. Example counts are bucketed, and the server skips rounds with fewer than 20 clients. Optional secure aggregation (`src/core/secagg/`) means the server only sees each round's total, never one phone's update. With signed rounds (credentials from a separate enrolment authority, plus a consistency check), that holds even if the server lies. Each round uses a fresh anonymous credential (a blind BLS signature), so the server can't link a phone's rounds and the authority doesn't learn which rounds a phone joined. With an Oblivious HTTP relay run by a third party (`src/core/ohttp/`, RFC 9458), the server doesn't see phones' network addresses either. Each phone keeps a privacy budget ledger (`src/core/ledger.ts`, a Rényi DP accountant): it shows the student their total ε over 28 days and stops sharing at the cap. A public transparency log (`src/core/transparency/`, as in Certificate Transparency) with independent witnesses means phones only accept models and keys everyone else can see too. The secure RNG comes from `expo-crypto`. |
| **Micro-behavioural signals** | `src/core/features.ts`, `src/core/drift.ts` | Submission-timing lead, peer-collaboration volume, help-seeking fragmentation (distinct services), self-reported mood, and study time. Each is scored as *adverse drift from the student's own baseline* (EWMA with a variance correction), not against cohort norms. |
| **Closed-loop Next Best Action** | `src/core/bandit.ts` | A contextual Thompson-sampling bandit over five supportive interventions, learning from "did it help?" feedback. Safety gates: tutor contact needs both consent and an elevated band, and every intervention has a cool-down. |
| **Bias auditing** | `src/core/fairness.ts`, `src/core/audit.ts`, `src/core/__tests__/simulation.test.ts` | Per-group FPR/TPR parity, with ratio thresholds *and* a two-proportion significance test. Small groups are suppressed. Declared personas widen what counts as "normal" (`personaTolerance`). Before a new model is released, phones audit it on their own data. Only noised, securely aggregated per-group counts reach staff (federated fairness audit with distributed DP). |

The risk model (`src/core/risk.ts`) is a small logistic regression, so every flag can be explained to the student
on the **My patterns** tab.

### What leaves the device

Only the two types `NudgeTrigger` and `FederatedUpdate` in `src/core/types.ts`. Neither has a student ID, module
codes, timestamps finer than an ISO week, or raw activity values. The **Privacy** tab shows the exact JSON queued
to send. Triggers and model updates go to the [server](server/README.md) when `EXPO_PUBLIC_TRIGGER_ENDPOINT` and
`EXPO_PUBLIC_INGEST_KEY` are set at build time. Without them, nothing leaves the phone.

## Feasibility simulation results (synthetic data)

`npm run simulate`: 2,000 synthetic students. Personas have legitimately different routines, and about 20%
disengage mid-term. The run compares fixed cohort-wide thresholds (a "legacy dashboard") with this engine:

| | Legacy thresholds | This engine |
|---|---|---|
| Overall false-positive rate | ~23% | ~4% |
| Worst group FPR (part-time/carers) | ~70% | ~6% |
| Worst group FPR ÷ cohort FPR | 2–3× | ~1.2–1.9× |
| At-risk students caught | 100% | 100% |

**Read these honestly:**
- This is **synthetic data from our own generator**. It shows the method works as designed, not that it will
  perform this way on real students. Real data from a partner trial is required.
- The simulated disengagement is fairly abrupt, so both approaches catch everyone. The engine does **not** yet
  flag earlier than the legacy rule in this simulation (both take about 0.8 weeks from onset). Showing earlier
  detection needs subtler, more realistic drift patterns.
- **Known open issue:** a small residual over-flagging of part-time/carer and commuter students remains, and on
  some random seeds the audit reports it as significant. The test suite records this rather than hiding it. Closing
  this gap is the funded R&D in WP4 (for example, per-persona threshold calibration driven by the audit).

## Not built yet (prototype limits)

- The server (`server/`) has trigger ingestion, the staff dashboard and federated learning with approval by a
  person. In secure mode, each candidate gets a federated fairness audit before approval (`src/core/audit.ts`).
  The noise means it needs rounds of a few hundred phones to give narrow ranges, so the trial-data audit
  (`src/core/fairness.ts`) is still the main check for now.
- No VLE/LMS integration: signals are self-logged or demo data. A real deployment would read them on-device via
  LTI/xAPI with consent.
- No university SSO (students sign in with an emailed code instead), encrypted storage for the main local data (only secure-aggregation round secrets are
  encrypted today, with a key in `expo-secure-store`; consider SQLCipher), notifications, or accessibility audit.
- Secure aggregation has an honest-but-curious mode and a signed, malicious-server mode with a separate
  enrolment authority. Neither has had a security review (see `server/README.md`).
- On web, `Alert` dialogs with choices (for example "When was it due?") don't appear. These are native-first
  flows. Sign out and delete use the browser's confirm dialog instead.
- The model weights and population priors are hand-set placeholders until trained on trial data.

## Project layout

```
src/
  app/                 Expo Router screens (onboarding, tabs: Today, My patterns, Support, Privacy)
  core/                Pure TypeScript engine – no React, fully unit-tested
    __tests__/         Unit tests + feasibility simulation
  core/ohttp/          Oblivious HTTP (RFC 9458): HPKE, Binary HTTP, client transport
  core/transparency/   Merkle transparency log (RFC 9162 proofs), signed checkpoints, witness cosignatures
  core/ledger.ts       Privacy budget ledger (Rényi DP accountant)
  core/audit.ts        Federated fairness audit with distributed DP
  core/secagg/         Secure aggregation: Shamir, X25519/ChaCha20/Ed25519 (@noble), protocol, device certificates, anonymous credentials (blind BLS), wallet, phone session
  state/store.tsx      On-device state (AsyncStorage), weekly assessment, outbox
  state/secaggClient.ts  Encrypted round storage (expo-secure-store key) and networking for secure rounds
  ui/                  Components and student-facing copy
server/                Triggers, staff dashboard and federated learning (Hono + SQLite), see server/README.md
docs/                  Innovate UK proposal draft
```
