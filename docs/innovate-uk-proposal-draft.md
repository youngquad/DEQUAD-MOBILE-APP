# Innovate UK Application – Working Draft

**Project:** [Project name] – privacy-preserving early-warning and intervention engine for UK higher-education student retention
**Status:** Working draft v0.1 – figures in `[brackets]` must be sourced or confirmed before submission.

> Before writing the final answers, check the specific competition brief on the Innovation Funding Service. Question numbers, word limits (often around 400 words per question) and scope change between competitions. This draft follows the four assessment areas below, plus the risk and project-management material most briefs also ask for.

---

## 0. One-paragraph pitch

UK universities already collect engagement data such as VLE logins, library swipes and attendance. These are **lagging indicators**. By the time a student stops attending, the decision to leave is often already made. Existing dashboards are reactive and produce many false positives. They also centralise sensitive behavioural data, which students increasingly distrust. [Project name] develops four new capabilities:

1. **Privacy-preserving edge and federated AI.** Behavioural signals are processed on the student's own device. Only anonymised, minimal "nudge triggers" reach support teams.
2. **Micro-behavioural early signals.** The system detects early friction, not just missed lectures. Examples include submission-timing drift, drop-offs in peer collaboration and fragmented help-seeking.
3. **A closed-loop "Next Best Action" engine.** Reinforcement learning (contextual bandits) learns which low-friction intervention actually re-engages each student persona.
4. **Built-in bias auditing.** Automated fairness constraints stop the system from over-flagging neurodivergent, commuter or widening-participation students.

---

## 1. Need & Challenge

**What assessors look for:** a clear market failure or an urgent sector problem.

**Core argument**

- **Financial pressure.** Many UK HEIs are reporting deficits and restructuring [cite OfS financial sustainability report, latest year]. Each student who withdraws early means lost tuition fee income for the remaining years of the course. The current fee cap is [£9,535 for 2025/26 – confirm current figure]. A student who leaves at the end of year 1 of a 3-year course represents about [£19k] in lost fee income, before accommodation and other income.
- **Regulatory pressure.** Under OfS condition B3, providers must meet minimum thresholds for continuation and completion. [Confirm the current threshold, e.g. 80% continuation for full-time first-degree students.] Missing these risks regulatory intervention and damage to reputation.
- **Equity gap.** Non-continuation is consistently higher for students from widening-participation backgrounds, mature students, commuter students and some ethnic groups [cite OfS access and participation data dashboard]. Access and Participation Plans commit providers to closing these gaps.
- **Why the market fails today**
  - Current tools rely on lagging indicators. By the time attendance drops, the window to intervene is small.
  - Centralised monitoring creates GDPR (UK GDPR Art. 5, 6, 9, 22) and student-trust barriers. Students' unions and data-protection officers often block or limit roll-out.
  - Alerts go to stretched personal tutors without telling them *what to do*. As a result, alerts get ignored ("alert fatigue").
  - Models trained on "typical" engagement patterns systematically over-flag students whose patterns differ for legitimate reasons. This creates an EDI risk that institutions cannot audit themselves.
- **Why no single university will solve this alone.** The R&D needed (federated learning, fairness-constrained RL, multi-source signal fusion) is beyond in-house IT teams. Commercial incentives so far have favoured dashboards over validated interventions. This is the market failure that public co-funding addresses.

**Evidence to gather before submission:** HESA non-continuation tables, OfS B3 dashboard, letters of support from 1–2 universities quantifying their own attrition cost, and a students' union statement on monitoring concerns.

---

## 2. Approach & Innovation

**What assessors look for:** technical uncertainty, and why existing tools fail.

### 2.1 Current state vs. proposed system

| Dimension | Legacy learner-analytics dashboards | [Project name] |
|---|---|---|
| Signals | VLE logins, attendance, library swipes (lagging) | Micro-behavioural shifts: submission-timing drift, collaboration drop-off, help-seeking fragmentation (leading) |
| Data architecture | Centralised data warehouse of raw behaviour | On-device / federated processing; only minimal anonymised triggers leave the device |
| Output | Red/amber/green risk score | Ranked, personalised "Next Best Action" |
| Learning | Static model, rarely retrained | Closed loop: intervention outcomes feed back into a contextual-bandit policy |
| Fairness | Ad hoc or none | Automated subgroup audits and fairness constraints at training and decision time |
| Student role | Monitored subject | Opt-in participant with a transparent on-device view of their own signals |
| Privacy accounting | A one-off claim in a privacy notice | A live, per-student privacy budget: the phone tracks its own cumulative ε (Rényi DP accountant) and stops sharing at the cap |
| Model governance | Vendor releases models; institution trusts them | Every model and key in a public, witness-cosigned transparency log (Certificate Transparency design); phones refuse anything not logged |
| Fairness evidence | Audit on a central copy of student data | Federated fairness audit: phones test each candidate model on their own data; only noised, securely aggregated group counts reach staff before release |

### 2.2 Work packages and technical uncertainties

**WP1 – Edge and federated signal pipeline**
- Build on-device feature extraction inside the mobile app (this repository) and an LMS plugin.
- Use federated learning with secure aggregation and differential privacy so the shared model improves without raw data leaving the device.
- *Uncertainty:* can a federated model trained under a meaningful privacy budget (ε) match the predictive performance (AUC / recall at a fixed precision) of a centralised baseline, given sparse, non-IID student data and intermittent device connectivity?

**WP2 – Micro-behavioural early-signal models**
- Engineer features such as change-point detection on submission timing relative to deadlines, decay in peer-interaction graphs, and help-seeking sequences across disconnected services (library, wellbeing, careers, academic skills).
- Opt-in sentiment indicators only (e.g. short check-in responses). No covert content monitoring.
- *Uncertainty:* do these signals give meaningfully *earlier* warning (target: [≥4 weeks] earlier than attendance-based flags) without increasing false positives?

**WP3 – Closed-loop Next Best Action engine**
- Build a library of low-friction interventions: peer-mentor matching, study-skills nudges, signposting to a specific service, and tutor outreach scripts.
- Use a contextual bandit with conservative, safety-constrained exploration. Interventions are always supportive and never punitive. A human stays in the loop for anything beyond an automated prompt.
- *Uncertainty:* can a policy learn effectively from small, delayed and noisy re-engagement rewards within one academic term, while staying ethically acceptable to an ethics committee?

**WP4 – Bias auditing and fairness controls**
- Run continuous subgroup metrics (false-positive rate parity, equal opportunity) across protected and widening-participation characteristics, using privacy-preserving aggregate audits.
- Calibrate per persona so that legitimately different engagement patterns (commuter, part-time, carers, neurodivergent students) are not treated as risk.
- *Uncertainty:* can fairness be audited when the sensitive attributes themselves are minimised or held only on-device?
- *Prototype already built:* a federated fairness audit. Before a candidate model is released, phones score it on their own labelled weeks. They add their share of distributed differential-privacy noise (sized so the honest phones alone protect everyone), and send per-group counts through secure aggregation. Staff see false- and true-positive rates per group with ranges that include the noise, and must explicitly acknowledge a failed audit to release a model. The open question for WP4 is how many phones and rounds are needed before the noise-aware ranges are narrow enough to detect a disparity that matters.

**WP6 – Verifiable trust: privacy budgets and transparency (cross-cutting)**
- **Per-student privacy budget.** Each phone runs a Rényi DP accountant over everything it shares and shows the student their cumulative privacy loss over 28 days, against a cap the institution can lower but never raise. This turns a policy promise into a mechanism.
- **Transparency log.** Models, audit candidates, anonymous-credential round keys and the network-privacy gateway key are appended to an append-only Merkle log (RFC 9162). Independent witnesses (for example the students' union) cosign each checkpoint after checking consistency, and phones accept only logged, witnessed items. A model or key aimed at one student would leave public evidence instead of none.
- *Uncertainty:* what budget gives useful learning and audits within a term (the prototype's noise ×1 setting fits about two model updates per student per 28 days), and can witnessing be run sustainably by student bodies? Both are inputs to sector standards: we will publish the accounting method, the log format and the audit protocol as an open specification, with the aim of contributing to Jisc / sector learning-analytics codes of practice.

**WP5 – Trial, evaluation and ethics**
- Run a staged trial with partner university/universities: shadow mode first, then a randomised or stepped-wedge intervention trial.
- Get ethics approval, complete a DPIA, and co-design with the students' union.

### 2.3 Freedom to operate and prior art
- Existing UK offers include institutional learner-analytics platforms and engagement-analytics vendors [list named competitors after a market scan]. State clearly that none combine on-device/federated processing, an intervention-learning loop and built-in fairness auditing, let alone per-student privacy accounting or a publicly verifiable model log.
- Run a patent and literature search on federated learning in education, plus the bandits-for-intervention literature (e.g. mobile-health "just-in-time adaptive interventions"). Cite it to show awareness *and* the remaining gap.

---

## 3. Impact & EDI

**What assessors look for:** economic return, scalability, and Equality, Diversity & Inclusion.

**Economic impact (build a simple model and show the working)**
- Per institution: `students in cohort × baseline withdrawal rate × relative reduction achieved × remaining-years fee income`.
  - Illustrative only: 20,000 students × [8%] withdrawal × [10%] relative reduction × [£19k] ≈ **[£3.0m] retained income per year**. Replace with partner data.
- UK market: [number] OfS-registered providers. Target [x] customers by year 3 at [£y] annual licence. Show revenue, jobs created and follow-on investment.
- Export: the privacy-first architecture is a selling point in GDPR-aligned markets (EU) and in markets with strong data-localisation rules. English-language HE markets (Australia, Canada, Ireland) have similar retention-funding pressures. [Size these with sources.]

**EDI impact**
- Main outcome measure: narrowing the continuation gap for widening-participation, commuter, mature and disabled/neurodivergent students, not just raising the average.
- Fairness audits are published to partner institutions each term.
- The privacy-first design reduces the "surveillance burden" that falls hardest on already-marginalised groups.
- Co-design panel: students from target groups are paid for their time.

**Wider impacts**
- Gives students' unions and DPOs a template for ethical, consent-based analytics.
- Reusable open fairness-audit toolkit (consider open-sourcing WP4 components to strengthen the public-good case).
- Possible spill-over to further education, apprenticeships and online learning.

---

## 4. Team & Collaboration

**What assessors look for:** credible delivery partners and a route to market.

| Role | Who | Why they're credible |
|---|---|---|
| Lead applicant (SME) | [Company] | Product, mobile/edge engineering, commercialisation |
| Academic / trial partner | [University] – Student Success / Retention team | Live trial bed, access to outcome data, ethics process |
| AI / data-science lead | [University dept. or KTP associate] | Federated learning, causal inference, fairness in ML |
| Advisory | Students' union rep, university DPO, EDI lead | Trust, compliance, co-design |

- **Knowledge Transfer Partnership (KTP)** is worth considering as a parallel or follow-on route. It embeds a graduate associate in the business with academic supervision, which strengthens the "team" score.
- **Route to market:** pilot at the partner university, publish an evaluation, then reach the sector through Jisc procurement frameworks and sector bodies [confirm which frameworks apply]. Pricing per enrolled student.
- **Gaps to close before submission:** named people with CVs and track records, letters of support that state in-kind contributions (data access, staff time), and the IP agreement between partners.

---

## 5. Risks (summary register – expand in the application)

| Risk | Likelihood / Impact | Mitigation |
|---|---|---|
| Federated model underperforms centralised baseline | Medium / High | Benchmark early in WP1; hybrid fallback using aggregate-only server features |
| Secure aggregation hides individual updates, which weakens defences against poisoned updates | Medium / Medium | Prototype keeps it as a switch with human approval of every model; WP1 evaluates secure robust aggregation and device attestation |
| The aggregation server is compromised or misused | Low / High | Signed secure aggregation: phones verify certificates from an enrolment authority run by a separate team (e.g. identity services), so the analytics server alone can't single out a student's update. One-time anonymous credentials (blind signatures) stop it linking a student's rounds; an Oblivious HTTP relay run by an independent party (e.g. the students' union) hides network addresses too |
| Low student opt-in | Medium / High | Co-design with SU; clear student-facing value (self-insight, support finder) |
| Ethics approval delays trial | Medium / Medium | Start ethics/DPIA in month 1; shadow-mode phase needs lower approval |
| Intervention causes harm or distress | Low / High | Only supportive interventions; human-in-the-loop; stop rules; wellbeing escalation pathway |
| Fairness audit flags bias | Medium / Medium | Treated as a designed-in finding; recalibrate per persona before go-live |
| Integration with university systems (VLE, SIS) | Medium / Medium | Standards-based connectors (e.g. LTI, Caliper/xAPI); partner IT sign-off |

---

## 6. Next steps checklist

- [ ] Choose the specific Innovate UK competition and copy its exact questions and word limits into this file.
- [ ] Secure a university partner and get a letter of support with numbers.
- [ ] Replace every `[bracketed]` figure with a sourced value.
- [ ] Complete the competitor scan and prior-art search (section 2.3).
- [ ] Draft the Gantt chart and costs by work package; check eligible-cost rules and grant intensity for your organisation size.
- [ ] Draft the DPIA outline and ethics plan (assessors reward early thinking here).
