/**
 * Fills a database with SYNTHETIC triggers for demos and screenshots.
 * Each simulated student's report is privatised exactly as the app does it.
 *
 *   DB_PATH=./data/demo.db npx tsx scripts/seed-demo.ts
 *
 * Never point this at a production database.
 */
import { mulberry32, privatiseTrigger, type Rng } from '../../src/core/privacy';
import { addDays, isoWeek } from '../../src/core/time';
import type { InterventionId, NudgeTrigger, RiskBand, RiskFactor } from '../../src/core/types';
import { openStore } from '../src/db';
import { openModelStore } from '../src/modelStore';
import { aggregateRound, clientUpdate, type LabelledExample } from '../../src/core/federated';
import { gaussian } from '../../src/core/privacy';
import { MODEL_DIM, predict } from '../../src/core/risk';

const path = process.env.DB_PATH ?? './data/demo.db';
if (!/demo|test|tmp/i.test(path)) {
  console.error(`Refusing to seed ${path}: the path must contain "demo", "test" or "tmp".`);
  process.exit(1);
}

const rng = mulberry32(2026);
const WEEKS = 12;
const FACTOR_ACTION: Record<RiskFactor, InterventionId> = {
  deadlines: 'study_skills_prompt',
  peers: 'peer_mentor_match',
  support_access: 'service_signpost',
  wellbeing: 'self_reflection',
  study_time: 'study_skills_prompt',
};
const FACTORS: RiskFactor[] = ['deadlines', 'peers', 'support_access', 'wellbeing', 'study_time'];

interface CohortSpec {
  bucket: string;
  students: (w: number) => number;
  elevated: (w: number) => number;
  emerging: (w: number) => number;
  factorWeights: (w: number) => number[];
}

const pickWeighted = (weights: number[], r: Rng) => {
  const total = weights.reduce((a, b) => a + b, 0);
  let x = r() * total;
  for (let i = 0; i < weights.length; i++) if ((x -= weights[i]) < 0) return i;
  return weights.length - 1;
};

const cohorts: CohortSpec[] = [
  {
    // First-years: a deadline crunch builds in the second half of term.
    bucket: 'FT-UG-Y1',
    students: () => 420,
    elevated: (w) => (w < 6 ? 0.05 : 0.05 + (w - 5) * 0.018),
    emerging: (w) => (w < 6 ? 0.14 : 0.16 + (w - 5) * 0.012),
    factorWeights: (w) => (w < 6 ? [1, 1, 1, 1, 1] : [3.5, 1, 1, 1.5, 1.5]),
  },
  {
    bucket: 'FT-UG-Y2',
    students: () => 260,
    elevated: () => 0.06,
    emerging: () => 0.15,
    factorWeights: () => [1, 1.2, 1, 1.6, 1],
  },
  {
    // Small part-time cohort: some weeks fall below the reporting threshold.
    bucket: 'PT-UG',
    students: (w) => (w % 4 === 1 ? 35 : 70),
    elevated: () => 0.08,
    emerging: () => 0.2,
    factorWeights: () => [1.5, 0.6, 1, 1, 2],
  },
];

const store = openStore(path);
const now = new Date();
let total = 0;
for (const c of cohorts) {
  for (let w = 0; w < WEEKS; w++) {
    const week = isoWeek(addDays(now, -7 * (WEEKS - w)));
    const batch: NudgeTrigger[] = [];
    for (let i = 0; i < c.students(w); i++) {
      const r = rng();
      const band: RiskBand = r < c.elevated(w) ? 'elevated' : r < c.elevated(w) + c.emerging(w) ? 'emerging' : 'low';
      const factor = band === 'low' ? null : FACTORS[pickWeighted(c.factorWeights(w), rng)];
      const intervention = factor ? FACTOR_ACTION[factor] : null;
      batch.push(privatiseTrigger({ cohortBucket: c.bucket, isoWeek: week, riskBand: band, primaryFactor: factor, intervention }, 3, rng));
    }
    store.insertMany(batch);
    total += batch.length;
  }
}
store.close();
console.log(`Seeded ${total} synthetic triggers into ${path}`);

// ---- Federated learning demo: one released round, one candidate awaiting review, some pending updates.
const models = openModelStore(path);
const TRUE = [-2.6, 0.5, 0.4, 0.2, 1.6, 0.3, 0.8];
const examples = (n: number): LabelledExample[] =>
  Array.from({ length: n }, () => {
    const x = [1, ...Array.from({ length: MODEL_DIM - 2 }, () => Math.max(0, gaussian(rng) * 1.2)), Math.floor(rng() * 3)];
    return { x, y: (rng() < predict({ version: 0, weights: TRUE }, x) ? 1 : 0) as 0 | 1 };
  });
const round = (status: 'active' | 'candidate') => {
  const base = models.active();
  const deltas = Array.from({ length: 100 }, () => clientUpdate(base, examples(8), rng)!.delta);
  const r = aggregateRound(base, deltas);
  if (!r.ok) throw new Error(r.reason);
  const version = models.nextVersion();
  models.insertModel({ version, weights: r.model.weights, status: 'candidate', parentVersion: base.version, clients: r.clients, stepNorm: r.stepNorm, note: 'Synthetic demo round' });
  if (status === 'active') models.promote(version);
};
if (models.active().version === 1 && !models.candidate()) {
  round('active');
  round('candidate');
  const active = models.active();
  models.addUpdates(active.version, Array.from({ length: 37 }, () => ({ delta: clientUpdate(active, examples(8), rng)!.delta, exampleBucket: 8 })));
  console.log('Seeded synthetic model history: v2 released, v3 candidate, 37 pending updates');
}
models.close();
