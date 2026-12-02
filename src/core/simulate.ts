/**
 * Synthetic student generator, used for the demo data in the app and for the
 * feasibility simulation in tests. Each simulated student has their own
 * "normal" pattern (personas differ legitimately), and some experience a
 * disengagement episode part-way through term.
 */
import { addDays, weekStart } from './time';
import type { PersonaContext, SignalEvent, SupportService } from './types';
import type { Rng } from './privacy';
import { gaussian } from './privacy';

export interface SimStudentSpec {
  persona: PersonaContext;
  /** Week index at which disengagement starts, or null if the student stays well. */
  disengageAtWeek: number | null;
  weeks: number;
}

export function personaBaselines(p: PersonaContext) {
  return {
    // Neurodivergent and part-time students often submit closer to deadlines; that's their normal.
    lead: 36 - (p.neurodivergent ? 22 : 0) - (p.partTimeOrCarer ? 12 : 0),
    // Commuters collaborate less in person.
    collab: 7 - (p.commuter ? 4 : 0),
    // Part-time / carers study fewer hours.
    study: 480 - (p.partTimeOrCarer ? 200 : 0) - (p.commuter ? 60 : 0),
    mood: 3.6,
    // First-generation students legitimately use more services while finding their way.
    services: p.firstGeneration ? 1.2 : 0.4,
  };
}

const SERVICES: SupportService[] = ['academic_skills', 'library', 'wellbeing', 'finance', 'careers', 'disability'];

export function simulateStudent(spec: SimStudentSpec, start: Date, rng: Rng): SignalEvent[] {
  const b = personaBaselines(spec.persona);
  const events: SignalEvent[] = [];
  const s0 = weekStart(start);
  for (let w = 0; w < spec.weeks; w++) {
    const monday = addDays(s0, w * 7);
    const sev = spec.disengageAtWeek !== null && w >= spec.disengageAtWeek ? Math.min(1, (w - spec.disengageAtWeek + 1) / 3) : 0;
    const noise = (sd: number) => gaussian(rng) * sd;

    // Submissions: 1 deadline per week on Friday 17:00.
    const deadline = addDays(monday, 4);
    deadline.setUTCHours(17);
    const lead = b.lead * (1 - 0.9 * sev) - 20 * sev + noise(8);
    events.push({
      kind: 'submission',
      moduleCode: 'MOD101',
      deadline: deadline.toISOString(),
      at: new Date(deadline.getTime() - lead * 3_600_000).toISOString(),
    });

    const collab = Math.max(0, Math.round(b.collab * (1 - 0.8 * sev) + noise(1.5)));
    if (collab > 0) events.push({ kind: 'collaboration', at: addDays(monday, 2).toISOString(), interactions: collab });

    const study = Math.max(0, b.study * (1 - 0.6 * sev) + noise(60));
    events.push({ kind: 'study_session', at: addDays(monday, 3).toISOString(), minutes: Math.round(study) });

    const nServices = Math.max(0, Math.round(b.services + 1.5 * sev + noise(0.4)));
    for (let i = 0; i < nServices; i++) {
      events.push({
        kind: 'help_seeking',
        at: addDays(monday, 1 + i).toISOString(),
        service: SERVICES[Math.floor(rng() * SERVICES.length)],
      });
    }

    if (rng() < 0.7) {
      const mood = Math.min(5, Math.max(1, Math.round(b.mood - 1.8 * sev + noise(0.5)))) as 1 | 2 | 3 | 4 | 5;
      events.push({
        kind: 'checkin',
        at: addDays(monday, 5).toISOString(),
        mood,
        struggling: sev > 0.3 && rng() < 0.6 + 0.3 * sev,
      });
    }
  }
  return events;
}
