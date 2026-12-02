import { hoursBetween, weekStart } from './time';
import type { SignalEvent, WeeklyFeatures } from './types';

const mean = (xs: number[]): number | null =>
  xs.length === 0 ? null : xs.reduce((a, b) => a + b, 0) / xs.length;

/** Compute micro-behavioural features for one week of events. */
export function computeWeeklyFeatures(events: SignalEvent[], week: Date): WeeklyFeatures {
  const leads: number[] = [];
  const moods: number[] = [];
  const services = new Set<string>();
  let collaboration = 0;
  let helpSeekingContacts = 0;
  let studyMinutes = 0;

  for (const e of events) {
    switch (e.kind) {
      case 'submission':
        leads.push(hoursBetween(e.at, e.deadline));
        break;
      case 'collaboration':
        collaboration += e.interactions;
        break;
      case 'help_seeking':
        helpSeekingContacts += 1;
        services.add(e.service);
        break;
      case 'checkin':
        moods.push(e.mood);
        break;
      case 'study_session':
        studyMinutes += e.minutes;
        break;
    }
  }

  return {
    weekStart: week.toISOString(),
    submissionLeadHours: mean(leads),
    collaboration,
    helpSeekingContacts,
    helpSeekingServices: services.size,
    mood: mean(moods),
    studyMinutes,
  };
}

/** Group events by week and compute features, oldest week first. Empty weeks between are included. */
export function weeklySeries(events: SignalEvent[], now: Date = new Date()): WeeklyFeatures[] {
  if (events.length === 0) return [];
  const byWeek = new Map<number, SignalEvent[]>();
  for (const e of events) {
    const k = weekStart(e.at).getTime();
    const list = byWeek.get(k);
    if (list) list.push(e);
    else byWeek.set(k, [e]);
  }
  const first = Math.min(...byWeek.keys());
  const last = weekStart(now).getTime();
  const out: WeeklyFeatures[] = [];
  for (let t = first; t <= last; t += 7 * 86_400_000) {
    out.push(computeWeeklyFeatures(byWeek.get(t) ?? [], new Date(t)));
  }
  return out;
}
