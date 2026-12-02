import type { ISODate } from './types';

const DAY_MS = 86_400_000;

/** Monday 00:00 UTC of the week containing `d`. */
export function weekStart(d: Date | ISODate): Date {
  const date = typeof d === 'string' ? new Date(d) : new Date(d.getTime());
  const day = (date.getUTCDay() + 6) % 7; // Mon=0 … Sun=6
  return new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate() - day));
}

export function addDays(d: Date, days: number): Date {
  return new Date(d.getTime() + days * DAY_MS);
}

/** ISO-8601 week label, e.g. "2026-W49". */
export function isoWeek(d: Date | ISODate): string {
  const date = typeof d === 'string' ? new Date(d) : d;
  const t = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
  const dayNum = (t.getUTCDay() + 6) % 7;
  t.setUTCDate(t.getUTCDate() - dayNum + 3); // Thursday of this week
  const firstThursday = new Date(Date.UTC(t.getUTCFullYear(), 0, 4));
  const week =
    1 +
    Math.round(
      ((t.getTime() - firstThursday.getTime()) / DAY_MS - 3 + ((firstThursday.getUTCDay() + 6) % 7)) / 7,
    );
  return `${t.getUTCFullYear()}-W${String(week).padStart(2, '0')}`;
}

export function hoursBetween(a: ISODate, b: ISODate): number {
  return (new Date(b).getTime() - new Date(a).getTime()) / 3_600_000;
}
