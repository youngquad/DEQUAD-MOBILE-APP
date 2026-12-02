/** Student-facing wording. Supportive, never judgemental; no "risk score" language. */
import type { RiskFeature } from '../core/drift';
import type { RiskBand, SupportService } from '../core/types';

export const BAND_COPY: Record<RiskBand, { title: string; body: string; tone: 'calm' | 'notice' | 'care' }> = {
  low: {
    title: 'Things look steady',
    body: 'Your week looks broadly like your usual pattern.',
    tone: 'calm',
  },
  emerging: {
    title: 'A few changes this week',
    body: 'Some things look a little different from your usual pattern. That’s normal, and a small step now can help.',
    tone: 'notice',
  },
  elevated: {
    title: 'This week looks harder than usual',
    body: 'Several things have shifted from your normal for a while. You don’t have to handle it alone. There’s a suggestion on the Support tab.',
    tone: 'care',
  },
};

export const FEATURE_COPY: Record<RiskFeature | 'persistence', { label: string; change: string }> = {
  submissionLeadHours: { label: 'Submission timing', change: 'submitting closer to deadlines than you usually do' },
  collaboration: { label: 'Time with peers', change: 'fewer study interactions with other students' },
  helpSeekingServices: { label: 'Finding support', change: 'contacting several different services' },
  mood: { label: 'How you’re feeling', change: 'lower check-in mood than your usual' },
  studyMinutes: { label: 'Study time', change: 'less independent study time than usual' },
  persistence: { label: 'Duration', change: 'these changes have lasted more than one week' },
};

export const SERVICE_COPY: Record<SupportService, string> = {
  academic_skills: 'Academic skills',
  library: 'Library',
  wellbeing: 'Wellbeing',
  disability: 'Disability & inclusion',
  finance: 'Money advice',
  careers: 'Careers',
  personal_tutor: 'Personal tutor',
};
