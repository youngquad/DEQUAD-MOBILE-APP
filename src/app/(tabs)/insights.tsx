import React from 'react';
import { Text, View } from 'react-native';
import { RISK_FEATURE_KEYS, type RiskFeature } from '../../core/drift';
import { MIN_HISTORY_WEEKS } from '../../core/engine';
import type { WeeklyFeatures } from '../../core/types';
import { useStore } from '../../state/store';
import { BandBanner } from '../../ui/BandBanner';
import { Body, Card, colors, H2, Screen, Subtitle, Title } from '../../ui/components';
import { FEATURE_COPY } from '../../ui/copy';

const fmt: Record<RiskFeature, (v: number) => string> = {
  submissionLeadHours: (v) => (v >= 0 ? `${Math.round(v)}h before deadline` : `${Math.round(-v)}h late`),
  collaboration: (v) => `${Math.round(v)} peer interactions`,
  helpSeekingServices: (v) => `${Math.round(v)} services`,
  mood: (v) => `${v.toFixed(1)} / 5`,
  studyMinutes: (v) => `${(v / 60).toFixed(1)}h`,
};

function usual(series: WeeklyFeatures[], k: RiskFeature): number | null {
  const prior = series.slice(0, -1).map((w) => w[k]).filter((x): x is number => x !== null);
  if (prior.length === 0) return null;
  const sorted = [...prior].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

function DriftBar({ value }: { value: number }) {
  const pct = Math.min(100, (value / 4) * 100);
  const color = value >= 2 ? colors.care : value >= 1 ? colors.notice : colors.calm;
  return (
    <View
      style={{ height: 8, backgroundColor: colors.border, borderRadius: 4, overflow: 'hidden' }}
      accessibilityLabel={`Change from usual: ${value < 1 ? 'small' : value < 2 ? 'noticeable' : 'large'}`}
    >
      <View style={{ width: `${Math.max(pct, 3)}%`, height: '100%', backgroundColor: color }} />
    </View>
  );
}

export default function Insights() {
  const { assessment } = useStore();
  const { series, drift, explanation, band } = assessment;
  const enough = series.length >= MIN_HISTORY_WEEKS;
  const last = series.at(-1);

  return (
    <Screen>
      <Title>My patterns</Title>
      <Subtitle>
        Last full week compared with your own usual. This is worked out on your phone, and only you can see it.
      </Subtitle>
      <BandBanner band={band} enoughHistory={enough} />

      {enough && explanation.length > 0 ? (
        <Card>
          <H2>What’s different</H2>
          {explanation.map((e) => (
            <Body key={e.feature}>• {FEATURE_COPY[e.feature].change}</Body>
          ))}
        </Card>
      ) : null}

      {last && drift
        ? RISK_FEATURE_KEYS.map((k) => {
            const now = last[k];
            const u = usual(series, k);
            return (
              <Card key={k}>
                <H2>{FEATURE_COPY[k].label}</H2>
                <View style={{ flexDirection: 'row', justifyContent: 'space-between' }}>
                  <Text style={{ color: colors.text }}>This week: {now === null ? 'no data' : fmt[k](now)}</Text>
                  <Text style={{ color: colors.muted }}>Usual: {u === null ? '–' : fmt[k](u)}</Text>
                </View>
                {drift[k] !== null ? <DriftBar value={drift[k]!} /> : null}
              </Card>
            );
          })
        : (
          <Card>
            <Body muted>Nothing logged yet. Check in on the Today tab to get started.</Body>
          </Card>
        )}

      <Card>
        <H2>Why compare with myself?</H2>
        <Body muted>
          Everyone studies differently. Commuting, caring, working, or thinking differently can all mean a routine that
          looks unusual from the outside. DEQUAD only looks for changes from your own normal.
        </Body>
      </Card>
    </Screen>
  );
}
