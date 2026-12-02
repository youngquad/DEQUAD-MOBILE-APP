import React from 'react';
import { Text, View } from 'react-native';
import type { RiskBand } from '../core/types';
import { BAND_COPY } from './copy';
import { colors } from './components';

export function BandBanner({ band, enoughHistory }: { band: RiskBand; enoughHistory: boolean }) {
  if (!enoughHistory) {
    return (
      <View style={{ backgroundColor: colors.card, borderRadius: 14, padding: 16, gap: 6 }}>
        <Text style={{ fontSize: 17, fontWeight: '600', color: colors.text }}>Getting to know your routine</Text>
        <Text style={{ fontSize: 15, color: colors.muted, lineHeight: 21 }}>
          After about three weeks of check-ins and activity, DEQUAD can tell what’s normal for you.
        </Text>
      </View>
    );
  }
  const c = BAND_COPY[band];
  const accent = colors[c.tone];
  return (
    <View
      style={{
        backgroundColor: colors.card,
        borderRadius: 14,
        padding: 16,
        gap: 6,
        borderLeftWidth: 5,
        borderLeftColor: accent,
      }}
      accessibilityRole="summary"
    >
      <Text style={{ fontSize: 17, fontWeight: '600', color: colors.text }}>{c.title}</Text>
      <Text style={{ fontSize: 15, color: colors.muted, lineHeight: 21 }}>{c.body}</Text>
    </View>
  );
}
