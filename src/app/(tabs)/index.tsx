import { router } from 'expo-router';
import React, { useState } from 'react';
import { Alert } from 'react-native';
import { MIN_HISTORY_WEEKS } from '../../core/engine';
import { INTERVENTION_LIBRARY } from '../../core/bandit';
import type { SupportService } from '../../core/types';
import { useStore } from '../../state/store';
import { BandBanner } from '../../ui/BandBanner';
import { Body, Button, Card, Chip, H2, Row, Screen, Subtitle, Title, ToggleRow } from '../../ui/components';
import { SERVICE_COPY } from '../../ui/copy';

const MOODS: { value: 1 | 2 | 3 | 4 | 5; label: string }[] = [
  { value: 1, label: 'Really hard' },
  { value: 2, label: 'Hard' },
  { value: 3, label: 'OK' },
  { value: 4, label: 'Good' },
  { value: 5, label: 'Great' },
];

export default function Today() {
  const { state, assessment, log, loadDemoData } = useStore();
  const [mood, setMood] = useState<1 | 2 | 3 | 4 | 5 | null>(null);
  const [struggling, setStruggling] = useState(false);
  const [service, setService] = useState<SupportService | null>(null);

  const now = () => new Date().toISOString();
  const confirm = (msg: string) => Alert.alert('Saved on this phone', msg);

  const submitCheckin = () => {
    if (!mood) return;
    log({ kind: 'checkin', at: now(), mood, struggling });
    setMood(null);
    setStruggling(false);
    confirm('Thanks for checking in.');
  };

  const pending = state.pending && INTERVENTION_LIBRARY[state.pending.intervention];

  return (
    <Screen>
      <Title>Today</Title>
      <BandBanner band={assessment.band} enoughHistory={assessment.series.length >= MIN_HISTORY_WEEKS} />

      {pending && !state.pending?.accepted ? (
        <Card>
          <H2>A suggestion for this week</H2>
          <Body>{pending.title}</Body>
          <Button label="See suggestion" onPress={() => router.navigate('/support')} />
        </Card>
      ) : null}

      <Card>
        <H2>How’s your week going?</H2>
        <Row>
          {MOODS.map((m) => (
            <Chip key={m.value} label={m.label} selected={mood === m.value} onPress={() => setMood(m.value)} />
          ))}
        </Row>
        <ToggleRow label="I’m finding things hard at the moment" value={struggling} onChange={setStruggling} />
        <Button label="Save check-in" onPress={submitCheckin} disabled={!mood} />
      </Card>

      <Card>
        <H2>Quick log</H2>
        <Body muted>Optional. Logging helps DEQUAD learn your routine. In a full deployment, most of this would come from your VLE with your permission.</Body>
        <Row>
          <Chip
            label="+ 1h study"
            selected={false}
            onPress={() => {
              log({ kind: 'study_session', at: now(), minutes: 60 });
              confirm('Logged one hour of study.');
            }}
          />
          <Chip
            label="+ Studied with others"
            selected={false}
            onPress={() => {
              log({ kind: 'collaboration', at: now(), interactions: 1 });
              confirm('Logged a peer study session.');
            }}
          />
          <Chip
            label="+ Submitted work"
            selected={false}
            onPress={() =>
              Alert.alert('When was it due?', undefined, [
                { text: 'Today', onPress: () => logSubmission(0) },
                { text: 'In 1–2 days', onPress: () => logSubmission(36) },
                { text: 'In 3+ days', onPress: () => logSubmission(96) },
                { text: 'Cancel', style: 'cancel' },
              ])
            }
          />
        </Row>
        <Subtitle>Used a support service</Subtitle>
        <Row>
          {(Object.keys(SERVICE_COPY) as SupportService[]).map((s) => (
            <Chip key={s} label={SERVICE_COPY[s]} selected={service === s} onPress={() => setService(s)} />
          ))}
        </Row>
        <Button
          label="Log service contact"
          variant="secondary"
          disabled={!service}
          onPress={() => {
            if (!service) return;
            log({ kind: 'help_seeking', at: now(), service });
            setService(null);
            confirm('Logged.');
          }}
        />
      </Card>

      {state.events.length === 0 ? (
        <Card>
          <H2>Trying it out?</H2>
          <Body muted>Load ten weeks of example data for a student whose routine starts to drift, to see how DEQUAD responds.</Body>
          <Button label="Load demo data" variant="secondary" onPress={loadDemoData} />
        </Card>
      ) : null}
    </Screen>
  );

  function logSubmission(hoursBeforeDeadline: number) {
    const at = new Date();
    const deadline = new Date(at.getTime() + hoursBeforeDeadline * 3_600_000);
    log({ kind: 'submission', at: at.toISOString(), deadline: deadline.toISOString(), moduleCode: 'self-logged' });
    confirm('Logged your submission.');
  }
}
