import React from 'react';
import { Alert, Text } from 'react-native';
import type { Consent } from '../../core/engine';
import { useStore } from '../../state/store';
import { TRIGGER_ENDPOINT } from '../../state/upload';
import { Body, Button, Card, colors, H2, Screen, Subtitle, Title, ToggleRow } from '../../ui/components';

export default function Privacy() {
  const { state, dispatch, loadDemoData, secaggStatus } = useStore();
  const set = (k: keyof Consent) => (v: boolean) => dispatch({ type: 'setConsent', consent: { ...state.consent, [k]: v } });

  return (
    <Screen>
      <Title>Privacy</Title>
      <Subtitle>You’re in control. Here’s exactly what is stored and what could be shared.</Subtitle>

      <Card>
        <H2>Stored only on this phone</H2>
        <Body>{state.events.length} logged activities and check-ins</Body>
        <Body muted>These never leave your phone.</Body>
      </Card>

      <Card>
        <H2>Sharing</H2>
        <ToggleRow
          label="Anonymous weekly summary to university"
          description="Randomised so no single summary can be trusted to be about you, but trends across many students are still accurate."
          value={state.consent.shareTriggers}
          onChange={set('shareTriggers')}
        />
        <ToggleRow
          label="Help improve the shared model"
          description="Shares a noised mathematical update, never your data."
          value={state.consent.federatedLearning}
          onChange={set('federatedLearning')}
        />
        <ToggleRow
          label="Allow tutor check-in suggestion"
          value={state.consent.tutorContact}
          onChange={set('tutorContact')}
        />
      </Card>

      <Card>
        <H2>Waiting to send ({state.outbox.length})</H2>
        <Body muted>
          This is the complete content of everything queued to leave your phone.{' '}
          {TRIGGER_ENDPOINT
            ? 'Items are sent automatically while the matching sharing option is on.'
            : 'No university server is configured in this build, so nothing is sent.'}{' '}
          Values in these summaries are deliberately
          randomised, so they may not match what you see in the app. That’s what protects you.
        </Body>
        {state.outbox.length === 0 ? (
          <Body muted>Nothing queued.</Body>
        ) : (
          state.outbox.slice(-5).map((o) => (
            <Text
              key={o.id}
              selectable
              style={{ fontFamily: 'Courier', fontSize: 12, color: colors.text, backgroundColor: colors.bg, padding: 8 }}
            >
              {JSON.stringify({ kind: o.kind, ...o.payload }, null, 2)}
            </Text>
          ))
        )}
        {state.outbox.length > 0 ? (
          <Button label="Discard queued items" variant="secondary" onPress={() => dispatch({ type: 'clearOutbox' })} />
        ) : null}
      </Card>

      <Card>
        <H2>Shared model</H2>
        <Body>Version {state.model.version}</Body>
        <Body muted>
          The pattern-spotting model on your phone is improved using noisy updates from students who opt in. Your phone
          contributes at most one update per model version. New versions are only released after review by university
          staff.
        </Body>
        {state.aggregation === 'secure' ? (
          <Body muted>
            Updates are combined with secure aggregation: your phone teams up with others so the university only ever sees
            the total for a group of phones, never your update on its own.
            {secaggStatus ? ` Status: ${secaggStatus}.` : ''}
          </Body>
        ) : null}
      </Card>

      <Card>
        <H2>Your data</H2>
        <Button label="Reload demo data" variant="secondary" onPress={loadDemoData} />
        <Button
          label="Delete everything"
          variant="secondary"
          onPress={() =>
            Alert.alert('Delete everything?', 'This removes all your data and settings from this phone.', [
              { text: 'Cancel', style: 'cancel' },
              { text: 'Delete', style: 'destructive', onPress: () => dispatch({ type: 'wipe' }) },
            ])
          }
        />
      </Card>
    </Screen>
  );
}
