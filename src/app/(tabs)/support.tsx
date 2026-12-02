import React from 'react';
import { expectedSuccess, INTERVENTION_LIBRARY, observations } from '../../core/bandit';
import type { SupportService } from '../../core/types';
import { useStore } from '../../state/store';
import { Body, Button, Card, H2, Row, Screen, Subtitle, Title } from '../../ui/components';
import { FEATURE_COPY, SERVICE_COPY } from '../../ui/copy';

export default function Support() {
  const { state, dispatch, assessment, log } = useStore();
  const pending = state.pending;
  const iv = pending ? INTERVENTION_LIBRARY[pending.intervention] : null;
  const reason = assessment.explanation.find((e) => e.feature !== 'persistence');
  const seen = pending ? observations(state.bandit, pending.context, pending.intervention) : 0;

  return (
    <Screen>
      <Title>Support</Title>
      <Subtitle>Small, practical steps, chosen based on what has helped students in a similar situation.</Subtitle>

      {pending && iv ? (
        <Card>
          <H2>{iv.title}</H2>
          <Body>{iv.body}</Body>
          {reason ? <Body muted>Why this: {FEATURE_COPY[reason.feature].change}.</Body> : null}
          <Body muted>
            {seen >= 5
              ? `This has helped about ${Math.round(
                  expectedSuccess(state.bandit, pending.context, pending.intervention) * 100,
                )}% of the time in situations like yours (${seen} responses so far).`
              : 'Your answer to “did it help?” teaches DEQUAD which suggestions work for you.'}
          </Body>
          {!pending.accepted ? (
            <Row>
              <Button label="I’ll try it" onPress={() => dispatch({ type: 'respondToOffer', accepted: true })} />
              <Button
                label="Not now"
                variant="secondary"
                onPress={() => dispatch({ type: 'respondToOffer', accepted: false })}
              />
            </Row>
          ) : (
            <>
              <Body>Did it help?</Body>
              <Row>
                <Button label="Yes" onPress={() => dispatch({ type: 'reportOutcome', helped: true })} />
                <Button
                  label="Not really"
                  variant="secondary"
                  onPress={() => dispatch({ type: 'reportOutcome', helped: false })}
                />
              </Row>
            </>
          )}
        </Card>
      ) : (
        <Card>
          <H2>No suggestion right now</H2>
          <Body muted>When your week looks different from your usual, a suggestion will appear here.</Body>
        </Card>
      )}

      <Card>
        <H2>Talk to someone</H2>
        <Body muted>Open any time, whatever your week looks like. Tapping one logs the contact on this phone only.</Body>
        {(Object.keys(SERVICE_COPY) as SupportService[]).map((s) => (
          <Button
            key={s}
            label={SERVICE_COPY[s]}
            variant="secondary"
            onPress={() => log({ kind: 'help_seeking', at: new Date().toISOString(), service: s })}
          />
        ))}
        <Body muted>
          If you are in crisis or feel unsafe, contact emergency services on 999, or Samaritans free on 116 123, any time.
        </Body>
      </Card>
    </Screen>
  );
}
