import React, { useState } from 'react';
import { Body, Button, Card, Chip, H2, Row, Screen, Subtitle, Title, ToggleRow } from '../ui/components';
import { useStore } from '../state/store';
import { EMPTY_PERSONA, type PersonaContext } from '../core/types';
import { NO_CONSENT, type Consent } from '../core/engine';

const COHORTS = ['FT-UG-Y1', 'FT-UG-Y2', 'FT-UG-Y3', 'PT-UG', 'PGT'];

export default function Onboarding() {
  const { dispatch } = useStore();
  const [consent, setConsent] = useState<Consent>(NO_CONSENT);
  const [persona, setPersona] = useState<PersonaContext>(EMPTY_PERSONA);
  const [cohort, setCohort] = useState(COHORTS[0]);

  const setP = (k: keyof PersonaContext) => (v: boolean) => setPersona((p) => ({ ...p, [k]: v }));
  const setC = (k: keyof Consent) => (v: boolean) => setConsent((c) => ({ ...c, [k]: v }));

  return (
    <Screen>
      <Title>Welcome to DEQUAD</Title>
      <Subtitle>
        A private study companion. It notices when your week starts to look different from your own normal, and
        suggests small things that help.
      </Subtitle>

      <Card>
        <H2>How your data is handled</H2>
        <Body>• Everything you log stays on this phone. It is analysed here, not on a university server.</Body>
        <Body>• You are compared with your own usual pattern, never with other students.</Body>
        <Body>
          • Nothing is shared unless you switch it on below. If you do, only a noisy, anonymous weekly summary is
          sent, with no name, student number or activity details. You can see exactly what would be sent on the
          Privacy tab.
        </Body>
        <Body>• You can change these choices or delete everything at any time.</Body>
      </Card>

      <Card>
        <H2>Your choices (all optional)</H2>
        <ToggleRow
          label="Help my university plan support"
          description="Send an anonymous, randomised weekly summary so support teams can see cohort-wide trends."
          value={consent.shareTriggers}
          onChange={setC('shareTriggers')}
        />
        <ToggleRow
          label="Help improve the app for everyone"
          description="Share a noised model update (never your data) so suggestions get better for all students."
          value={consent.federatedLearning}
          onChange={setC('federatedLearning')}
        />
        <ToggleRow
          label="Allow ‘ask my tutor to check in’"
          description="Lets the app offer this option when things look hard. Your tutor never sees your activity."
          value={consent.tutorContact}
          onChange={setC('tutorContact')}
        />
      </Card>

      <Card>
        <H2>About you (optional, stays on this phone)</H2>
        <Body muted>
          This helps the app understand what ‘normal’ looks like for you, so it doesn’t mistake a different routine for
          a problem.
        </Body>
        <ToggleRow label="I commute to campus" value={persona.commuter} onChange={setP('commuter')} />
        <ToggleRow
          label="I study part-time or have caring responsibilities"
          value={persona.partTimeOrCarer}
          onChange={setP('partTimeOrCarer')}
        />
        <ToggleRow label="I’m neurodivergent" value={persona.neurodivergent} onChange={setP('neurodivergent')} />
        <ToggleRow
          label="I’m the first in my family to go to university"
          value={persona.firstGeneration}
          onChange={setP('firstGeneration')}
        />
      </Card>

      <Card>
        <H2>Your course group</H2>
        <Body muted>Used only as a broad label on anonymous summaries.</Body>
        <Row>
          {COHORTS.map((c) => (
            <Chip key={c} label={c} selected={cohort === c} onPress={() => setCohort(c)} />
          ))}
        </Row>
      </Card>

      <Button
        label="Get started"
        onPress={() => dispatch({ type: 'completeOnboarding', consent, persona, cohortBucket: cohort })}
      />
    </Screen>
  );
}
