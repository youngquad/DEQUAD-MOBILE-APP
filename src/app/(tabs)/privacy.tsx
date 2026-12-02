import React, { useEffect, useState } from 'react';
import { Alert, StyleSheet, Text, TextInput, View } from 'react-native';
import { eventCost, inWindow, spentNow, WINDOW_DAYS, type LedgerEvent } from '../../core/ledger';
import type { Consent } from '../../core/engine';
import { PRIVACY_BUDGET, useStore } from '../../state/store';
import { OHTTP_RELAY } from '../../state/serverHttp';
import { forkEvidence, LOG_TRUST } from '../../state/transparency';
import { AUTHORITY_PK, TRIGGER_ENDPOINT } from '../../state/upload';
import { Body, Button, Card, colors, H2, Screen, Subtitle, Title, ToggleRow } from '../../ui/components';

export default function Privacy() {
  const { state, dispatch, loadDemoData, secaggStatus, identity, wallet, enrol, wipeAll } = useStore();
  const [code, setCode] = useState('');
  const [enrolMsg, setEnrolMsg] = useState<string | null>(null);
  const [enrolling, setEnrolling] = useState(false);
  const submitCode = async () => {
    setEnrolling(true);
    setEnrolMsg(null);
    const r = await enrol(code);
    setEnrolling(false);
    if (r.ok) setCode('');
    else setEnrolMsg(r.error);
  };
  const [fork, setFork] = useState<string | null>(null);
  useEffect(() => {
    forkEvidence().then(setFork);
  }, [state.model.version]);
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

      <PrivacyBudget events={state.ledger?.events ?? []} heldBack={state.budgetHeldBack} />

      <Card>
        <H2>Waiting to send ({state.outbox.length})</H2>
        <Body muted>
          This is the complete content of everything queued to leave your phone.{' '}
          {TRIGGER_ENDPOINT
            ? `Items are sent automatically while the matching sharing option is on.${
                OHTTP_RELAY
                  ? ' Everything goes through an independent relay, encrypted so the relay can’t read it, and the university’s server never sees your phone’s network address.'
                  : ''
              }`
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
          staff, who first see a fairness check: before release, phones like yours test the new version on their own
          data and send only noised, combined counts of how it treats different groups of students.
        </Body>
        {state.aggregation === 'secure' ? (
          <Body muted>
            Updates are combined with secure aggregation: your phone teams up with others so the university only ever sees
            the total for a group of phones, never your update on its own.
            {secaggStatus ? ` Status: ${secaggStatus}.` : ''}
          </Body>
        ) : null}
      </Card>

      {LOG_TRUST ? (
        <Card>
          <H2>Public log</H2>
          <Body>
            {fork
              ? 'Warning: this phone was shown two different versions of the public log. It has stopped trusting new models and kept the evidence.'
              : `This phone only uses models and round keys that appear in a public log, checked by ${LOG_TRUST.threshold} of ${LOG_TRUST.witnesses.length} independent witnesses.`}
          </Body>
          <Body muted>
            So the university can’t quietly give your phone a different model or key from everyone else’s, which could be
            used to single you out. Anyone can read the log and check it.
          </Body>
        </Card>
      ) : null}

      {AUTHORITY_PK && state.consent.federatedLearning ? (
        <Card>
          <H2>Device certificate</H2>
          {identity ? (
            <>
              <Body>This phone is enrolled until {identity.cert.notAfter}.</Body>
              <Body>
                {wallet === null
                  ? 'Getting anonymous passes for upcoming rounds…'
                  : wallet.credentials > 0
                    ? `Anonymous passes: ${wallet.credentials}, covering ${wallet.daysCovered} ${wallet.daysCovered === 1 ? 'day' : 'days'}.`
                    : 'No anonymous passes right now; this phone will ask for more when it can.'}
              </Body>
              <Body muted>
                Your certificate is only used to collect passes in advance. Each round you join uses a fresh pass the
                university blind-signed without seeing it, so the server running rounds can’t tell that two rounds came
                from the same phone, and the enrolment service doesn’t learn which rounds you joined. Phones still check
                each other’s passes and signatures, so the server can’t, on its own, fake phones or tell phones different
                stories to uncover your update.
              </Body>
            </>
          ) : (
            <>
              <Body>
                To help improve the shared model, enrol this phone with the one-time code from your university. Each code
                works once.
              </Body>
              <TextInput
                accessibilityLabel="Enrolment code"
                placeholder="XXXX-XXXX-XXXX"
                autoCapitalize="characters"
                autoCorrect={false}
                value={code}
                onChangeText={setCode}
                style={styles.input}
              />
              <Button
                label={enrolling ? 'Enrolling…' : 'Enrol this phone'}
                onPress={submitCode}
                disabled={enrolling || !code.trim()}
              />
              {enrolMsg ? (
                <Text accessibilityRole="alert" style={styles.error}>
                  {enrolMsg}
                </Text>
              ) : null}
            </>
          )}
        </Card>
      ) : null}

      <Card>
        <H2>Your data</H2>
        <Button label="Reload demo data" variant="secondary" onPress={loadDemoData} />
        <Button
          label="Delete everything"
          variant="secondary"
          onPress={() =>
            Alert.alert('Delete everything?', 'This removes all your data and settings from this phone.', [
              { text: 'Cancel', style: 'cancel' },
              { text: 'Delete', style: 'destructive', onPress: wipeAll },
            ])
          }
        />
      </Card>
    </Screen>
  );
}

const EVENT_LABELS: Record<LedgerEvent['kind'], string> = {
  trigger: 'Weekly summary',
  model_update: 'Model update',
  fairness_audit: 'Fairness check',
};
const HELD_LABELS: Record<string, string> = {
  trigger: 'weekly summary',
  federated_update: 'model update',
  fairness_eval: 'fairness check',
};

/** How much privacy this phone has spent over the window, from its own on-device ledger. */
function PrivacyBudget({ events, heldBack }: { events: LedgerEvent[]; heldBack: { at: string; kinds: string[] } | null }) {
  const now = new Date();
  const spent = spentNow({ events }, now);
  const used = Math.min(1, spent.epsilon / PRIVACY_BUDGET);
  const recent = inWindow({ events }, now).slice(-4).reverse();
  const fmt = (x: number) => (x < 10 ? x.toFixed(1) : Math.round(x).toString());
  return (
    <Card>
      <H2>Privacy budget</H2>
      <Body>
        Used {fmt(spent.epsilon)} of {PRIVACY_BUDGET} over the last {WINDOW_DAYS} days.
      </Body>
      <View
        accessibilityRole="progressbar"
        accessibilityLabel="Privacy budget used"
        aria-valuemin={0}
        aria-valuemax={PRIVACY_BUDGET}
        aria-valuenow={Math.round(spent.epsilon * 10) / 10}
        style={styles.meter}
      >
        <View style={[styles.meterFill, { width: `${used * 100}%`, backgroundColor: used >= 0.9 ? colors.notice : colors.primary }]} />
      </View>
      <Body muted>
        Every summary or update your phone shares reveals a tiny, mathematically bounded amount about you (measured as
        ε, “epsilon”). Your phone adds these up itself, using the same accounting researchers use, and stops sharing
        before the total would pass the limit. Older items drop out after {WINDOW_DAYS} days.
      </Body>
      {recent.map((e, i) => (
        <Body key={`${e.at}-${i}`} muted>
          {EVENT_LABELS[e.kind]} · {new Date(e.at).toLocaleDateString()} · ε {fmt(eventCost(e))} on its own
        </Body>
      ))}
      {heldBack && Date.parse(heldBack.at) > now.getTime() - WINDOW_DAYS * 86_400_000 ? (
        <Body>
          Held back to stay within your budget: {[...new Set(heldBack.kinds)].map((k) => HELD_LABELS[k] ?? k).join(', ')} (
          {new Date(heldBack.at).toLocaleDateString()}).
        </Body>
      ) : null}
    </Card>
  );
}

const styles = StyleSheet.create({
  meter: { height: 10, borderRadius: 5, backgroundColor: colors.border, overflow: 'hidden', marginVertical: 8 },
  meterFill: { height: '100%', borderTopRightRadius: 4, borderBottomRightRadius: 4 },
  input: {
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 10,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 16,
    letterSpacing: 1,
    color: colors.text,
    backgroundColor: colors.card,
  },
  error: { color: colors.care, fontSize: 14 },
});
