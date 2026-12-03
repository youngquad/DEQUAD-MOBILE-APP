import React, { useEffect, useState } from 'react';
import { StyleSheet, Text, TextInput } from 'react-native';
import { useStore } from '../state/store';
import { SIGN_IN_AVAILABLE, startSignIn } from '../state/secaggClient';
import { ENROL_ENDPOINT } from '../state/upload';
import { Body, Button, Card, colors, H2, Screen, Subtitle, Title } from '../ui/components';

/**
 * Students only: sign in with a university email address and a 6-digit code
 * sent to it. Signing in tells the app you're a student; it doesn't link what
 * you log to your name. That stays on this phone, and anything shared stays
 * anonymous.
 */
export default function SignIn() {
  const { signIn } = useStore();
  const [step, setStep] = useState<'email' | 'code'>('email');
  const [email, setEmail] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [domains, setDomains] = useState<string[]>([]);

  useEffect(() => {
    if (!ENROL_ENDPOINT) return;
    fetch(`${ENROL_ENDPOINT}/v1/login`)
      .then((r) => r.json())
      .then((b: { domains?: unknown }) => Array.isArray(b.domains) && setDomains(b.domains.filter((d): d is string => typeof d === 'string')))
      .catch(() => {});
  }, []);

  const sendCode = async () => {
    setBusy(true);
    setError(null);
    const r = await startSignIn(email);
    setBusy(false);
    if (r.ok) {
      setCode('');
      setStep('code');
    } else setError(r.error);
  };
  const checkCode = async () => {
    setBusy(true);
    setError(null);
    const r = await signIn(email, code);
    setBusy(false);
    if (!r.ok) setError(r.error); // on success the app moves on by itself
  };

  if (!SIGN_IN_AVAILABLE) {
    return (
      <Screen>
        <Title>DEQUAD</Title>
        <Card>
          <H2>Not available</H2>
          <Body>This version of the app isn’t connected to a university, so nobody can sign in.</Body>
        </Card>
      </Screen>
    );
  }

  const hint = domains.length ? domains.map((d) => `@${d}`).join(' or ') : 'your university address';
  return (
    <Screen>
      <Title>Welcome to DEQUAD</Title>
      <Subtitle>For students only. Sign in with your university email.</Subtitle>

      {step === 'email' ? (
        <Card>
          <H2>Your university email</H2>
          <TextInput
            accessibilityLabel="University email address"
            placeholder={domains[0] ? `name@${domains[0]}` : 'name@university.ac.uk'}
            placeholderTextColor={colors.muted}
            autoCapitalize="none"
            autoCorrect={false}
            autoComplete="email"
            keyboardType="email-address"
            textContentType="emailAddress"
            value={email}
            onChangeText={setEmail}
            onSubmitEditing={sendCode}
            style={styles.input}
          />
          <Body muted>We’ll email you a 6-digit code. Use {hint}.</Body>
          <Button label={busy ? 'Sending…' : 'Email me a code'} onPress={sendCode} disabled={busy || !email.includes('@')} />
        </Card>
      ) : (
        <Card>
          <H2>Check your email</H2>
          <Body>We sent a 6-digit code to {email.trim().toLowerCase()}. It works for 10 minutes.</Body>
          <TextInput
            accessibilityLabel="6-digit code"
            placeholder="123456"
            placeholderTextColor={colors.muted}
            keyboardType="number-pad"
            textContentType="oneTimeCode"
            autoComplete="one-time-code"
            maxLength={6}
            value={code}
            onChangeText={(t) => setCode(t.replace(/\D/g, ''))}
            onSubmitEditing={checkCode}
            style={[styles.input, styles.code]}
          />
          <Button label={busy ? 'Checking…' : 'Sign in'} onPress={checkCode} disabled={busy || code.length !== 6} />
          <Button label="Use a different email" variant="secondary" onPress={() => (setStep('email'), setError(null))} disabled={busy} />
          <Button label="Send a new code" variant="secondary" onPress={sendCode} disabled={busy} />
        </Card>
      )}

      {error ? (
        <Text accessibilityRole="alert" style={styles.error}>
          {error}
        </Text>
      ) : null}

      <Card>
        <H2>What signing in means</H2>
        <Body muted>
          Your email only proves you’re a student here. It isn’t stored by the app or sent with anything you share:
          what you log stays on this phone, and anything you choose to share stays anonymous.
        </Body>
      </Card>
    </Screen>
  );
}

const styles = StyleSheet.create({
  input: {
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 10,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 16,
    color: colors.text,
    backgroundColor: colors.card,
    marginVertical: 8,
  },
  code: { fontSize: 24, letterSpacing: 8, textAlign: 'center' },
  error: { color: colors.care, fontSize: 15, marginHorizontal: 4, marginBottom: 12 },
});
