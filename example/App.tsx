import { StatusBar } from 'expo-status-bar';
import * as Signer from '@secure-signing/react-native';
import { parsePayoutApprovalPayload, type ParsedPayoutApproval } from '@secure-signing/server/payload';
import { useState } from 'react';
import { Button, Platform, SafeAreaView, ScrollView, StyleSheet, Text, View } from 'react-native';

const SERVER = process.env.EXPO_PUBLIC_SERVER_URL ?? 'http://localhost:8787';
const KEY_ID = 'payout-approval-v1';
// Emulators/simulators have no secure hardware. NEVER enable this in production builds.
const ALLOW_SOFTWARE_KEY = __DEV__;

async function api(path: string, body: unknown) {
  const res = await fetch(`${SERVER}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer demo-session' },
    body: JSON.stringify(body),
  });
  const json = await res.json();
  if (!res.ok) throw new Error(`${path}: ${JSON.stringify(json)}`);
  return json;
}

function utf8ToBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  bytes.forEach((b) => (bin += String.fromCharCode(b)));
  return btoa(bin);
}

export default function App() {
  const [log, setLog] = useState<string[]>([]);
  const [pending, setPending] = useState<{ payoutId: string; payload: string; display: ParsedPayoutApproval } | null>(null);
  const say = (line: string) => {
    console.log(`[example] ${line}`); // mirrored to the Metro terminal for device testing
    setLog((l) => [`${new Date().toLocaleTimeString()} ${line}`, ...l].slice(0, 50));
  };

  const guard = (fn: () => Promise<void>) => async () => {
    try {
      await fn();
    } catch (e) {
      if (Signer.isSecureSignerError(e)) say(`✗ ${e.code}${e.platformCode ? ` (${e.platformCode})` : ''}: ${e.message}`);
      else say(`✗ ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const capabilities = guard(async () => {
    say(`available: ${await Signer.isAvailable()}`);
    say(JSON.stringify(await Signer.getCapabilities()));
  });

  const enroll = guard(async () => {
    const { challenge } = await api('/enroll/challenge', { keyId: KEY_ID });
    const info = await Signer.createKey({
      keyId: KEY_ID,
      authPolicy: 'biometry-current-set',
      hardware: 'strongbox-preferred',
      attestationChallenge: challenge,
      allowNonHardwareKey: ALLOW_SOFTWARE_KEY,
    });
    say(`key created: ${info.securityLevel}, hardwareBacked=${String(info.hardwareBacked)}`);
    await api('/enroll', { keyId: KEY_ID, publicKey: info.publicKey, platform: Platform.OS, attestation: info.attestation });
    say('enrolled with server');
  });

  const requestPayout = guard(async () => {
    const { payoutId, payload } = await api('/payouts', { amountMinor: '12500000', currency: 'NGN', destination: 'acct_demo_01' });
    // Display what will be signed by parsing the exact bytes, never separate API fields.
    setPending({ payoutId, payload, display: parsePayoutApprovalPayload(payload) });
    say(`payout ${payoutId} pending approval`);
  });

  const approve = guard(async () => {
    if (!pending) return;
    const { display } = pending;
    const amount = (Number(display.amountMinor) / 100).toLocaleString();
    const result = await Signer.sign({
      keyId: KEY_ID,
      payload: pending.payload,
      promptTitle: 'Approve payout',
      promptMessage: `Send ${display.currency} ${amount} to ${display.destination}`,
    });
    await api(`/payouts/${pending.payoutId}/approve`, {
      keyId: result.keyId,
      payload: utf8ToBase64(pending.payload),
      signature: result.signature,
    });
    say(`✓ payout ${pending.payoutId} approved`);
    setPending(null);
  });

  const exportVector = guard(async () => {
    const info = await Signer.getKeyInfo(KEY_ID);
    if (!info) return say('no key');
    const payload = 'secure-signing/compat-vector\nhello';
    const { signature } = await Signer.sign({ keyId: KEY_ID, payload, promptMessage: 'Sign a test vector' });
    // Paste into packages/server/test/fixtures/device-vectors.json (public data only).
    console.log(JSON.stringify({ name: 'compat-hello', platform: `${Platform.OS}-${info.securityLevel}`, publicKey: info.publicKey, payload: utf8ToBase64(payload), signature, expect: 'valid' }));
    say('vector logged to Metro console');
  });

  const remove = guard(async () => {
    await Signer.deleteKey(KEY_ID);
    say('key deleted (revoke it on the server too)');
  });

  return (
    <SafeAreaView style={styles.root}>
      <StatusBar style="auto" />
      <Text style={styles.title}>@secure-signing/react-native</Text>
      <View style={styles.buttons}>
        <Button title="Capabilities" onPress={capabilities} />
        <Button title="Enroll device" onPress={enroll} />
        <Button title="Request payout" onPress={requestPayout} />
        <Button title="Delete key" onPress={remove} />
        <Button title="Export test vector" onPress={exportVector} />
      </View>
      {pending && (
        <View style={styles.card}>
          <Text style={styles.cardTitle}>Approve payout</Text>
          <Text>Amount: {pending.display.currency} {(Number(pending.display.amountMinor) / 100).toLocaleString()}</Text>
          <Text>To: {pending.display.destination}</Text>
          <Text>Expires: {pending.display.expiresAt}</Text>
          <Button title="Approve with biometrics" onPress={approve} />
        </View>
      )}
      <ScrollView style={styles.log}>
        {log.map((l, i) => (
          <Text key={i} style={styles.logLine}>{l}</Text>
        ))}
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, padding: 16 },
  title: { fontSize: 20, fontWeight: '600', marginVertical: 12 },
  buttons: { gap: 8 },
  card: { marginTop: 16, padding: 12, borderRadius: 8, borderWidth: 1, borderColor: '#ccc', gap: 4 },
  cardTitle: { fontWeight: '600' },
  log: { marginTop: 16 },
  logLine: { fontFamily: Platform.select({ ios: 'Menlo', default: 'monospace' }), fontSize: 12 },
});
