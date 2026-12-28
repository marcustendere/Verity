import { useFocusEffect, useRouter } from 'expo-router';
import { useCallback, useState } from 'react';
import { ScrollView, Text, View } from 'react-native';
import { VERDICT_COPY } from '@verity/core';
import { Button, Card } from '../../src/components';
import { listLocalChecks, type LocalCheck } from '../../src/storage';
import { colors, s } from '../../src/theme';

export default function Home() {
  const router = useRouter();
  const [checks, setChecks] = useState<LocalCheck[]>([]);
  useFocusEffect(useCallback(() => { listLocalChecks().then(setChecks); }, []));
  return (
    <ScrollView style={s.screen} contentContainerStyle={s.content}>
      <View style={[s.card, { backgroundColor: colors.navy900, borderColor: colors.navy900 }]}>
        <Text style={[s.h1, { color: colors.white }]}>Check it before you trust it.</Text>
        <Text style={[s.body, { color: '#d6e2ee' }]}>Paste a message, link or number. VERITY explains the evidence and what to do next — on your device.</Text>
        <Button title="Check something suspicious" onPress={() => router.push('/scan')} />
        <Button title="I think I've been scammed" secondary onPress={() => router.push('/caseworker')} />
      </View>
      <Card>
        <Text style={s.h2}>Recent checks (this device)</Text>
        {checks.length === 0 ? <Text style={s.muted}>No checks yet. Checks you save stay on this phone.</Text> : checks.slice(0, 5).map((c) => (
          <View key={c.id} style={{ paddingVertical: 6, borderBottomWidth: 1, borderBottomColor: colors.slate100 }}>
            <Text numberOfLines={1} style={s.body}>{c.preview}</Text>
            <Text style={s.muted}>{VERDICT_COPY[c.verdict].title} · {new Date(c.createdAt).toLocaleString('en-GB')}</Text>
          </View>
        ))}
      </Card>
    </ScrollView>
  );
}
