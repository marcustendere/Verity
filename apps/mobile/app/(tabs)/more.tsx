import { useRouter } from 'expo-router';
import { Alert, ScrollView, Text } from 'react-native';
import { LEARN_ARTICLES } from '@verity/core';
import { Button, Card, OfficialLink } from '../../src/components';
import { clearLocalChecks } from '../../src/storage';
import { s } from '../../src/theme';

export default function More() {
  const router = useRouter();
  return (
    <ScrollView style={s.screen} contentContainerStyle={s.content}>
      <Text style={s.h1}>More</Text>
      <Button title="Scam Caseworker" onPress={() => router.push('/caseworker')} />
      <Text style={s.h2}>Learn the signs</Text>
      {LEARN_ARTICLES.map((a) => (
        <Card key={a.slug}>
          <Text style={s.h2}>{a.title}</Text>
          <Text style={s.muted}>{a.summary}</Text>
          {a.checklist.map((c) => <Text key={c} style={s.body}>☐ {c}</Text>)}
        </Card>
      ))}
      <Card>
        <Text style={s.h2}>Privacy</Text>
        <Text style={s.muted}>Checks run on this device. Saved history stays on this phone. Incidents, Evidence Vault and Family protection are in the VERITY web app in this version.</Text>
        {process.env.EXPO_PUBLIC_WEB_URL ? <OfficialLink url={process.env.EXPO_PUBLIC_WEB_URL} label="Open VERITY web" /> : null}
        <Button title="Delete on-device history" secondary onPress={() => Alert.alert('Delete history?', 'This removes saved checks from this phone.', [{ text: 'Cancel', style: 'cancel' }, { text: 'Delete', style: 'destructive', onPress: () => clearLocalChecks() }])} />
      </Card>
    </ScrollView>
  );
}
