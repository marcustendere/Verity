import { useLocalSearchParams } from 'expo-router';
import { Linking, ScrollView, Text } from 'react-native';
import { rescueGuide, rescueSources, resource } from '@verity/core';
import { Card, OfficialLink } from '../../src/components';
import { colors, s } from '../../src/theme';

export default function RescueGuide() {
  const { slug } = useLocalSearchParams<{ slug: string }>();
  const g = rescueGuide(String(slug));
  if (!g) return <Text style={[s.body, { padding: 16 }]}>Guide not found.</Text>;
  return (
    <ScrollView style={s.screen} contentContainerStyle={s.content}>
      <Text style={s.h1}>{g.title}</Text>
      <Text style={[s.body, { color: colors.warningFg }]}>{g.timeCritical}</Text>
      {g.steps.map((st, i) => {
        const r = st.resourceId ? resource(st.resourceId) : null;
        return (
          <Card key={st.title}>
            <Text style={s.h2}>{i + 1}. {st.title}</Text>
            <Text style={s.body}>{st.detail}</Text>
            {r?.phone && <Text style={{ color: colors.teal700, fontWeight: '700' }} onPress={() => Linking.openURL(`tel:${r.phone!.replace(/\s/g, '')}`)}>Call {r.phone}</Text>}
            {r && <OfficialLink url={r.url} label={r.name} />}
          </Card>
        );
      })}
      <Card>
        <Text style={s.h2}>Key facts</Text>
        {g.keyFacts.map((f) => <Text key={f} style={s.muted}>• {f}</Text>)}
      </Card>
      <Card>
        <Text style={s.h2}>Sources (checked {g.verifiedOn})</Text>
        {rescueSources(g).map((r) => <OfficialLink key={r.id} url={r.url} label={r.name} />)}
      </Card>
    </ScrollView>
  );
}
