import { useEffect, useState } from 'react';
import { ActivityIndicator, ScrollView, Text } from 'react-native';
import { OFFICIAL_ADVISORIES, type Advisory } from '@verity/core';
import { Card, OfficialLink } from '../../src/components';
import { s } from '../../src/theme';

const WEB = process.env.EXPO_PUBLIC_WEB_URL;

export default function Radar() {
  const [items, setItems] = useState<Advisory[] | null>(null);
  const [offline, setOffline] = useState(false);
  useEffect(() => {
    if (!WEB) {
      setItems(OFFICIAL_ADVISORIES);
      return;
    }
    fetch(`${WEB}/api/v1/radar?region=GB`)
      .then((r) => r.json())
      .then((d: { advisories: Advisory[] }) => setItems(d.advisories))
      .catch(() => {
        setOffline(true);
        setItems(OFFICIAL_ADVISORIES);
      });
  }, []);
  return (
    <ScrollView style={s.screen} contentContainerStyle={s.content}>
      <Text style={s.h1}>Scam Radar</Text>
      {(offline || !WEB) && <Text style={s.muted}>Showing the official guidance bundled with the app{offline ? ' (could not reach VERITY)' : ''}.</Text>}
      {!items && <ActivityIndicator accessibilityLabel="Loading advisories" />}
      {items?.map((a) => (
        <Card key={a.id}>
          <Text style={[s.muted, { fontWeight: '700' }]}>{a.isDemo ? 'DEMO DATA — not real' : 'Official source'} · {a.sourceName}</Text>
          <Text style={s.h2}>{a.title}</Text>
          <Text style={s.body}>{a.body}</Text>
          {a.sourceUrl && <OfficialLink url={a.sourceUrl} label="Read the source" />}
        </Card>
      ))}
    </ScrollView>
  );
}
