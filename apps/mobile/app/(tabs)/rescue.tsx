import { useRouter } from 'expo-router';
import { Linking, Pressable, ScrollView, Text } from 'react-native';
import { RESCUE_GUIDES } from '@verity/core';
import { Button, Card } from '../../src/components';
import { colors, s } from '../../src/theme';

export default function Rescue() {
  const router = useRouter();
  return (
    <ScrollView style={s.screen} contentContainerStyle={s.content}>
      <Text style={s.h1}>Payment Rescue</Text>
      <Card>
        <Text style={s.h2}>Money has left your account?</Text>
        <Text style={s.body}>Call your bank now on 159 or the number on your card. Never use a number from the scam message.</Text>
        <Button title="Call 159" onPress={() => Linking.openURL('tel:159')} />
      </Card>
      {RESCUE_GUIDES.map((g) => (
        <Pressable key={g.slug} accessibilityRole="button" onPress={() => router.push(`/rescue/${g.slug}`)}>
          <Card>
            <Text style={s.h2}>{g.title}</Text>
            <Text style={s.muted}>{g.summary}</Text>
            <Text style={{ color: colors.teal700, fontWeight: '600' }}>Open guide →</Text>
          </Card>
        </Pressable>
      ))}
      <Button title="Get a tailored plan" secondary onPress={() => router.push('/caseworker')} />
    </ScrollView>
  );
}
