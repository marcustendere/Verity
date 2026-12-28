import { Linking, Pressable, Text, View } from 'react-native';
import { VERDICT_COPY, type Assessment } from '@verity/core';
import { verdictTone } from '@verity/ui';
import { colors, s } from './theme';

export function Button({ title, onPress, secondary, disabled }: { title: string; onPress: () => void; secondary?: boolean; disabled?: boolean }) {
  return (
    <Pressable accessibilityRole="button" accessibilityState={{ disabled }} disabled={disabled} onPress={onPress} style={[s.btn, secondary && s.btnSecondary, disabled && { opacity: 0.6 }]}>
      <Text style={secondary ? s.btnSecondaryText : s.btnText}>{title}</Text>
    </Pressable>
  );
}

export function Card({ children }: { children: React.ReactNode }) {
  return <View style={s.card}>{children}</View>;
}

export function OfficialLink({ url, label = 'Official guidance' }: { url: string; label?: string }) {
  return (
    <Text accessibilityRole="link" style={{ color: colors.teal700, fontWeight: '600' }} onPress={() => Linking.openURL(url)}>
      {label} ↗
    </Text>
  );
}

export function VerdictView({ a }: { a: Assessment }) {
  const t = verdictTone[a.verdict];
  const main = a.findings.filter((f) => f.strength !== 'context');
  return (
    <View style={{ gap: 12 }}>
      <View accessibilityRole="summary" style={[s.card, { backgroundColor: t.bg, borderColor: t.border }]}>
        <Text style={{ color: t.fg, fontWeight: '700', fontSize: 20 }}>{t.icon} {VERDICT_COPY[a.verdict].title}</Text>
        <Text style={[s.body, { color: t.fg }]}>{a.summary}</Text>
        <Text style={{ color: t.fg, fontSize: 13 }}>Confidence {a.confidence} · potential impact {a.severity} · checked on this device</Text>
      </View>
      <Card>
        <Text style={s.h2}>What to do next</Text>
        {a.recommendedActions.map((x) => (
          <View key={x.title} style={{ gap: 2, marginBottom: 8 }}>
            <Text style={[s.body, { fontWeight: '700' }]}>{x.title}</Text>
            <Text style={s.muted}>{x.description}</Text>
            {x.phone && <Text style={{ color: colors.teal700, fontWeight: '700' }} onPress={() => Linking.openURL(`tel:${x.phone!.replace(/\s/g, '')}`)}>Call {x.phone}</Text>}
            {x.officialUrl && <OfficialLink url={x.officialUrl} />}
          </View>
        ))}
      </Card>
      <Card>
        <Text style={s.h2}>What we found</Text>
        {main.length === 0 && <Text style={s.muted}>No warning signs found in what you shared.</Text>}
        {main.map((f) => (
          <View key={f.findingId} style={{ marginBottom: 8 }}>
            <Text style={[s.body, { fontWeight: '700' }]}>{f.title}</Text>
            <Text style={s.muted}>{f.description}</Text>
            <Text style={[s.muted, { fontSize: 12 }]}>{f.assertion} · {f.reliability} reliability · {f.ruleVersion}</Text>
          </View>
        ))}
      </Card>
      <Card>
        <Text style={s.h2}>Limitations</Text>
        {[...a.notChecked, ...a.limitations].map((l) => <Text key={l} style={s.muted}>• {l}</Text>)}
        <Text style={[s.muted, { fontSize: 12 }]}>Risk index {a.riskScore}/100 is a heuristic for sorting, not a probability.</Text>
      </Card>
    </View>
  );
}
