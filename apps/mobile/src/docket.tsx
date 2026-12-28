import { Linking, Share, Text, View } from 'react-native';
import { router } from 'expo-router';
import { buildDocket, docketToMarkdown, type Assessment, type InputType } from '@verity/core';
import { verdictTone } from '@verity/ui';
import { Button } from './components';
import { colors, s } from './theme';

/**
 * Case Docket card for mobile: same pure builder as the web, so the reference,
 * band, evidence and next steps match exactly. Share sends the Markdown docket
 * through the system share sheet (Mail, Messages, Notes → PDF on iOS/Android).
 */
export function CaseDocketView({ a, checkId, inputType, onSaveToCase, saved }: { a: Assessment; checkId: string; inputType: InputType; onSaveToCase?: () => void; saved?: boolean }) {
  const d = buildDocket(a, { checkId, inputType });
  const t = verdictTone[a.verdict];
  const fmt = (iso: string) => new Date(iso).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
  return (
    <View style={[s.card, { gap: 12 }]} accessibilityLabel={`Case Docket ${d.reference}: ${d.band.label}`}>
      <View style={{ flexDirection: 'row', flexWrap: 'wrap', justifyContent: 'space-between', gap: 8, borderBottomWidth: 1, borderStyle: 'dashed', borderColor: colors.slate200, paddingBottom: 8 }}>
        <View style={{ flexShrink: 1 }}>
          <Text style={[s.muted, { fontSize: 12, letterSpacing: 1 }]}>CASE DOCKET</Text>
          <Text accessibilityRole="header" style={[s.h2, { marginBottom: 0 }]}>{d.band.label}</Text>
        </View>
        <View>
          <Text style={[s.muted, { fontSize: 12 }]}>Ref <Text style={{ fontWeight: '700', color: colors.ink }}>{d.reference}</Text></Text>
          <Text style={[s.muted, { fontSize: 12 }]}>{fmt(d.issuedAt)} · {d.inputLabel}</Text>
        </View>
      </View>
      <View style={{ backgroundColor: t.bg, borderColor: t.border, borderWidth: 1, borderRadius: 12, padding: 10, flexDirection: 'row', gap: 8 }}>
        <Text style={{ color: t.fg }}>{t.icon}</Text>
        <Text style={{ color: t.fg, flexShrink: 1 }}>{d.band.description}</Text>
      </View>
      {d.statusNote && <Text accessibilityRole="text" style={s.muted}>{d.statusNote}</Text>}
      <Text style={s.body}>{d.summary}</Text>
      <Text style={s.h2}>Key evidence</Text>
      {d.evidence.length === 0 && <Text style={s.muted}>No warning signs found in what you shared.</Text>}
      {d.evidence.map((e) => (
        <View key={e.title + e.observed} style={{ borderLeftWidth: 3, borderColor: colors.slate200, paddingLeft: 8 }}>
          <Text style={[s.body, { fontWeight: '700' }]}>{e.title}</Text>
          <Text style={[s.muted, { fontSize: 12 }]}>{e.source} · {e.status} · {e.freshness.toLowerCase()} · {fmt(e.observed)}</Text>
        </View>
      ))}
      <Text style={s.h2}>What we checked</Text>
      {d.checked.map((c) => <Text key={c} style={s.muted}>• {c}</Text>)}
      <Text style={s.h2}>What we didn&apos;t check</Text>
      {(d.notChecked.length ? d.notChecked : ['Nothing further to note.']).map((c) => <Text key={c} style={s.muted}>• {c}</Text>)}
      <Text style={s.h2}>Recommended next steps</Text>
      {d.nextSteps.map((x, i) => (
        <View key={x.title} style={{ gap: 2 }}>
          <Text style={[s.body, { fontWeight: '700' }]}>{i + 1}. {x.title}</Text>
          <Text style={s.muted}>{x.description}</Text>
          {x.phone && <Text accessibilityRole="link" style={{ color: colors.teal700, fontWeight: '700' }} onPress={() => Linking.openURL(`tel:${x.phone!.replace(/\s/g, '')}`)}>Call {x.phone}</Text>}
        </View>
      ))}
      <View style={{ gap: 8 }}>
        {onSaveToCase && <Button title={saved ? 'Saved to this device' : 'Save to case'} secondary disabled={saved} onPress={onSaveToCase} />}
        <Button title="Share / export docket" secondary onPress={() => { void Share.share({ title: `VERITY Case Docket ${d.reference}`, message: docketToMarkdown(d) }); }} />
        <Button title="Start Caseworker" onPress={() => router.push('/caseworker')} />
      </View>
      <Text style={[s.muted, { fontSize: 12 }]}>{d.disclaimer}</Text>
    </View>
  );
}
