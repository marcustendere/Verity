import { useState } from 'react';
import { Linking, Pressable, ScrollView, Text, View } from 'react-native';
import { answerQuestion, buildActionPlan, newId, nextQuestion, progress, SCENARIO_LABELS, startSession, type ActionPlan, type CaseworkerState, type Scenario } from '@verity/core';
import { Button, Card, OfficialLink } from '../src/components';
import { colors, s } from '../src/theme';

const PRIORITY = { now: 'Do this now', today: 'Today', this_week: 'This week' } as const;

export default function Caseworker() {
  const [state, setState] = useState<CaseworkerState | null>(null);
  const [selected, setSelected] = useState<string[]>([]);
  const [plan, setPlan] = useState<ActionPlan | null>(null);
  const q = state ? nextQuestion(state) : null;

  function next() {
    if (!state || !q || !selected.length) return;
    const st = answerQuestion(state, { questionId: q.id, value: q.kind === 'single' ? selected[0]! : selected });
    setSelected([]);
    setState(st);
    if (!nextQuestion(st)) setPlan(buildActionPlan(st));
  }

  return (
    <ScrollView style={s.screen} contentContainerStyle={s.content}>
      {!state && (
        <>
          <Text style={s.h1}>What happened?</Text>
          {(Object.keys(SCENARIO_LABELS) as Scenario[]).map((sc) => (
            <Pressable key={sc} accessibilityRole="button" onPress={() => setState(startSession({ sessionId: newId(), scenario: sc }))}>
              <Card><Text style={s.h2}>{SCENARIO_LABELS[sc].title}</Text><Text style={s.muted}>{SCENARIO_LABELS[sc].description}</Text></Card>
            </Pressable>
          ))}
        </>
      )}
      {state && q && (
        <Card>
          <Text style={s.muted}>Question {progress(state).answered + 1} of about {progress(state).total}</Text>
          <Text style={s.h2}>{q.prompt}</Text>
          {q.help && <Text style={s.muted}>{q.help}</Text>}
          {q.options.map((o) => {
            const on = selected.includes(o.value);
            return (
              <Pressable key={o.value} accessibilityRole={q.kind === 'single' ? 'radio' : 'checkbox'} accessibilityState={{ checked: on }}
                onPress={() => setSelected(q.kind === 'single' ? [o.value] : o.value === 'none' ? (on ? [] : ['none']) : on ? selected.filter((x) => x !== o.value) : [...selected.filter((x) => x !== 'none'), o.value])}
                style={[s.chip, { borderRadius: 12, paddingVertical: 12 }, on && { borderColor: colors.teal600, backgroundColor: colors.teal50 }]}>
                <Text style={s.body}>{on ? '◉ ' : '○ '}{o.label}</Text>
              </Pressable>
            );
          })}
          <Button title="Next" onPress={next} disabled={!selected.length} />
        </Card>
      )}
      {plan && (
        <>
          <Card><Text style={s.h2}>{plan.headline}</Text><Text style={s.muted}>{plan.reassurance}</Text></Card>
          {plan.steps.map((st) => (
            <Card key={st.id}>
              <Text style={[s.muted, { fontWeight: '700' }]}>{PRIORITY[st.priority]}</Text>
              <Text style={s.h2}>{st.title}</Text>
              <Text style={s.body}>{st.detail}</Text>
              <View style={{ gap: 4 }}>
                {st.phone && <Text style={{ color: colors.teal700, fontWeight: '700' }} onPress={() => Linking.openURL(`tel:${st.phone!.replace(/\s/g, '')}`)}>Call {st.phone}</Text>}
                {st.officialUrl && <OfficialLink url={st.officialUrl} />}
              </View>
            </Card>
          ))}
          <Button title="Start again" secondary onPress={() => { setState(null); setPlan(null); }} />
        </>
      )}
    </ScrollView>
  );
}
