import { useState } from 'react';
import { KeyboardAvoidingView, Platform, Pressable, ScrollView, Switch, Text, TextInput, View } from 'react-native';
import { assess, LIMITS, newId, type Assessment, type InputType } from '@verity/core';
import { Button } from '../../src/components';
import { CaseDocketView } from '../../src/docket';
import { saveLocalCheck } from '../../src/storage';
import { s } from '../../src/theme';

const TYPES: { id: InputType; label: string; placeholder: string }[] = [
  { id: 'text', label: 'Message', placeholder: 'Paste the message here…' },
  { id: 'url', label: 'Link', placeholder: 'e.g. royalmail-redelivery.com' },
  { id: 'phone', label: 'Phone', placeholder: 'e.g. 07700 900123' },
  { id: 'email', label: 'Email', placeholder: 'Paste the email including the From line…' },
];

function redactPreview(t: string) {
  return t.replace(/\b(?:\d[ -]?){8,19}\b/g, '[number]').replace(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi, '[email]').replace(/\s+/g, ' ').slice(0, 140);
}

export default function Scan() {
  const [type, setType] = useState<InputType>('text');
  const [text, setText] = useState('');
  const [save, setSave] = useState(true);
  const [result, setResult] = useState<Assessment | null>(null);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run() {
    setError(null);
    if (!text.trim()) return setError('Paste or type something to check.');
    // The deterministic engine runs entirely on the device: nothing is uploaded.
    const a = assess(type, text);
    setResult(a);
    setSaved(false);
    if (save) await saveToCase(a);
  }

  async function saveToCase(a: Assessment) {
    await saveLocalCheck({ id: newId(), preview: redactPreview(text), verdict: a.verdict, summary: a.summary, createdAt: new Date().toISOString() });
    setSaved(true);
  }

  return (
    <KeyboardAvoidingView style={s.screen} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
      <ScrollView contentContainerStyle={s.content} keyboardShouldPersistTaps="handled">
        <Text style={s.h1}>Universal Scan</Text>
        <View style={{ flexDirection: 'row', flexWrap: 'wrap', gap: 8 }} accessibilityRole="tablist">
          {TYPES.map((t) => (
            <Pressable key={t.id} accessibilityRole="tab" accessibilityState={{ selected: type === t.id }} onPress={() => { setType(t.id); setResult(null); }} style={[s.chip, type === t.id && s.chipActive]}>
              <Text style={{ color: type === t.id ? '#fff' : '#11263F', fontWeight: '600' }}>{t.label}</Text>
            </Pressable>
          ))}
        </View>
        <TextInput
          accessibilityLabel={`${TYPES.find((t) => t.id === type)!.label} to check`}
          style={[s.input, type === 'text' || type === 'email' ? { minHeight: 140, textAlignVertical: 'top' } : null]}
          multiline={type === 'text' || type === 'email'}
          value={text}
          onChangeText={setText}
          maxLength={LIMITS.maxCheckChars}
          placeholder={TYPES.find((t) => t.id === type)!.placeholder}
          autoCapitalize="none"
          autoCorrect={false}
        />
        <View style={{ flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between' }}>
          <Text style={s.body}>Save to this device&apos;s history</Text>
          <Switch value={save} onValueChange={setSave} accessibilityLabel="Save to this device's history" />
        </View>
        {error && <Text accessibilityRole="alert" style={{ color: '#8E2A22' }}>{error}</Text>}
        <Button title="Check" onPress={run} />
        <Text style={s.muted}>QR and screenshot scanning are available in the web app in this version.</Text>
        {result && <CaseDocketView a={result} checkId={`device-${result.assessmentId}`} inputType={type} saved={saved} onSaveToCase={() => saveToCase(result)} />}
      </ScrollView>
    </KeyboardAvoidingView>
  );
}
