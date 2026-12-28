import AsyncStorage from '@react-native-async-storage/async-storage';
import type { Assessment } from '@verity/core';

/**
 * ON-DEVICE history (labelled as such in the UI). Stores only a redacted
 * preview and the result; never synced unless a backend is configured.
 */
export interface LocalCheck {
  id: string;
  preview: string;
  verdict: Assessment['verdict'];
  summary: string;
  createdAt: string;
}
const KEY = 'verity.localChecks.v1';

export async function listLocalChecks(): Promise<LocalCheck[]> {
  try {
    return JSON.parse((await AsyncStorage.getItem(KEY)) ?? '[]') as LocalCheck[];
  } catch {
    return [];
  }
}
export async function saveLocalCheck(c: LocalCheck) {
  const all = [c, ...(await listLocalChecks())].slice(0, 50);
  await AsyncStorage.setItem(KEY, JSON.stringify(all));
}
export async function clearLocalChecks() {
  await AsyncStorage.removeItem(KEY);
}
