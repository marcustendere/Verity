import { Stack } from 'expo-router';
import { StatusBar } from 'expo-status-bar';
import { colors } from '../src/theme';

export default function RootLayout() {
  return (
    <>
      <StatusBar style="light" />
      <Stack screenOptions={{ headerStyle: { backgroundColor: colors.navy900 }, headerTintColor: colors.white, contentStyle: { backgroundColor: colors.sand50 } }}>
        <Stack.Screen name="(tabs)" options={{ headerShown: false }} />
        <Stack.Screen name="caseworker" options={{ title: 'Scam Caseworker' }} />
        <Stack.Screen name="rescue/[slug]" options={{ title: 'Payment Rescue' }} />
      </Stack>
    </>
  );
}
