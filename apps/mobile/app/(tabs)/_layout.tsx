import { Tabs } from 'expo-router';
import { Text, type ColorValue } from 'react-native';
import { colors } from '../../src/theme';

const icon = (glyph: string) => ({ color }: { color: ColorValue }) => <Text style={{ color, fontSize: 18 }}>{glyph}</Text>;

export default function TabsLayout() {
  return (
    <Tabs screenOptions={{ headerStyle: { backgroundColor: colors.navy900 }, headerTintColor: colors.white, tabBarActiveTintColor: colors.teal700, tabBarInactiveTintColor: colors.slate600 }}>
      <Tabs.Screen name="index" options={{ title: 'Home', tabBarIcon: icon('⌂') }} />
      <Tabs.Screen name="scan" options={{ title: 'Scan', tabBarIcon: icon('🔍'), tabBarAccessibilityLabel: 'Check something suspicious' }} />
      <Tabs.Screen name="rescue" options={{ title: 'Rescue', tabBarIcon: icon('🛟') }} />
      <Tabs.Screen name="radar" options={{ title: 'Radar', tabBarIcon: icon('📡') }} />
      <Tabs.Screen name="more" options={{ title: 'More', tabBarIcon: icon('☰') }} />
    </Tabs>
  );
}
