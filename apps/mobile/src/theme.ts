import { StyleSheet } from 'react-native';
import { colors, radius, space } from '@verity/ui';

export { colors, radius, space };

export const s = StyleSheet.create({
  screen: { flex: 1, backgroundColor: colors.sand50 },
  content: { padding: space.md, paddingBottom: space.xxl, gap: space.md },
  h1: { fontSize: 26, fontWeight: '700', color: colors.navy900 },
  h2: { fontSize: 19, fontWeight: '700', color: colors.navy900, marginBottom: 6 },
  body: { fontSize: 16, lineHeight: 23, color: colors.ink },
  muted: { fontSize: 14, lineHeight: 20, color: colors.slate600 },
  card: { backgroundColor: colors.white, borderRadius: radius.lg, borderWidth: 1, borderColor: colors.slate200, padding: space.md, gap: 8 },
  btn: { backgroundColor: colors.teal700, borderRadius: radius.md, paddingVertical: 14, paddingHorizontal: 18, alignItems: 'center', minHeight: 48, justifyContent: 'center' },
  btnText: { color: colors.white, fontWeight: '700', fontSize: 16 },
  btnSecondary: { backgroundColor: colors.white, borderWidth: 1, borderColor: colors.slate300 },
  btnSecondaryText: { color: colors.navy800, fontWeight: '700', fontSize: 16 },
  input: { backgroundColor: colors.white, borderWidth: 1, borderColor: colors.slate300, borderRadius: radius.md, padding: 12, fontSize: 16, color: colors.ink, minHeight: 48 },
  chip: { borderWidth: 1, borderColor: colors.slate300, borderRadius: radius.pill, paddingVertical: 8, paddingHorizontal: 14, backgroundColor: colors.white },
  chipActive: { backgroundColor: colors.navy800, borderColor: colors.navy800 },
  badge: { alignSelf: 'flex-start', borderRadius: radius.pill, paddingVertical: 3, paddingHorizontal: 8, borderWidth: 1 },
});
