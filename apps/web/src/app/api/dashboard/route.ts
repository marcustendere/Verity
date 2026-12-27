import { radarAdvisories } from '@verity/core';
import { route } from '@/lib/api';
import { serverEnv } from '@/lib/env';

export const GET = route(async ({ actor, repo }) => {
  const [checks, incidents, family, settings] = await Promise.all([repo.listChecks(5), repo.listIncidents(), repo.getFamily(), repo.getSettings()]);
  const familyAlerts = family.members.filter((m) => (m.highRiskChecks30d ?? 0) > 0).map((m) => ({ name: m.displayName, count: m.highRiskChecks30d, lastAt: m.lastHighRiskAt }));
  return {
    mode: actor.mode,
    settings,
    recentChecks: checks,
    openIncidents: incidents.filter((i) => i.status !== 'resolved').slice(0, 5),
    family: { hasGroup: !!family.ownedGroup, members: family.members.length, pendingInvites: family.invitations.filter((i) => !i.acceptedAt && !i.revokedAt).length, alerts: familyAlerts, sharingWith: family.memberships.length },
    advisories: radarAdvisories({ includeDemo: serverEnv().mode === 'demo' }).slice(0, 3),
  };
}, { auth: 'create' });
