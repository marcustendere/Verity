import { z } from 'zod';

/**
 * Shared request/response contracts (docs/API_CONTRACTS.md).
 * Validated on the server for every request and used by web + mobile clients.
 */

export const LIMITS = {
  maxCheckChars: 20_000,
  maxNoteChars: 5_000,
  maxTitleChars: 140,
  maxSummaryChars: 2_000,
  maxEvidenceBytes: 10 * 1024 * 1024,
  maxEvidencePerUserBytes: 100 * 1024 * 1024,
} as const;

export const InputTypeSchema = z.enum(['text', 'url', 'phone', 'email', 'image']);
export type InputType = z.infer<typeof InputTypeSchema>;

export const VerdictSchema = z.enum([
  'likely_malicious',
  'suspicious',
  'unclear',
  'no_significant_indicators',
]);
export type Verdict = z.infer<typeof VerdictSchema>;

/** Non-probabilistic band. Never displayed as a percentage. */
export const ScoreBandSchema = z.enum(['high', 'elevated', 'low', 'minimal']);
export type ScoreBand = z.infer<typeof ScoreBandSchema>;

export const StrengthSchema = z.enum(['strong', 'meaningful', 'weak', 'context']);
export type Strength = z.infer<typeof StrengthSchema>;

export const ReliabilitySchema = z.enum(['high', 'medium', 'low']);
export type Reliability = z.infer<typeof ReliabilitySchema>;

export const EvidenceTypeSchema = z.enum([
  'url',
  'domain',
  'text',
  'phone',
  'email',
  'payment',
  'provider',
  'input',
]);

export const EvidenceSchema = z.object({
  id: z.string(),
  type: EvidenceTypeSchema,
  label: z.string(),
  detail: z.string(),
  strength: StrengthSchema,
  source: z.string(),
  observedAt: z.string(),
  reliability: ReliabilitySchema,
  /** Defanged, display-safe indicator (never clickable). */
  indicator: z.string().optional(),
});
export type Evidence = z.infer<typeof EvidenceSchema>;

export const RecommendedActionSchema = z.object({
  priority: z.number().int().min(1).max(3),
  title: z.string(),
  description: z.string(),
  officialUrl: z.string().url().optional(),
  phone: z.string().optional(),
  internalHref: z.string().optional(),
});
export type RecommendedAction = z.infer<typeof RecommendedActionSchema>;

export const ExtractedIndicatorsSchema = z.object({
  urls: z.array(z.string()),
  domains: z.array(z.string()),
  emails: z.array(z.string()),
  phones: z.array(z.string()),
  paymentHandles: z.array(z.string()),
});
export type ExtractedIndicators = z.infer<typeof ExtractedIndicatorsSchema>;

export const AssessmentSchema = z.object({
  verdict: VerdictSchema,
  scoreBand: ScoreBandSchema,
  /** Internal heuristic sort key. NON-PROBABILISTIC. Never shown to users. */
  sortingScore: z.number(),
  summary: z.string(),
  evidence: z.array(EvidenceSchema),
  limitations: z.array(z.string()),
  checked: z.array(z.string()),
  notChecked: z.array(z.string()),
  recommendedActions: z.array(RecommendedActionSchema),
  indicators: ExtractedIndicatorsSchema,
  rulesetVersion: z.string(),
  assessedAt: z.string(),
  explanationSource: z.enum(['deterministic', 'ai_assisted']),
});
export type Assessment = z.infer<typeof AssessmentSchema>;

export const CheckRequestSchema = z.object({
  inputType: InputTypeSchema,
  content: z.string().trim().min(1, 'Paste or type something to check.').max(LIMITS.maxCheckChars),
  consentToStore: z.boolean().optional().default(false),
  incidentId: z.string().uuid().optional(),
});
export type CheckRequest = z.input<typeof CheckRequestSchema>;

export const CheckResponseSchema = AssessmentSchema.extend({
  checkId: z.string(),
  stored: z.boolean(),
});
export type CheckResponse = z.infer<typeof CheckResponseSchema>;

export const CheckRecordSchema = z.object({
  id: z.string(),
  ownerId: z.string(),
  incidentId: z.string().nullable(),
  inputType: InputTypeSchema,
  redactedInput: z.string(),
  verdict: VerdictSchema,
  scoreBand: ScoreBandSchema,
  explanation: AssessmentSchema,
  createdAt: z.string(),
});
export type CheckRecord = z.infer<typeof CheckRecordSchema>;

// ---------- Incidents ----------
export const IncidentTypeSchema = z.enum([
  'phishing_message',
  'bank_transfer_fraud',
  'card_fraud',
  'crypto_fraud',
  'account_takeover',
  'identity_theft',
  'remote_access',
  'purchase_scam',
  'other',
]);
export type IncidentType = z.infer<typeof IncidentTypeSchema>;
export const IncidentStatusSchema = z.enum(['open', 'monitoring', 'resolved']);
export const SeveritySchema = z.enum(['low', 'medium', 'high', 'critical']);

export const IncidentSchema = z.object({
  id: z.string(),
  ownerId: z.string(),
  title: z.string(),
  incidentType: IncidentTypeSchema,
  status: IncidentStatusSchema,
  severity: SeveritySchema,
  summary: z.string(),
  createdAt: z.string(),
  updatedAt: z.string(),
});
export type Incident = z.infer<typeof IncidentSchema>;

export const CreateIncidentSchema = z.object({
  title: z.string().trim().min(3, 'Give the incident a short title.').max(LIMITS.maxTitleChars),
  incidentType: IncidentTypeSchema,
  summary: z.string().trim().max(LIMITS.maxSummaryChars).optional(),
  severity: SeveritySchema.optional(),
  fromCheckId: z.string().optional(),
});
export const UpdateIncidentSchema = z
  .object({
    title: z.string().trim().min(3).max(LIMITS.maxTitleChars).optional(),
    status: IncidentStatusSchema.optional(),
    severity: SeveritySchema.optional(),
    summary: z.string().trim().max(LIMITS.maxSummaryChars).optional(),
  })
  .refine((v) => Object.keys(v).length > 0, 'Nothing to update.');

export const IncidentEventTypeSchema = z.enum([
  'created',
  'note',
  'status_changed',
  'evidence_added',
  'evidence_deleted',
  'check_linked',
  'action_recorded',
  'caseworker_plan',
  'exported',
  'updated',
]);
export const IncidentEventSchema = z.object({
  id: z.string(),
  incidentId: z.string(),
  actorId: z.string(),
  eventType: IncidentEventTypeSchema,
  details: z.record(z.string(), z.unknown()),
  createdAt: z.string(),
});
export type IncidentEvent = z.infer<typeof IncidentEventSchema>;

export const AddIncidentEventSchema = z.object({
  eventType: z.enum(['note', 'action_recorded']),
  text: z.string().trim().min(1, 'Write something first.').max(LIMITS.maxNoteChars),
});

export const EvidenceItemSchema = z.object({
  id: z.string(),
  ownerId: z.string(),
  incidentId: z.string(),
  fileName: z.string(),
  storagePath: z.string(),
  mediaType: z.string(),
  fileSize: z.number(),
  sha256: z.string(),
  createdAt: z.string(),
  deletedAt: z.string().nullable(),
});
export type EvidenceItem = z.infer<typeof EvidenceItemSchema>;

// ---------- Radar ----------
export const SourceQualitySchema = z.enum(['official', 'reputable', 'unverified', 'demo']);
export const AdvisorySchema = z.object({
  id: z.string(),
  title: z.string(),
  body: z.string(),
  region: z.string(),
  channel: z.enum(['sms', 'email', 'phone', 'social', 'web', 'messaging', 'post', 'any']),
  affectedBrand: z.string().nullable(),
  indicators: z.array(z.string()),
  sourceName: z.string(),
  sourceUrl: z.string().url().nullable(),
  sourceQuality: SourceQualitySchema,
  publishedAt: z.string().nullable(),
  retrievedAt: z.string(),
  expiresAt: z.string().nullable(),
  status: z.enum(['active', 'expired', 'under_review']),
  isDemo: z.boolean(),
});
export type Advisory = z.infer<typeof AdvisorySchema>;

// ---------- Family ----------
export const FamilyScopeSchema = z.enum(['high_risk_alerts', 'incident_status']);
export type FamilyScope = z.infer<typeof FamilyScopeSchema>;
export const FamilyRoleSchema = z.enum(['owner', 'guardian', 'member']);

export const CreateFamilyGroupSchema = z.object({
  name: z.string().trim().min(2).max(60),
});
export const CreateInvitationSchema = z.object({
  inviteeLabel: z.string().trim().min(1, 'Who is this invitation for?').max(60),
  role: z.enum(['guardian', 'member']),
  scopes: z.array(FamilyScopeSchema).min(1, 'Choose at least one thing to share.'),
});
export const AcceptInvitationSchema = z.object({
  token: z.string().min(20).max(200),
  consent: z.literal(true, { message: 'You must agree before joining.' }),
});

// ---------- Settings ----------
export const SettingsSchema = z.object({
  displayName: z.string().trim().max(60),
  locale: z.string().max(10),
  storeChecks: z.boolean(),
  retentionDays: z.union([z.literal(30), z.literal(90), z.literal(365)]),
  notifyHighRisk: z.boolean(),
  notifyRadar: z.boolean(),
  onboarded: z.boolean(),
});
export type Settings = z.infer<typeof SettingsSchema>;
export const UpdateSettingsSchema = SettingsSchema.partial();

export const DEFAULT_SETTINGS: Settings = {
  displayName: '',
  locale: 'en-GB',
  storeChecks: true,
  retentionDays: 90,
  notifyHighRisk: true,
  notifyRadar: false,
  onboarded: false,
};

// ---------- Errors ----------
export const ApiErrorSchema = z.object({
  error: z.object({
    code: z.string(),
    message: z.string(),
    correlationId: z.string(),
    fields: z.record(z.string(), z.array(z.string())).optional(),
  }),
});
export type ApiError = z.infer<typeof ApiErrorSchema>;
