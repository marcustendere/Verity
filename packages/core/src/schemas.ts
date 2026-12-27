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

/** Framework v2 verdict states. `unable_to_assess` is an explicit abstention. */
export const VerdictSchema = z.enum(['no_known_threat', 'suspicious', 'high_risk', 'confirmed_threat', 'unable_to_assess']);
export type Verdict = z.infer<typeof VerdictSchema>;

export const AssessmentStatusSchema = z.enum(['completed', 'provisional', 'unable_to_assess']);
export type AssessmentStatus = z.infer<typeof AssessmentStatusSchema>;
export const ConfidenceSchema = z.enum(['low', 'medium', 'high']);
export type Confidence = z.infer<typeof ConfidenceSchema>;
export const SeveritySchemaV2 = z.enum(['low', 'moderate', 'high', 'critical']);
export type ImpactSeverity = z.infer<typeof SeveritySchemaV2>;
export const FreshnessSchema = z.enum(['current', 'ageing', 'stale']);
export type Freshness = z.infer<typeof FreshnessSchema>;
export const FindingCategorySchema = z.enum(['impersonation', 'credential_harvesting', 'payment_pressure', 'malware', 'other']);
export type FindingCategory = z.infer<typeof FindingCategorySchema>;
/** Epistemic status: observations, inferences, allegations and verified facts are kept distinct. */
export const AssertionKindSchema = z.enum(['observation', 'inference', 'allegation', 'verified']);
export type AssertionKind = z.infer<typeof AssertionKindSchema>;

export const StrengthSchema = z.enum(['strong', 'meaningful', 'weak', 'context']);
export type Strength = z.infer<typeof StrengthSchema>;

export const ReliabilitySchema = z.enum(['high', 'medium', 'low']);
export type Reliability = z.infer<typeof ReliabilitySchema>;

export const EvidenceTypeSchema = z.enum(['url', 'domain', 'text', 'phone', 'email', 'payment', 'provider', 'input']);

/** A raw observation extracted from the submission or returned by a source. */
export const EvidenceRecordSchema = z.object({
  evidenceId: z.string(),
  type: EvidenceTypeSchema,
  /** Defanged, display-safe value (never clickable). */
  value: z.string(),
  extractor: z.string(),
  observedAt: z.string(),
});
export type EvidenceRecord = z.infer<typeof EvidenceRecordSchema>;

export const SourceRecordSchema = z.object({
  sourceId: z.string(),
  name: z.string(),
  kind: z.enum(['rule_engine', 'reputation_provider', 'demo_fixture', 'user_report', 'pattern_library', 'url_inspector']),
  reliability: ReliabilitySchema,
  version: z.string(),
  authoritative: z.boolean(),
});
export type SourceRecord = z.infer<typeof SourceRecordSchema>;

export const FindingSchema = z.object({
  findingId: z.string(),
  signalId: z.string(),
  category: FindingCategorySchema,
  title: z.string(),
  description: z.string(),
  strength: StrengthSchema,
  evidenceIds: z.array(z.string()).min(1),
  sourceIds: z.array(z.string()).min(1),
  confidence: ConfidenceSchema,
  reliability: ReliabilitySchema,
  freshness: FreshnessSchema,
  observedAt: z.string(),
  expiresAt: z.string().nullable(),
  ruleVersion: z.string(),
  assertion: AssertionKindSchema,
  relatedBrand: z.string().nullable().optional(),
});
export type Finding = z.infer<typeof FindingSchema>;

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

export const EngineVersionsSchema = z.object({ policy: z.string(), rules: z.string(), model: z.string() });

export const PatternMatchSchema = z.object({
  patternId: z.string(),
  name: z.string(),
  similarity: z.number(),
  method: z.enum(['rule', 'fuzzy_text', 'lexical_vector', 'shared_indicator']),
  explanation: z.string(),
  source: z.enum(['pattern_library', 'own_history']),
});
export type PatternMatch = z.infer<typeof PatternMatchSchema>;

export const AssessmentSchema = z.object({
  assessmentId: z.string(),
  status: AssessmentStatusSchema,
  verdict: VerdictSchema,
  /** Heuristic index for sorting only. NOT a probability of fraud. */
  riskScore: z.number().int().min(0).max(100),
  riskScoreLabel: z.literal('heuristic_index_not_probability'),
  confidence: ConfidenceSchema,
  severity: SeveritySchemaV2,
  sourceReliability: ReliabilitySchema,
  freshness: FreshnessSchema,
  summary: z.string(),
  findings: z.array(FindingSchema),
  evidence: z.array(EvidenceRecordSchema),
  sources: z.array(SourceRecordSchema),
  contradictions: z.array(z.string()),
  patterns: z.array(PatternMatchSchema),
  /** Brands the content claims to represent (claims, not facts). */
  claimedBrands: z.array(z.string()),
  limitations: z.array(z.string()),
  checked: z.array(z.string()),
  notChecked: z.array(z.string()),
  recommendedActions: z.array(RecommendedActionSchema),
  indicators: ExtractedIndicatorsSchema,
  engineVersions: EngineVersionsSchema,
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
  status: AssessmentStatusSchema,
  confidence: ConfidenceSchema,
  severity: SeveritySchemaV2,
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
