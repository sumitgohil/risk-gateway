import { z } from 'zod';

const identifier = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9][A-Za-z0-9._-]*$/);
const uuid = z.string().uuid();
const isoDate = z.string().datetime({ offset: true });
const decision = z.enum(['allow', 'monitor', 'challenge', 'block']);
const role = z.enum(['viewer', 'analyst', 'admin']);
const webhookEvent = z.enum(['decision.blocked', 'decision.degraded', 'review.created']);

export const tenantParamsSchema = z.object({ tenantId: identifier }).strict();
export const tenantIdSchema = identifier;
export const versionParamsSchema = tenantParamsSchema.extend({ version: identifier }).strict();
export const idParamsSchema = tenantParamsSchema.extend({ id: uuid }).strict();
export const decisionParamsSchema = tenantParamsSchema.extend({ decisionId: uuid }).strict();
export const limitSchema = z.coerce.number().int().min(1).max(100).default(50);
const dateRangeFields = { from: isoDate.optional(), to: isoDate.optional() };
export const dateRangeSchema = z
  .object(dateRangeFields)
  .strict()
  .refine(({ from, to }) => !from || !to || new Date(from) <= new Date(to), {
    message: 'from must not be after to',
  });

export const decisionSearchSchema = z
  .object({
    ...dateRangeFields,
    limit: limitSchema,
    cursor: z.string().max(256).optional(),
    decision: decision.optional(),
    ruleVersion: identifier.optional(),
    degraded: z.enum(['true', 'false']).optional(),
    ip: z.string().ip().optional(),
    accountId: identifier.optional(),
    visitorId: identifier.optional(),
    requestId: identifier.optional(),
  })
  .strict();
export const summaryQuerySchema = z
  .object({ ...dateRangeFields, bucket: z.enum(['hour', 'day']).default('day') })
  .strict();
export const reviewQueueQuerySchema = z
  .object({ minRiskScore: z.coerce.number().int().min(0).max(100).default(50), limit: limitSchema })
  .strict();
export const rolloutBodySchema = z
  .object({
    version: identifier,
    percentage: z.number().int().min(1).max(100),
    startsAt: isoDate.optional(),
  })
  .strict();
export const webhookBodySchema = z
  .object({
    url: z.string().url().max(2048),
    secret: z.string().min(16).max(512),
    events: z.array(webhookEvent).min(1).max(3),
  })
  .strict();
export const webhookEnabledBodySchema = z.object({ enabled: z.boolean() }).strict();
export const auditQuerySchema = z
  .object({ limit: limitSchema, before: isoDate.optional() })
  .strict();
export const ruleVersionBodySchema = z
  .object({ version: identifier, rules: z.array(z.unknown()).min(1).max(100) })
  .strict();
export const policyBodySchema = z
  .object({
    redisFailurePolicy: z.enum(['fail_open', 'fail_closed']),
    shadowVersion: identifier.optional(),
  })
  .strict();
export const riskListParamsSchema = tenantParamsSchema
  .extend({ kind: z.enum(['allow', 'block']) })
  .strict();
export const riskListBodySchema = z
  .object({
    subjectType: z.enum(['ip', 'account', 'visitor', 'request']),
    value: z.string().trim().min(1).max(512),
  })
  .strict();
export const riskListQuerySchema = z
  .object({ kind: z.enum(['allow', 'block']).optional() })
  .strict();
export const apiKeyBodySchema = z
  .object({
    label: z.string().trim().min(1).max(128),
    role,
    expiresAt: isoDate.optional(),
    rateLimitPerMinute: z.number().int().min(1).max(1_000_000).optional(),
  })
  .strict();
export const apiKeyPatchSchema = z
  .object({
    expiresAt: isoDate.nullable().optional(),
    rateLimitPerMinute: z.number().int().min(1).max(1_000_000).nullable().optional(),
  })
  .strict()
  .refine((value) => Object.keys(value).length > 0, { message: 'at least one field is required' });
export const reviewBodySchema = z
  .object({
    outcome: z.enum(['confirmed_fraud', 'false_positive', 'inconclusive']),
    note: z.string().trim().max(2_000).optional(),
  })
  .strict();

export function parseInput<S extends z.ZodTypeAny>(
  schema: S,
  value: unknown,
): { value: z.output<S> } | { error: 'invalid_request' } {
  const parsed = schema.safeParse(value);
  return parsed.success ? { value: parsed.data } : { error: 'invalid_request' };
}
