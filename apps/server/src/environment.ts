import { z } from 'zod';

const environmentSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    DATABASE_URL: z.string().url(),
    REDIS_URL: z.string().url(),
    CLICKHOUSE_URL: z.string().url(),
    IP_HASH_SECRET: z.string().min(24),
    ROLLOUT_HASH_SECRET: z.string().min(24),
    WEBHOOK_SIGNING_SECRET: z.string().min(24),
    METRICS_EXPOSURE: z.enum(['private', 'token', 'public', 'disabled']).default('private'),
    METRICS_AUTH_TOKEN: z.string().min(24).optional(),
    ALLOW_PUBLIC_METRICS: z.literal('true').optional(),
  })
  .passthrough();

export function readEnvironment(input: NodeJS.ProcessEnv) {
  const parsed = environmentSchema.safeParse(input);
  if (!parsed.success) throw new Error('Invalid server environment');
  const environment = parsed.data;
  if (environment.METRICS_EXPOSURE === 'token' && !environment.METRICS_AUTH_TOKEN)
    throw new Error('METRICS_AUTH_TOKEN is required when METRICS_EXPOSURE=token');
  if (
    environment.NODE_ENV === 'production' &&
    environment.METRICS_EXPOSURE === 'public' &&
    environment.ALLOW_PUBLIC_METRICS !== 'true'
  )
    throw new Error('Public metrics require explicit ALLOW_PUBLIC_METRICS=true');
  if (environment.NODE_ENV === 'production') {
    for (const [name, value] of Object.entries(environment)) {
      if (
        name.endsWith('_SECRET') &&
        (!value ||
          (typeof value === 'string' &&
            (value.includes('local-development') || value.includes('demo'))))
      )
        throw new Error(`Invalid production secret: ${name}`);
    }
    for (const [name, value] of Object.entries(environment)) {
      if (name.endsWith('_URL') && typeof value === 'string' && value.startsWith('http://'))
        throw new Error(`TLS is required for ${name}`);
    }
  }
  return environment;
}
