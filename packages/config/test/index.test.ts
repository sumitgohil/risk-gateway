import { describe, expect, it } from 'vitest';
import { defaultRules, hashApiKey, PostgresConfigStore, type SqlClient } from '../src/index.js';

describe('PostgresConfigStore', () => {
  it('authenticates hashed API keys and loads only active tenant rules', async () => {
    const db: SqlClient = {
      query: async (sql) => {
        if (sql.includes('api_keys'))
          return {
            rows: [{ key_hash: hashApiKey('secret'), tenant_id: 'acme', role: 'admin' as const }],
          };
        return { rows: [{ tenant_id: 'acme', version: 'seed-v1', rules: defaultRules }] };
      },
    };
    const store = new PostgresConfigStore(db);
    await expect(store.authenticate('secret')).resolves.toEqual({
      tenantId: 'acme',
      role: 'admin',
    });
    await expect(store.activeConfig('acme')).resolves.toMatchObject({
      ruleVersion: 'seed-v1',
      rules: defaultRules,
    });
  });

  it('does not authenticate an unknown key', async () => {
    const store = new PostgresConfigStore({ query: async () => ({ rows: [] }) });
    await expect(store.authenticate('unknown')).resolves.toBeUndefined();
  });
});
