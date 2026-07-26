import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const contractPath = resolve('docs/openapi/openapi.yaml');
const requiredFragments = [
  'openapi: 3.1.0',
  'title: Risk Gateway API',
  '/v1/risk/evaluate:',
  '/v1/tenants/{tenantId}/decisions:',
  '/v1/tenants/{tenantId}/api-keys:',
  '/v1/tenants/{tenantId}/webhooks:',
  'ApiKeyAuth:',
  'RiskEvent:',
];

async function main() {
  const source = await readFile(contractPath, 'utf8');
  const missing = requiredFragments.filter((fragment) => !source.includes(fragment));
  if (missing.length > 0)
    throw new Error(`OpenAPI contract is missing required entries: ${missing.join(', ')}`);

  if (/\t/.test(source)) throw new Error('OpenAPI contract must use spaces for YAML indentation');
  console.log('OpenAPI contract guard passed.');
}

void main();
