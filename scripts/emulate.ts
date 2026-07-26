import { execFile } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const compose = async (...args: string[]) =>
  exec('docker', ['compose', ...args], { maxBuffer: 10_000_000 });

interface EvaluationResult {
  requestId: string;
  decisionId?: string;
  status: number;
  decision: string;
  riskScore?: number;
  reasons?: string[];
  evaluationMs?: number;
}

const expectedNonSuccessStatuses: Record<string, number> = {
  api_key_throttle: 429,
  invalid_request_rejected: 400,
};

interface K6Summary {
  checks?: string;
  checkCount?: string;
  requestFailures?: string;
  requestCount?: string;
  requestRate?: string;
  duration?: {
    average?: string;
    p90?: string;
    p95?: string;
  };
}

async function request(path: string, method: string, body?: unknown) {
  return fetch(`http://localhost:3000${path}`, {
    method,
    headers:
      body === undefined
        ? { 'x-api-key': 'demo-api-key' }
        : { 'content-type': 'application/json', 'x-api-key': 'demo-api-key' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

async function requestWithKey(path: string, method: string, apiKey: string, body?: unknown) {
  return fetch(`http://localhost:3000${path}`, {
    method,
    headers:
      body === undefined
        ? { 'x-api-key': apiKey }
        : { 'content-type': 'application/json', 'x-api-key': apiKey },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

async function evaluate(
  requestId: string,
  overrides: Record<string, unknown> = {},
): Promise<EvaluationResult> {
  const response = await request('/v1/risk/evaluate', 'POST', {
    tenantId: 'acme',
    eventType: 'login_attempt',
    requestId,
    ip: '203.0.113.10',
    accountId: `account-${requestId}`,
    outcome: 'failure',
    ...overrides,
  });
  const body = (await response.json()) as Omit<EvaluationResult, 'requestId' | 'status'>;
  return { requestId, status: response.status, ...body };
}

async function expectStatus(
  name: string,
  path: string,
  method: string,
  body: unknown,
  expected: number,
): Promise<EvaluationResult> {
  const response = await request(path, method, body);
  if (response.status !== expected)
    throw new Error(`${name} expected HTTP ${expected}, received ${response.status}`);
  return { requestId: name, status: response.status, decision: 'control_plane_ok' };
}

function k6Summary(output: string): K6Summary {
  const checks = output.match(/checks\.{2,}:\s+([^\s]+)\s+(\d+ out of \d+)/);
  const failures = output.match(/http_req_failed\.{2,}:\s+([^\s]+)/);
  const requests = output.match(/http_reqs\.{2,}:\s+(\d+)\s+([^\s]+)/);
  const duration = output.match(
    /http_req_duration\.{2,}:\s+avg=([^\s]+).*?p\(90\)=([^\s]+).*?p\(95\)=([^\s]+)/,
  );

  return {
    checks: checks?.[1],
    checkCount: checks?.[2],
    requestFailures: failures?.[1],
    requestCount: requests?.[1],
    requestRate: requests?.[2],
    duration: duration ? { average: duration[1], p90: duration[2], p95: duration[3] } : undefined,
  };
}

async function writeReport(
  results: EvaluationResult[],
  rawSmokeK6Output: string,
  rawHighCardinalityK6Output: string,
) {
  const timestamp = new Date()
    .toISOString()
    .replaceAll(':', '-')
    .replace(/\.\d{3}Z$/, 'Z');
  const directory = resolve('reports');
  const unexpected = results.filter(
    (result) =>
      !(
        (result.status >= 200 && result.status < 300) ||
        expectedNonSuccessStatuses[result.requestId] === result.status
      ),
  );
  const outcome = unexpected.length === 0 ? 'passed' : 'failed';
  const k6 = {
    smoke: k6Summary(rawSmokeK6Output),
    highCardinality: k6Summary(rawHighCardinalityK6Output),
  };
  const report = {
    generatedAt: new Date().toISOString(),
    outcome,
    scenarios: results,
    unexpectedScenarios: unexpected,
    k6,
  };
  const rows = results
    .map(
      (result) =>
        `| ${result.requestId} | ${result.status} | ${result.decision} | ${result.riskScore ?? '-'} | ${(result.reasons ?? []).join(', ') || '-'} | ${result.evaluationMs ?? '-'} |`,
    )
    .join('\n');
  const markdown = `# Risk Gateway emulation report\n\n- Generated: ${report.generatedAt}\n- Outcome: **${outcome.toUpperCase()}**\n\n## Decision scenarios\n\n| Request | HTTP | Decision | Score | Reasons | Evaluation (ms) |\n| --- | ---: | --- | ---: | --- | ---: |\n${rows}\n\n## k6 validation\n\n| Scenario | Checks | Requests | Rate | Failed requests | Average latency | p90 latency | p95 latency |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n| Smoke | ${k6.smoke.checks ?? '-'} (${k6.smoke.checkCount ?? '-'}) | ${k6.smoke.requestCount ?? '-'} | ${k6.smoke.requestRate ?? '-'} | ${k6.smoke.requestFailures ?? '-'} | ${k6.smoke.duration?.average ?? '-'} | ${k6.smoke.duration?.p90 ?? '-'} | ${k6.smoke.duration?.p95 ?? '-'} |\n| High-cardinality | ${k6.highCardinality.checks ?? '-'} (${k6.highCardinality.checkCount ?? '-'}) | ${k6.highCardinality.requestCount ?? '-'} | ${k6.highCardinality.requestRate ?? '-'} | ${k6.highCardinality.requestFailures ?? '-'} | ${k6.highCardinality.duration?.average ?? '-'} | ${k6.highCardinality.duration?.p90 ?? '-'} | ${k6.highCardinality.duration?.p95 ?? '-'} |\n`;
  await mkdir(directory, { recursive: true });
  await Promise.all([
    writeFile(
      resolve(directory, `emulation-${timestamp}.json`),
      `${JSON.stringify(report, null, 2)}\n`,
    ),
    writeFile(resolve(directory, `emulation-${timestamp}.md`), markdown),
  ]);
  console.log(`Emulation report written to reports/emulation-${timestamp}.{json,md}`);
}

async function main() {
  try {
    await compose('up', '--build', '--wait');
    const results: EvaluationResult[] = [];
    results.push(await expectStatus('health_live', '/health/live', 'GET', undefined, 200));
    results.push(await expectStatus('health_ready', '/health/ready', 'GET', undefined, 200));
    results.push(
      await expectStatus(
        'invalid_request_rejected',
        '/v1/risk/evaluate',
        'POST',
        { tenantId: 'acme', eventType: 'login_attempt', requestId: 'bad', ip: 'not-an-ip' },
        400,
      ),
    );
    const metrics = await fetch('http://localhost:3000/metrics', {
      headers: { authorization: 'Bearer local-development-metrics-token' },
    });
    if (metrics.status !== 200 || !(await metrics.text()).includes('risk_gateway_decisions_total'))
      throw new Error('expected token-protected metrics endpoint');
    results.push({ requestId: 'metrics_token', status: 200, decision: 'control_plane_ok' });
    const first = await evaluate('emulation-1');
    results.push(first);
    if (first.status !== 200 || first.decision !== 'allow')
      throw new Error('expected first request to be allowed');
    for (let index = 2; index <= 11; index += 1) results.push(await evaluate(`emulation-${index}`));
    const highVelocity = await evaluate('emulation-12');
    results.push(highVelocity);
    if (highVelocity.decision !== 'block') throw new Error('expected high velocity to block');
    const replay = await evaluate('emulation-1');
    results.push(replay);
    if (replay.status !== 200 || replay.decision !== 'block')
      throw new Error('expected replay to block');
    const control: EvaluationResult[] = [];
    control.push(
      await expectStatus(
        'rule_draft',
        '/v1/tenants/acme/rule-versions',
        'POST',
        {
          version: 'v2',
          rules: [{ id: 'v2-safe', when: 'ip.login_attempt.1m > 1000', score: 10 }],
        },
        201,
      ),
    );
    control.push(
      await expectStatus(
        'expression_rule_draft',
        '/v1/tenants/acme/rule-versions',
        'POST',
        {
          version: 'v3-expression',
          rules: [
            {
              id: 'high-value-country-mismatch',
              when: 'payload.transaction.amount >= 1000 AND payload.cardCountry != payload.ipCountry',
              score: 90,
              reason: 'high_value_country_mismatch',
            },
          ],
        },
        201,
      ),
    );
    control.push(
      await expectStatus(
        'webhook_create',
        '/v1/tenants/acme/webhooks',
        'POST',
        {
          url: 'https://example.com/risk-gateway',
          events: ['decision.blocked', 'review.created'],
        },
        201,
      ),
    );
    control.push(
      await expectStatus(
        'decision_search',
        '/v1/tenants/acme/decisions?limit=10',
        'GET',
        undefined,
        200,
      ),
    );
    control.push(
      await expectStatus(
        'analytics_summary',
        '/v1/tenants/acme/analytics/summary?bucket=hour',
        'GET',
        undefined,
        200,
      ),
    );
    control.push(
      await expectStatus('review_queue', '/v1/tenants/acme/review-queue', 'GET', undefined, 200),
    );
    control.push(
      await expectStatus(
        'rule_shadow',
        '/v1/tenants/acme/rule-versions/v2/shadow',
        'POST',
        undefined,
        200,
      ),
    );
    control.push(
      await expectStatus(
        'rule_activate',
        '/v1/tenants/acme/rule-versions/v2/activate',
        'POST',
        undefined,
        200,
      ),
    );
    control.push(
      await expectStatus(
        'expression_rule_activate',
        '/v1/tenants/acme/rule-versions/v3-expression/activate',
        'POST',
        undefined,
        200,
      ),
    );
    const expressionDecision = await evaluate('expression-rule', {
      ip: '198.51.100.220',
      accountId: 'expression-account',
      outcome: 'success',
      payload: { transaction: { amount: 1500 }, cardCountry: 'RU', ipCountry: 'US' },
    });
    if (
      expressionDecision.decision !== 'block' ||
      !expressionDecision.reasons?.includes('high_value_country_mismatch')
    )
      throw new Error('expected compound payload rule to block');
    results.push(expressionDecision);
    control.push(
      await expectStatus(
        'rule_rollback',
        '/v1/tenants/acme/rule-versions/seed-v1/rollback',
        'POST',
        undefined,
        200,
      ),
    );
    control.push(
      await expectStatus(
        'blocklist_add',
        '/v1/tenants/acme/risk-lists/block',
        'POST',
        { subjectType: 'account', value: 'blocked-account' },
        201,
      ),
    );
    const blocklisted = await evaluate('blocklist', {
      accountId: 'blocked-account',
      ip: '198.51.100.1',
      outcome: 'success',
    });
    if (blocklisted.decision !== 'block') throw new Error('expected blocklist decision');
    results.push(blocklisted);
    control.push(
      await expectStatus(
        'review_create',
        `/v1/tenants/acme/decisions/${first.decisionId}/reviews`,
        'POST',
        { outcome: 'inconclusive', note: 'emulation' },
        201,
      ),
    );
    control.push(
      await expectStatus('review_list', '/v1/tenants/acme/reviews', 'GET', undefined, 200),
    );
    await new Promise((resolveDelay) => setTimeout(resolveDelay, 1_200));
    const deliveryResponse = await request('/v1/tenants/acme/webhook-deliveries', 'GET');
    const deliveries = (await deliveryResponse.json()) as Array<{
      eventType: string;
      status: string;
    }>;
    if (
      deliveryResponse.status !== 200 ||
      !deliveries.some((delivery) => delivery.eventType === 'review.created')
    )
      throw new Error('expected webhook delivery history');
    control.push({
      requestId: 'webhook_delivery_history',
      status: 200,
      decision: 'control_plane_ok',
    });
    const listResponse = await request('/v1/tenants/acme/risk-lists?kind=block', 'GET');
    const listEntries = (await listResponse.json()) as Array<{ id: string }>;
    const blockEntry = listEntries[0];
    if (!blockEntry) throw new Error('expected blocklist entry');
    control.push(
      await expectStatus(
        'blocklist_remove',
        `/v1/tenants/acme/risk-lists/${blockEntry.id}`,
        'DELETE',
        undefined,
        204,
      ),
    );
    const keyResponse = await request('/v1/tenants/acme/api-keys', 'POST', {
      label: 'emulation-rotation',
      role: 'viewer',
      rateLimitPerMinute: 1,
    });
    if (keyResponse.status !== 201)
      throw new Error(`api_key_create expected HTTP 201, received ${keyResponse.status}`);
    const createdKey = (await keyResponse.json()) as { metadata: { id: string }; key: string };
    if (!createdKey.key.startsWith('rg_live_')) throw new Error('expected a one-time API key');
    control.push({ requestId: 'api_key_create', status: 201, decision: 'control_plane_ok' });
    const keyPatch = await request(`/v1/tenants/acme/api-keys/${createdKey.metadata.id}`, 'PATCH', {
      rateLimitPerMinute: 1,
    });
    if (keyPatch.status !== 200 || 'key' in ((await keyPatch.json()) as object))
      throw new Error('expected secret-free API key update');
    control.push({ requestId: 'api_key_update', status: 200, decision: 'control_plane_ok' });
    const limitedRequest = {
      tenantId: 'acme',
      eventType: 'login_attempt',
      requestId: 'limited-1',
      ip: '203.0.113.99',
    };
    const rateFirst = await requestWithKey(
      '/v1/risk/evaluate',
      'POST',
      createdKey.key,
      limitedRequest,
    );
    const rateSecond = await requestWithKey('/v1/risk/evaluate', 'POST', createdKey.key, {
      ...limitedRequest,
      requestId: 'limited-2',
    });
    if (
      rateFirst.status !== 200 ||
      rateSecond.status !== 429 ||
      !rateSecond.headers.get('retry-after')
    )
      throw new Error('expected API key rate limiting');
    control.push({ requestId: 'api_key_throttle', status: 429, decision: 'control_plane_ok' });
    control.push(
      await expectStatus('api_key_list', '/v1/tenants/acme/api-keys', 'GET', undefined, 200),
    );
    const adminResponse = await fetch('http://localhost:8080');
    if (!adminResponse.ok || !(await adminResponse.text()).includes('root'))
      throw new Error('expected admin UI smoke response');
    control.push({ requestId: 'admin_ui_smoke', status: 200, decision: 'control_plane_ok' });
    control.push(
      await expectStatus(
        'api_key_revoke',
        `/v1/tenants/acme/api-keys/${createdKey.metadata.id}`,
        'DELETE',
        undefined,
        204,
      ),
    );
    results.push(...control);
    const { stdout: smokeK6Output } = await compose('--profile', 'load', 'run', '--rm', 'k6');
    const { stdout: highCardinalityK6Output } = await compose(
      '--profile',
      'load',
      'run',
      '--rm',
      'k6',
      'run',
      '/scripts/k6-high-cardinality.js',
    );
    await writeReport(results, smokeK6Output, highCardinalityK6Output);
    console.log(
      'Emulation passed: decisions, rollout, webhooks, key throttling, admin UI, and k6 validation.',
    );
  } finally {
    await compose('down', '--volumes', '--remove-orphans');
  }
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
