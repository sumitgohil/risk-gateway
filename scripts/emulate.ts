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

async function writeReport(results: EvaluationResult[], k6Output: string) {
  const timestamp = new Date()
    .toISOString()
    .replaceAll(':', '-')
    .replace(/\.\d{3}Z$/, 'Z');
  const directory = resolve('reports');
  const outcome = results.every((result) => result.status >= 200 && result.status < 300)
    ? 'passed'
    : 'failed';
  const report = { generatedAt: new Date().toISOString(), outcome, scenarios: results, k6Output };
  const rows = results
    .map(
      (result) =>
        `| ${result.requestId} | ${result.status} | ${result.decision} | ${result.riskScore ?? '-'} | ${(result.reasons ?? []).join(', ') || '-'} | ${result.evaluationMs ?? '-'} |`,
    )
    .join('\n');
  const markdown = `# Risk Gateway emulation report\n\n- Generated: ${report.generatedAt}\n- Outcome: **${outcome.toUpperCase()}**\n\n## Decision scenarios\n\n| Request | HTTP | Decision | Score | Reasons | Evaluation (ms) |\n| --- | ---: | --- | ---: | --- | ---: |\n${rows}\n\n## k6 output\n\n\`\`\`text\n${k6Output.trim()}\n\`\`\`\n`;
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
    results.push(...control);
    const { stdout } = await compose('--profile', 'load', 'run', '--rm', 'k6');
    await writeReport(results, stdout);
    console.log('Emulation passed: allow, velocity block, replay block, and k6 smoke test.');
  } finally {
    await compose('down', '--volumes', '--remove-orphans');
  }
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
