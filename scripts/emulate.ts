import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const compose = async (...args: string[]) =>
  exec('docker', ['compose', ...args], { maxBuffer: 10_000_000 });

async function evaluate(requestId: string) {
  const response = await fetch('http://localhost:3000/v1/risk/evaluate', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': 'demo-api-key' },
    body: JSON.stringify({
      tenantId: 'acme',
      eventType: 'login_attempt',
      requestId,
      ip: '203.0.113.10',
      accountId: `account-${requestId}`,
      outcome: 'failure',
    }),
  });
  return { status: response.status, body: (await response.json()) as { decision: string } };
}

async function main() {
  await compose('up', '--build', '--wait');
  try {
    const first = await evaluate('emulation-1');
    if (first.status !== 200 || first.body.decision !== 'allow')
      throw new Error('expected first request to be allowed');
    for (let index = 2; index <= 11; index += 1) await evaluate(`emulation-${index}`);
    const highVelocity = await evaluate('emulation-12');
    if (highVelocity.body.decision !== 'block') throw new Error('expected high velocity to block');
    const replay = await evaluate('emulation-1');
    if (replay.status !== 200 || replay.body.decision !== 'block')
      throw new Error('expected replay to block');
    await compose('--profile', 'load', 'run', '--rm', 'k6');
    console.log('Emulation passed: allow, velocity block, replay block, and k6 smoke test.');
  } finally {
    await compose('down', '--volumes', '--remove-orphans');
  }
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
