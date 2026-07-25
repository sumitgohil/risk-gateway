import { execFile } from 'node:child_process';
import { mkdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const packages = ['core', 'redis', 'config', 'clickhouse', 'fastify'];
const artifacts = resolve('.artifacts');

async function main() {
  await mkdir(artifacts, { recursive: true });
  for (const name of packages) {
    const directory = resolve('packages', name);
    await exec('pnpm', ['pack', '--pack-destination', artifacts], { cwd: directory });
    console.log(`Packed @risk-gateway/${name} from ${dirname(directory)}`);
  }
}

void main();
