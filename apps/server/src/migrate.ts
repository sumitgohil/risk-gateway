import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Pool } from 'pg';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const postgresDirectory = join(root, 'db', 'migrations');
const seedDirectory = join(root, 'db', 'seeds');
const lockId = 8_294_117;

async function sqlFiles(directory: string) {
  return (await readdir(directory)).filter((file) => file.endsWith('.sql')).sort();
}

async function applyFiles(pool: Pool, directory: string, ledger: string) {
  const client = await pool.connect();
  try {
    await client.query('SELECT pg_advisory_lock($1)', [lockId]);
    await client.query(
      `CREATE TABLE IF NOT EXISTS ${ledger} (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
    );
    for (const file of await sqlFiles(directory)) {
      const existing = await client.query(`SELECT version FROM ${ledger} WHERE version = $1`, [
        file,
      ]);
      if (existing.rows[0]) continue;
      await client.query('BEGIN');
      try {
        await client.query(await readFile(join(directory, file), 'utf8'));
        await client.query(`INSERT INTO ${ledger} (version) VALUES ($1)`, [file]);
        await client.query('COMMIT');
        console.log(`Applied ${file}`);
      } catch (error) {
        await client.query('ROLLBACK');
        throw error;
      }
    }
  } finally {
    await client.query('SELECT pg_advisory_unlock($1)', [lockId]);
    client.release();
  }
}

const connectionString = process.env.DATABASE_URL;
if (!connectionString) throw new Error('DATABASE_URL must be set');
const pool = new Pool({ connectionString });
try {
  await applyFiles(pool, postgresDirectory, 'schema_migrations');
  if (process.env.SEED_DEMO === 'true') await applyFiles(pool, seedDirectory, 'seed_migrations');
} finally {
  await pool.end();
}
