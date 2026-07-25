import { describe, expect, it } from 'vitest';
import { createFastifyApi } from '../src/app.js';

describe('Fastify API example', () => {
  it('exposes its risk decision on a protected route', async () => {
    const app = await createFastifyApi();
    await expect(app.inject('/protected')).resolves.toMatchObject({ statusCode: 200 });
    await app.close();
  });
});
