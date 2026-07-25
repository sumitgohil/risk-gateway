# npm release guide

This repository is publish-ready but intentionally does not publish from CI.

1. Ensure the npm account has access to the `@risk-gateway` scope.
2. Run the full verification suite and inspect generated archives with `pnpm pack:check`.
3. Change package versions from `0.1.0`, update `CHANGELOG.md`, and authenticate with `npm login`.
4. Publish packages in dependency order: `core`, `redis`, `config`, `clickhouse`, then `fastify`.
5. Create a Git tag matching the release version and publish GitHub release notes.
