# Contributing

Use a focused branch named `features/<name>` for new behavior or `fix/<name>` for defects. Keep commits Conventional-Commit styled and include tests with the behavior they cover.

Before opening a pull request, run:

```bash
pnpm format:check && pnpm lint && pnpm typecheck && pnpm test && pnpm pack:check
```

For service changes, also run `pnpm emulate` when Docker is available.
