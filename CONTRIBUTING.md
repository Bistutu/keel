# Contributing to Keel

Thank you for helping make Keel better!

## Engineering Principles

1. **Zero external dependencies by default**: Keep core Go packages strictly on Go 1.23+ stdlib (`CGO_ENABLED=0`) and `web/dist/` free of runtime npm dependencies, external CDN links, inline `<script>`, and inline `style=`.
2. **Config-as-Source**: Desired state must live as human-readable files under `KEEL_DATA_DIR` so stopping or removing Keel never breaks running services.
3. **Security regardless of caller**: Never skip injection, CSRF, path-jail, or secret-isolation checks assuming the caller is a trusted root admin.
4. **Fast, lightweight iteration**: CI is intentionally minimal so PRs stay quick. Run `./scripts/regression.sh` locally before opening a PR.

## Local Workflow

```bash
go test -race -count=1 ./...
node --test web/tests/*.test.mjs
./scripts/regression.sh
make build
```

## Pull Requests

- Keep changes focused and small.
- Add unit or functional tests for behavior changes and bug fixes.
- Update `docs/` when changing CLI flags, API routes, or MCP tool schemas.
- By contributing, you agree your contributions are licensed under [Apache-2.0](./LICENSE).
