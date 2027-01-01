# Scytale

Self-hosted secrets management platform: Go backend, React frontend, and CLI.

## Project context

- Design Go backend services and React frontend with current best practices: clear module boundaries, small interfaces, explicit dependencies, tests where they catch real bugs.
- Product behavior and architecture are decided in `GLOSSARY.md` and `docs/adr/`. Follow them rather than the conventions of other products.
- Stack: Go backend (see `go.mod`), React + TypeScript frontend.
- If `AGENTS.local.md` exists at the repo root, read it too. It holds gitignored, machine-specific instructions; never commit it or quote it in commits, issues or docs.

## Agent skills

### Issue tracker

Issues live in GitHub Issues (`Mirai3103/scytale`), managed with the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Default canonical labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.
