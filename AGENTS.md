# Scytale

Go rewrite of Infisical (secrets management platform) with a React frontend.

## Project context

- This project is a **rewrite**, not a port. `references/infisical/` is an upstream reference checkout (gitignored) for product behavior, terminology, and UX only — read it, do not copy or translate its code or architecture.
- Design fresh Go backend services and React frontend with better architecture and current best practices: clear module boundaries, small interfaces, explicit dependencies, tests where they catch real bugs.
- Do not reproduce upstream structure, legacy patterns, or incidental API shapes unless a product requirement demands it. Product features and user-facing behavior should match where it matters; implementation is ours.
- Stack: Go backend (see `go.mod`), React + TypeScript frontend.
- Upstream references worth reading: `references/infisical/README.md` (features), `references/infisical/DESIGN.md` (product voice and visual system).

## Agent skills

### Issue tracker

Issues live in GitHub Issues (`Mirai3103/scytale`), managed with the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Default canonical labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.
