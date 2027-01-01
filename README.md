# Scytale

Scytale is a self-hosted secrets management platform. It stores application secrets encrypted, controls who and what can read them, and delivers them to people, CI jobs and services.

> [!WARNING]
> Scytale is in the design stage. There is nothing to install yet, and it must not be used to store real secrets.

## Planned for v1

- Secrets organized by Organization, Project, Environment and Folder, with version history, references and imports
- Envelope encryption with a separate key for each Project
- Role-based access control for users and machine identities
- An append-only audit log
- A web UI and a `scytale` command-line tool
- One server binary or container image, with PostgreSQL as the only dependency

## Design

- [GLOSSARY.md](GLOSSARY.md) defines the terms used throughout the project.
- [docs/adr/](docs/adr/) records the main design decisions and the reasons for them.

## Contributing and security

Bug reports and ideas are welcome as issues. Pull requests from outside the project are not accepted before 1.0; see [CONTRIBUTING.md](CONTRIBUTING.md).

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

Copyright 2026 Mirai3103.

Scytale is licensed under the [Apache License 2.0](LICENSE). Bundled third-party files keep their own licenses, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
