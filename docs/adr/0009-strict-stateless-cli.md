---
status: accepted
---

# Strict CLI with No Offline Cache

The `scytale` CLI serves both Users at a terminal and workloads in CI, and makes four choices that scripts and deployments will come to depend on: (1) `run`, `export`, and `secrets get` **fail on incomplete results by default**, which is stricter than the API; (2) **Secret values are never cached**, so an unreachable server means the command fails; (3) credentials supplied through **environment variables are never sent to an Instance URL that came only from the committed project file**; and (4) `run` **replaces itself with the command** on Linux and macOS instead of supervising it.

## Considered Options

- **The API's lenient default (leave a missing `${...}` literal)**: ADR-0003 chose it so one stale Secret Reference does not break reading a whole Folder. At process start, an app that receives a literal `${DB_URL}` fails later and less clearly than a command that refuses to start. `--allow-incomplete` restores the lenient behavior.
- **Encrypted offline cache**: Keeps deploys working during an outage, but puts Secret values on disk, outlives revoked access, and skips the Audit Event that ADR-0008 requires for every value read.
- **Trusting `instance_url` from `.scytale.json` for every credential**: Needs less setup, but a pull request that edits the file could send CI's Client Secret to an attacker.
- **Supervising the child process**: Would allow restarting it when Secrets change, but requires signal forwarding, zombie reaping, and exit code translation, and leaves Secret values in a second process.
- **Browser handoff for User login**: Needed once SSO arrives, but adds server state, an approval page, and phishing exposure. A terminal prompt covers v1's password-only login, and a handoff can be added later.
- **Silent plaintext fallback when no OS keychain exists**: Convenient on headless machines, but Users would not know their User Session token is stored unprotected. `--insecure-storage` makes it a deliberate choice.

## Consequences

- **CI must set `SCYTALE_URL` or pass `--url`** even when `.scytale.json` names the Instance. Stored User Sessions are exempt because each is tied to its Instance URL.
- **A rejected credential is final.** The order is `SCYTALE_TOKEN`, then the Client ID and Client Secret, then the stored User Session. The CLI never tries the next one, so a job cannot silently run as a different Principal.
- **Each Machine Identity command performs its own Universal Auth login**, which counts against a Client Secret's `max_uses`. Workloads that run many commands can supply an Access Token instead.
- **Strictness has limits**: a forbidden Secret Reference always fails, even with `--allow-incomplete`, and Secrets the Principal cannot see at all cannot be reported.
- **Availability of the Instance matters at process start**: a workload cannot start through `scytale run` while the server is down. Processes already running are unaffected.
- **No restart-on-change mode** is possible on Linux and macOS without revisiting choice (4). Windows cannot replace a process, so there the CLI stays as the parent.
- **The resolved read surface needs a key filter**, so reading one Secret neither fetches its whole Folder nor records every Secret in it as read.
