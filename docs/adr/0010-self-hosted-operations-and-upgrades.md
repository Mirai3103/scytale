---
status: accepted
---

# Host-Owned Configuration, Forward-Only Upgrades, and No Built-In TLS or Backup

Scytale v1 is operated by whoever runs the host, and makes five choices that deployments will come to depend on: (1) **configuration comes from environment variables only**, with `_FILE` variants for sensitive settings, and only the Instance display name and SMTP live in PostgreSQL; (2) **migrations run automatically at startup and only go forward**, with an opt-out for operators who migrate separately; (3) from 1.0, **each minor release keeps working on the next one's schema**, so replicas can be upgraded without downtime; (4) the server **speaks plain HTTP behind a reverse proxy**; and (5) **backup uses PostgreSQL's own tools**, with Scytale supplying only the checks those tools cannot do.

## Considered Options

- **Configuration file**: Easier to read with many settings, but v1 has about 20, and a second source needs precedence rules.
- **Host settings editable in the UI**: More convenient, but a stolen Instance Admin account could then change trusted proxies or shorten audit retention.
- **Links built from the request's `Host` header**: Saves one required setting, but lets an attacker make a password reset email point to their own domain. `SCYTALE_PUBLIC_URL` is required instead.
- **Migrations only by explicit command**: Safer for large installs, but every small install would need an extra upgrade step. `SCYTALE_AUTO_MIGRATE=false` covers the large ones.
- **Down migrations**: Look like an undo, but can destroy data written since the upgrade and are rarely tested.
- **Stopping all replicas for every upgrade**: Lets a migration change anything in one step, but ADR-0009 means no workload can start through `scytale run` while the server is down. It is accepted only before 1.0.
- **Built-in TLS**: Removes the proxy from small installs, but adds certificate reloading and cipher settings that proxies already handle.
- **Built-in backup and restore commands**: One tool to learn, but all state is in PostgreSQL and `pg_dump` and managed snapshots are better tested than ours would be.

## Consequences

- **Removing or renaming a column takes two minor releases** from 1.0 onward. Each migration records the oldest release that can use the schema, and an older server refuses to start.
- **Rollback is limited**: one minor release back by redeploying the old binary. Anything further, or before 1.0, means restoring a backup.
- **A Root Key that does not match the database stops startup**, because the server must unwrap the System DEK and hold a key for every `kek_id` in use.
- **A fresh Instance with a non-loopback public URL cannot be claimed in the browser without `SCYTALE_BOOTSTRAP_TOKEN`.** This refines ADR-0004: new hostnames appear in Certificate Transparency logs within minutes, and the first visitor to the setup page would become Instance Admin.
- **Restoring a backup revives revoked credentials**, so `scytale-server revoke-credentials` must run before a restored Instance is exposed. Passwords, disabled Users, and Memberships also return to their state at backup time.
- **Crypto-shredding does not reach backups.** A deleted Project stays recoverable from an old backup and its Root Key until that backup expires. Old Root Keys must be kept as long as any backup needs them, and never beside the backups.
- **PgBouncer's transaction mode is unsupported**, because session advisory locks do not work through it.
- **The running server's database role must own the Audit Log table** even when migrations use a separate role, because PostgreSQL allows only the owner to add and drop partitions.
- **The server contacts nothing but PostgreSQL and the configured SMTP server.** There is no telemetry or update check, so operators must watch for releases themselves. Only the latest minor release receives security fixes.
