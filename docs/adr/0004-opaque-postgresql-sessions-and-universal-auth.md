---
status: accepted
---

# Opaque PostgreSQL User Sessions and Universal Auth Access Tokens

Scytale v1 makes five deliberate clean-room authentication departures from Infisical: (1) **opaque, high-entropy, SHA-256-hashed tokens stored in PostgreSQL** for both **User Sessions** (`web` cookie-only and `cli` Bearer-only) and **Machine Identity** **Access Tokens** (`scat_...`) instead of signed JWTs with rotating refresh tokens and Redis grace caches, (2) **Instance-scoped User Sessions** (targeting an **Organization** explicitly per API request) instead of mutably Organization-bound sessions (`select-organization`), (3) **Argon2id** (PHC format, concurrency-bounded) strictly for human passwords paired with **SHA-256** (`crypto/subtle`) for 256-bit random **Client Secrets** (`sccs_...`), (4) **Go standard library `net/http.CrossOriginProtection`** + `SameSite=Lax` cookies instead of CSRF synchronizer tokens, and (5) dedicated **Organization Invitation** records (no placeholder `users` rows), invite-only onboarding with first-class zero-SMTP recovery/invite links, and explicit deferral of TOTP MFA and static non-expiring Token Auth to post-v1.

## Considered Options

- **Short-lived JWT access tokens + rotating refresh tokens (for Users and/or Machine Identities)**: Reduces DB session reads during the short JWT window, but still requires a PostgreSQL/cache lookup on every request if immediate revocation, disabled-Principal enforcement, CIDR allowlists, and atomic `max_uses` are honored — while adding JWT signing-key rotation, concurrent-tab refresh-rotation race windows, and theft-detection machinery (especially painful without Redis in v1).
- **Mutably Organization-bound User Sessions (`select-organization`)**: Matches Infisical's token-exchange flow, but breaks simultaneous multi-tab access across different Organizations and forces session re-issuance on every Organization switch.
- **Argon2id / bcrypt for Machine Identity Client Secrets**: Protects low-entropy secrets, but 256-bit CSPRNG Client Secrets (`sccs_<32B>`) already resist offline brute force cryptographically; running memory-hard KDFs on machine logins turns concurrent CI/CD fleet startups into a self-inflicted CPU/memory DoS vector and prevents O(1) indexed hash lookup.
- **Placeholder `users` rows (`isAccepted = false`) for pending invitations and open public self-signup**: Pollutes `users` uniqueness, Instance Admin user lists, and deletion semantics; open self-signup also contradicts ADR-0002's restriction of Organization creation to Instance Admins (leaving self-signed-up Users stranded in zero Organizations).
- **TOTP MFA and static non-expiring Token Auth in v1**: Built-in 2FA and static tokens add enrollment/recovery/challenge UX and eternal bearer credentials before core vault and RBAC ship; ADR-0001's **System DEK** and the extensible per-identity auth-method seam keep TOTP/WebAuthn and additional Machine Identity auth methods cleanly additive post-v1.

## Consequences

- **Zero Redis and zero JWT signing keys in v1**: Every revocation trigger (logout, password change/reset, User or Machine Identity disable/delete, Client Secret revocation, single Access Token revocation) and atomic `max_uses` counter enforces immediately and transactionally in PostgreSQL; `last_seen_at` / `last_used_at` updates throttle to at most once per 5 minutes to avoid read-path write amplification.
- **Strict transport and prefix isolation**: `web` User Sessions use `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure=true` cookies (`__Host-scytale_session` when secure, never exposed in JSON or accepted as `Bearer`); `cli` User Sessions (`scs_...`) and Machine Identity Access Tokens (`scat_...`) use `Authorization: Bearer` exclusively; distinct prefixes (`scs_`, `sccs_`, `scat_`) aid secret scanning and operational debugging.
- **Fail-closed IP and anti-enumeration posture**: Universal Auth login and API CIDR allowlists resolve client IPs strictly from TCP `RemoteAddr` unless `SCYTALE_TRUSTED_PROXIES` explicitly trusts the immediate proxy hop; password login runs dummy Argon2id verification on unknown/disabled emails and keys escalating temporary lockout on hashed normalized email across both existing and non-existing addresses.
- **Zero-SMTP self-hosted operability**: Fresh Instances bootstrap atomically (Web setup or headless `scytale-server bootstrap`, optionally gated by `SCYTALE_BOOTSTRAP_TOKEN`) with a human **Instance Admin** and initial **Organization** only; invitations (72h TTL) and password resets (1h TTL) always work via copyable one-time links and `scytale-server reset-password` break-glass, upgrading seamlessly to email dispatch when optional SMTP is configured.
- **Clean additive path post-v1**: TOTP/WebAuthn MFA (encrypted under the **System DEK**), additional Machine Identity auth methods (OIDC, Kubernetes, AWS/GCP/Azure), periodic indefinite-renewal tokens, and per-Organization SSO enforcement plug into the existing session, `System DEK`, and auth-method seams without breaking v1 schemas or credentials.

## Addendum: When the Bootstrap Token Is Required

ADR-0010 narrows the optional `SCYTALE_BOOTSTRAP_TOKEN` above. Web setup requires it unless `SCYTALE_PUBLIC_URL` is a loopback address. `scytale-server bootstrap` on the host works without it.
