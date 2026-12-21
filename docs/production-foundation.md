# Production foundation: architecture and rollout

Status: implementation plan; this document does not claim that multi-tenancy or durable storage is implemented.

## Release gate

The current application is a single-workspace prototype. Do not onboard unrelated companies or process real customer data until every gate below is implemented and verified. In particular, the current Render configuration points SQLite at `/tmp/guestflow.db`; this is ephemeral storage and must never be treated as durable.

## Target architecture

### Identity and tenant model

- `companies`: immutable UUID primary key, legal/display name, normalized unique slug, status, plan, created/updated timestamps.
- `users`: UUID primary key, company foreign key, normalized email, password hash (Argon2id preferred), display name, role, active flag, timestamps. Unique constraint on (company_id, normalized_email).
- Roles: `owner`, `admin`, `agent`, `viewer`. Authorization is enforced server-side for every route and mutation; hiding UI controls is not authorization.
- Sessions contain only user ID and company ID, are rotated at login, invalidated on logout/password change, and revalidated against active user/company records.
- Invitations use cryptographically random, single-use, hashed tokens with short expiry. Never expose invite tokens in logs.
- The first owner is created through a one-time bootstrap flow protected by a deployment secret; disable bootstrap permanently after success.

### Tenant-owned records

Every customer-data table must carry a non-null `company_id` foreign key: enquiries, knowledge, reply_templates, activity, enquiry_tasks, internal_notes, and any future mailbox, message, attachment, subscription, and audit tables. Use composite foreign keys where practical so a child row cannot reference a parent from another tenant.

All reads, updates, deletes, joins, aggregates, exports, background jobs, and email actions must be tenant-scoped. Derive tenant identity from the authenticated server-side session, never from a submitted form field, URL parameter, header, or client-controlled company ID.

Assignments must reference a user in the same company (composite constraint on company_id/user_id); do not retain free-text employee assignment as the authoritative relationship.

### Durable database

- Use managed PostgreSQL in production, with migrations (Alembic) and connection pooling.
- Keep SQLite only for isolated unit tests if its behavior is compatible with production queries.
- Configure TLS for database connections and least-privilege credentials.
- Do not use Render ephemeral filesystem for application data.
- Before migration: create and verify a backup, record row counts/checksums, run migration in staging, validate relationships and representative records, then perform a controlled cutover.
- Backups must be automated, encrypted, retained according to a documented policy, and periodically restore-tested.

### Email and AI boundaries

- Mailbox connections belong to a company and are encrypted at rest; OAuth tokens are secrets and must never be rendered to users or logged.
- Inbound messages must be deduplicated by provider/message identifiers and linked to the correct company mailbox and conversation.
- Outbound sending must use the connected company mailbox, preserve provider thread identifiers, and record provider acceptance separately from delivery.
- AI drafts may use only the active company's verified knowledge and enquiry data. Enforce tenant scoping before building prompts. Never allow one tenant's facts, messages, or files into another tenant's context.
- Sending remains an explicit human action until a separately designed and tested automation policy is approved.

## Required migration sequence

1. **Characterize current behavior:** preserve existing workflow tests and add route-level tests for authorization, CSRF, invalid IDs, and failure paths.
2. **Introduce schema migrations:** create the first company and owner mapping for legacy records in a transaction. Add company IDs to every tenant-owned table. Fail closed if any record cannot be mapped; never silently drop or orphan data.
3. **Implement identity:** password hashing, login throttling, session rotation, role checks, invitation lifecycle, account recovery, and owner bootstrap.
4. **Enforce isolation:** update every SQL query and mutation, then add adversarial tests with two companies. Tests must prove cross-tenant read, write, delete, assignment, search, analytics, task, note, activity, export, and email access are denied.
5. **Move to PostgreSQL:** add migrations and staging validation; do not switch production until backup/restore and rollback are rehearsed.
6. **Add employee directory and mailbox integrations:** only after isolation and durable storage are released.
7. **Production security review:** inspect secrets, cookies, CSRF, rate limits, dependency vulnerabilities, logs/PII, backups, tenant boundaries, and operational recovery.

## Minimum acceptance tests

- Company A cannot read, enumerate, infer, modify, delete, export, or send messages for Company B's records, even by guessing numeric IDs.
- A user cannot assign work to a user from another company.
- Every list, count, search, analytics query, activity feed, and customer history is scoped to the current company.
- Deactivated users and suspended companies lose access immediately, including existing sessions.
- Invalid, expired, reused, and cross-company invitations fail safely.
- A migration from the current schema preserves every row and maps all legacy rows to the explicitly selected initial company.
- PostgreSQL integration tests pass; backups can be restored to a clean environment.
- No production release is approved while any tenant-isolation test is failing or skipped.

## Work completed on the foundation branch

- Added route-level regression coverage for workspace authentication boundaries, public enquiry access, safe post-login redirects, and the real enquiry lifecycle (start work, save draft, explicit approval, approval revocation after edits, blocked premature sending, and explicit closure).
- Added a GitHub Actions workflow to run the unittest suite on pushes to main/feature branches and on pull requests.
- Added support for a Werkzeug password hash in `ADMIN_PASSWORD_HASH`; it takes precedence over the legacy plaintext `ADMIN_PASSWORD` setting. Existing deployments remain compatible during migration.
- Added baseline browser security response headers (content-type sniffing protection, clickjacking protection, referrer policy, restricted device permissions, frame-ancestor policy, and HSTS on HTTPS) with regression tests.
- Added a rolling 15-minute IP-based login throttle (10 failed attempts), expired-attempt cleanup, and reset after successful authentication, with regression tests. It deliberately does not trust arbitrary forwarded-IP headers.
- Added a company record and per-user accounts with stored password hashes, company-bound invitation records, 48-hour single-use invitation tokens stored only as SHA-256 hashes, account activation, active-user/company checks on every request, and server-side owner/admin/agent/viewer role enforcement. Viewer accounts are read-only. The legacy admin environment settings bootstrap the initial workspace owner only; subsequent authentication uses the account's stored password hash.
- Added `company_id` ownership columns and indexes to enquiries, knowledge, reply templates, activity, tasks, and internal notes, backfilling existing rows to the legacy workspace. Workspace list/detail/search/analytics reads and record mutations are scoped to the authenticated session company. Added an adversarial test proving a second company cannot read or modify the first company's enquiry and cannot see its knowledge entries. Added SQLite integrity triggers for valid company ownership, same-company parent references, and same-company employee assignments; enabled SQLite foreign-key enforcement for the identity/invitation relationships.
- Added a team management page and invitation acceptance flow. Invitations are generated as links for an owner/admin to share; no invitation email is sent yet. Owners and admins can change employee roles and disable/reactivate non-owner accounts; admins cannot grant admin privileges, and a user cannot disable their own account.
- Important limitation: this is still operated as one legacy workspace and is not yet released as multi-company SaaS. The existing six customer-data tables and workspace queries now carry company ownership and session scoping, but second-company onboarding remains disabled until exhaustive tenant-boundary coverage, comprehensive composite relational constraints, PostgreSQL migrations, and operational safeguards are complete. Do not onboard unrelated companies.
- These tests cover the existing workflow, account/role foundation, and representative cross-company isolation cases on SQLite. They do not prove exhaustive tenant isolation, PostgreSQL compatibility, full relational constraints, account recovery, public tenant onboarding, or production readiness.
- Latest GitHub Actions verification on 21 December 2026: all 50 unit tests passed on Python 3.12; the separate application smoke/compile workflow also passed. Subsequent changes must be re-verified before this count is treated as current. This verifies the current single-workspace account foundation and existing app behavior, not multi-company tenant isolation or PostgreSQL readiness.

## Current known blockers (verified in the current code)

- One legacy workspace with owner/admin/agent/viewer accounts and invitation flow; no self-service company registration or multi-company access yet.
- Company IDs and session-scoped SQL are now present for the six existing customer-data tables, with a two-company isolation regression test. However, the schema still lacks comprehensive composite foreign keys and PostgreSQL migrations, and there is no public company-registration/onboarding flow.
- New enquiry assignments now select active employees from the authenticated company and store the employee user ID; attempts to assign a user from another company are rejected by both route validation and a database trigger. The enquiry detail page includes the assignment selector. Historical free-text assignment values remain for backward compatibility. The public enquiry form is explicitly routed to the single legacy workspace until tenant-specific public intake is implemented.
- Render configuration sets DATABASE_PATH to /tmp/guestflow.db.
- No automated off-site backup/restore workflow.
- Mail sending in the current app remains SMTP-only; OAuth mailbox connection and inbound sync are not yet wired into application routes or tenant-scoped persistence. A provider adapter module now contains Gmail/Microsoft OAuth URL and code-exchange helpers, signed company/user-bound OAuth state, Fernet token encryption helpers, normalized inbox fetching, and thread-aware reply calls. It is not a production integration until the tenant model, mailbox persistence, callbacks, sync worker, and end-to-end provider tests are complete.
- AI drafting is disabled until an API key is configured.

## Email integration work started

- Added `mail_providers.py` with provider-specific Gmail and Microsoft 365 OAuth endpoints/scopes, authorization-code and refresh-token exchange, signed short-lived OAuth state bound to company/user/provider, encrypted token helpers, normalized inbox message retrieval, and thread-preserving replies. Gmail retrieval is restricted to the inbox.
- Added unit tests for authorization URLs, OAuth state tampering, token encryption, normalized Gmail message retrieval, and Gmail thread reply headers. Added the `cryptography` dependency for Fernet encryption. The Gmail send test asserts the provider API response through a deterministic mock.
- This is an adapter layer only: no OAuth callback, connected-mailbox UI, persistent mailbox/token table, background inbound sync, deduplication store, or in-app conversation timeline is wired yet. Do not configure production credentials or claim mail integration is live.

## Deferred product backlog

- Add a user-selectable English / Icelandic interface. Implement after the tenant/account foundation is stable, using a centralized translation catalog rather than scattered inline conditionals. Store each user's language preference with their account; use a sensible browser-language default for first visit. Translate navigation, forms, statuses, validation, onboarding, and transactional email templates consistently. Customer-written content and AI-generated replies should retain their intended language and must not be blindly translated.

## Deployment policy

This branch is intentionally isolated from `main`. Do not merge a partial schema or identity scaffold into production. Do not provision paid database, email, AI, storage, or payment services without explicit cost approval. A release must include migrations, tests, rollback instructions, and a verified deployment report.
