# AGENTS.md — D3 Auth

Instructions for coding agents working in this repo. Humans start at [README.md](README.md).

## What this is
- Self-hosted OpenID Connect provider with one console for users, apps, groups and per-app roles. Optional
  "Sign in with D3 Auth" for D3 Cloud apps; Bindery is the reference relying party.
- Stack (locked): Node 22 (ESM, TypeScript strict) · Express · `oidc-provider` 9.x · Prisma + PostgreSQL 16 ·
  React 19 + Vite + `@d3cloud/ui` (console served as statics by the server) · `@simplewebauthn/server` 14 ·
  `otpauth` 9 · `argon2` · Vitest · Playwright · pnpm workspaces. Python SDK on Authlib.
- Planning lives outside this repo, in the Obsidian vault `../D3 Cloud Vault/D3 Auth/`. Read this file, then the
  vault, before writing code (see [Plan](#plan)). Task and ADR ids in commits look like `AUTH-T-6.8`, `AUTH-ADR-008`.

## Setup
Prerequisites: Node 22 (`.nvmrc`; `engines.node >=22.13.0`, `engine-strict=true`), pnpm 10 (`packageManager`
pnpm@10.34.5), Docker with compose (dev stack, conformance, e2e). Python 3.12 (CI; package needs >=3.11) only for
the Python SDK. PostgreSQL 16 client tools only for the backup integration tests (see Gotchas).

1. `pnpm install` (CI: `pnpm install --frozen-lockfile`). Runs `prisma generate` for the server (postinstall).
2. `pnpm dev:up` — writes `.env` with fresh local secrets if missing (never overwrites), builds the image,
   starts postgres + server on loopback (5432 / 3000), migrates, seeds the dev user and `dev-web` client.
3. Verify: `pnpm example:flow` runs a code + PKCE flow against the dev stack and prints the ID token.
4. `pnpm dev:down` when finished.

## Environment
Never invent values for secrets. `pnpm dev:up` generates local ones; for anything real, ask the user.
`.env` and `.env.*` are gitignored (except `.env.example`); never commit one. Schema: `apps/server/src/config.ts`
(fail-fast; boot refuses on a missing or weak secret).

Server (`apps/server/src/config.ts` unless noted):
| Var | Req | Purpose |
|---|---|---|
| `ISSUER` | yes | Public issuer URL, https, no trailing slash |
| `INSECURE_HTTP_ISSUER` | no | Allow http issuer; only for `localhost`/`127.0.0.1`/`*.test` |
| `DATABASE_URL` | yes | Postgres URL. Compose builds it from `POSTGRES_PASSWORD`; set it yourself only outside compose |
| `KEK` | yes | base64 of exactly 32 bytes; wraps TOTP secrets and signing keys. No backup contains it. Ask the user |
| `PEPPER` | yes | base64 >= 32 bytes; Argon2id pepper; must differ from `KEK`. Ask the user |
| `COOKIE_KEYS` | yes | Comma-separated base64 keys (>= 32 bytes each), first is current. Ask the user |
| `NODE_ENV`, `PORT`, `LOG_LEVEL` | no | Defaults production / 3000 / info |
| `OPERATOR_DISPLAY_NAME` | no | Name shown to people as the operator |
| `CONSOLE_DIST`, `BACKUP_DIR` | no | Set in the Dockerfile (`/app/public`, `/backups`) |
| `SEED_FILE` | no | State file applied idempotently on every boot |
| `CONFORMANCE_PKCE_EXEMPT_CLIENTS` | no | Conformance suite only; refused unless the issuer is `*.test` |
| `RESOURCE_SERVERS` | no | RFC 8707 resource allowlist; unset = resource indicators off |
| `APPLE_APP_IDS` | no | `<TeamID>.<bundle id>` list for passkeys; defaults to D3 Constellation |
| `RELAY_ALLOW_LOOPBACK_HTTP` | no | `1` only for CI's mock push relay |
| `MAIL_DRIVER` | no | `worker` \| `smtp` \| `log` (default `log`) |
| `MAIL_FROM`, `MAIL_RELAY_URL`, `MAIL_RELAY_SECRET`, `SMTP_URL` | no | Mail adapter. Secret: ask the user |
| `BACKUP_S3_BUCKET`, `BACKUP_S3_REGION`, `BACKUP_KMS_KEY_ID`, `BACKUP_S3_ENDPOINT` | no | Offsite backups; KMS key required with a bucket; endpoint for S3-compatible testing only |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | no | Backup credentials. Ask the user |
| `BACKUP_AT`, `DRILL_AT` | no | UTC `HH:MM` (defaults 02:30 / 03:30) |
| `D3AUTH_VERSION`, `D3AUTH_REVISION` | no | Reported in `/.well-known/d3-app.json` (`src/service.ts`); nothing in the repo sets them |
| `PG_TOOLS_PREFIX` | no | Run `pg_dump`/`pg_restore` through e.g. `docker exec -i <container>` (`src/backup/pg.ts`) |

Compose: `POSTGRES_PASSWORD` (required, no fallback), `D3AUTH_TAG` (image tag, default `local`), `TUNNEL_TOKEN`
(tunnel overlay only; ask the user). Tests/tools: `SHADOW_DATABASE_URL` (migration drift check only), `KEEP_STACK`
(conformance), `ZAP_TARGET` (ZAP scan), `EXAMPLE_URL` / `E2E_NO_SERVER` (e2e). Express example: `D3AUTH_ISSUER`,
`D3AUTH_CLIENT_ID`, `D3AUTH_CLIENT_SECRET`, `PORT`, `BASE_URL`, `D3AUTH_SSO_MODE` (all default to the dev stack).
Mail relay Worker secrets (`wrangler secret put`): `RELAY_SECRET`, `RELAY_SECRET_<CLIENT>`, `ALERT_TO`.

## Commands
```bash
pnpm lint && pnpm typecheck && pnpm test   # lint → unit, across the workspace (pnpm test excludes e2e)
pnpm --filter d3auth-console build         # console build + interaction bundle budget (REQ-077), run in CI's unit job
pnpm --filter d3auth-server exec vitest run --project unit test/unit/config.test.ts   # one unit file
pnpm --filter d3auth-server dev            # tsx watch; needs the env above exported (see Gotchas)

# Integration + adversarial: needs Postgres (pnpm dev:up) and a *_test database
DATABASE_URL=postgresql://d3auth:d3auth@127.0.0.1:5432/d3auth_test pnpm --filter d3auth-server test:integration
DATABASE_URL=postgresql://d3auth:d3auth@127.0.0.1:5432/d3auth_test pnpm --filter d3auth-server test:adversarial

# Migration drift check, as CI runs it (from apps/server, with a `shadow` database created)
SHADOW_DATABASE_URL=postgresql://d3auth:d3auth@127.0.0.1:5432/shadow \
  pnpm exec prisma migrate diff --from-migrations prisma/migrations --to-schema prisma/schema.prisma --exit-code
pnpm --filter d3auth-server db:migrate     # prisma migrate dev: create a new migration against the dev DB

./conformance/run.sh                       # four OpenID plans: Basic, Config, RP-Initiated + Back-Channel Logout
KEEP_STACK=1 ./conformance/run.sh          # then inspect https://localhost.emobix.co.uk:8443
pnpm --filter e2e exec playwright install --with-deps chromium   # once
pnpm e2e                                   # Playwright, phone + desktop, axe sweep; needs pnpm dev:up

# Semgrep, as CI runs it (semgrep must be installed)
(cd .semgrep && semgrep --test --metrics=off .)
semgrep scan --metrics=off --error --config p/jwt --config p/owasp-top-ten --config p/typescript \
  --config p/nodejs --config .semgrep/d3auth.yml .

# Python SDK
pip install -e './packages/auth-client-python[fastapi,dev]'
python -m pytest packages/auth-client-python -q
```
No formatter is configured; match the surrounding code.

## Definition of done
CI (`.github/workflows/ci.yml`, on every PR and push to `main`) is gated, cheapest first; each job must pass:
lint (`pnpm lint`, `pnpm typecheck`) → unit (`pnpm test`, console build/budget) → integration (drift check,
`test:integration`, `test:adversarial`) → conformance → e2e. Beside them: semgrep (zero findings), python-sdk
(pytest + the FastAPI example builds), app-contract (d3-app-contract suite; skipped, never green, when its image
cannot be pulled). Locally, at minimum run `pnpm lint && pnpm typecheck && pnpm test`; add integration when you
touch the server's DB code, the Python tests when you touch `packages/auth-client-python` or `examples/fastapi`.
A schema change needs a new migration and a clean drift check. Update the vault SOW as tasks land.

Security gate (Phase 5, passed; keep it green): conformance suite (Basic, Config, RP-Initiated + Back-Channel
Logout) green in CI · adversarial suite green · ASVS 5.0 L2 self-assessment (V6/V7/V9/V10) in the vault ·
Semgrep zero · ZAP no High (nightly `security.yml`).

## Layout
```
apps/server            provider + interaction UI routes + console/account API + CLI (src/cli: recover,
                       set-password, seal-admin, backup, state = export/import, dev-seed, rotate-keys)
apps/server/prisma     schema.prisma + migrations/ (applied on boot after a pre-migration pg_dump)
apps/console           React app: /login/* (phone-first), /account/*, /admin/*
packages/auth-client   @d3cloudio/auth-client (TS SDK + React button)
packages/auth-client-python   d3auth-client (Authlib Starlette wrapper for FastAPI)
workers/mail-relay     Cloudflare Worker: POST /send via send_email; cron readiness probe
examples/              express (dual-login), fastapi, ios
e2e/                   Playwright flows F0–F7, CSP, login-CSRF, a11y
conformance/           OpenID conformance suite harness (runs in CI)
security/zap/          nightly authenticated ZAP scan
.semgrep/              custom rules (d3auth.yml) and their self-tests
scripts/               dev-env.mjs (writes .env), shipyard-labels.sh (image labels)
docs/                  install.md, consumer-contract.md, registration-keys.md, runbooks/ (deploy, upgrade-rollback, backup-restore,
                       key-rotation, sealed-admin, break-glass)
```
Never hand-edit: `apps/server/src/generated/` (Prisma client), `dist/`, `pnpm-lock.yaml` (let pnpm write it),
`conformance/logs/`, Playwright reports. Don't edit a migration that is already on `main`; add a new one.

## Non-negotiables
- **Never bypass the provider's validation.** No custom redirect matching, no PKCE exceptions for any real client
  (the only exemption is ADR-002's conformance-suite clients, refused by config on anything but a `.test` issuer),
  no `alg` other than ES256/RS256, no `alg=none`.
- **Login is a state machine.** Only the `complete` state calls `interactionFinished`. No boolean "MFA pending" flags.
- **Deny by default.** No grant → `access_denied` before any interstitial, audited. The never-regress invariant.
- **Link identities by `(iss, sub)`** in every SDK and example. Never by email.
- **Roles claim is per-app.** A token never reveals another app's roles. Groups never appear in tokens.
- **Secrets at rest**: Argon2id + pepper for passwords; AES-256-GCM under `KEK` for TOTP secrets and signing keys;
  hashed client secrets shown once. Boot refuses without `KEK`, `PEPPER`, `COOKIE_KEYS`.
- **Every mutation and auth event writes an audit row.** Logs never contain tokens, secrets, passwords or codes.
- **Anti-features**: no dynamic client registration, no WebFinger, no wildcard redirect URIs, no telemetry, no
  social login, no public signup. Registration keys (below) are not dynamic registration: no key, no
  registration, and only the owner makes keys.
- **Throttle before hashing**: per-account 4 free → doubling to 10 min (soft, never lockout); per-IP
  (`CF-Connecting-IP`) 20 free → doubling.
- **Cookies**: `__Host-` prefix, `Secure; HttpOnly; SameSite=Lax; Path=/` — set the provider cookie path to `/`, not
  the mount path. One exception: the provider pins the interaction *resume* cookie's path to the resume URL, so it
  is `__Secure-d3auth_resume`.
- **No host ports.** Cloudflare Tunnel only; `provider.proxy = true`. `docker-compose.yml` publishes none; the Zima
  host adds `docker-compose.tunnel.yml`, never the dev overlay.

## The native app contract (AUTH-P-9, AUTH-ADR-008)
D3 Constellation signs in **through the browser** with the `constellation` preset (`d3-constellation`, public,
PKCE, `d3constellation://oauth/d3auth`); D3 Auth has no native password sign-in. One grant mints a token per audience:
- **Resources** (`src/oidc/resources.ts`): `RESOURCE_SERVERS` (any client), D3 Auth's own issuer, and every enabled
  app's `home_url` origin — the last two only for the Constellation client, and an app's only while the person
  holds a grant to it. Ungranted apps are *rejected in the grant* (so sign-in goes on) and refused at the token
  endpoint on every refresh.
- **Judge before rotating.** `rotateRefreshToken` refuses an unallowed `resource` *before* the provider consumes the
  refresh token; otherwise a refusal burns the token and the next refresh reads as reuse, revoking the whole grant.
- **`prompt=none`** is honoured for the Constellation client only (`session-lifetime.ts`); every other native client
  keeps the provider's rule.
- **Bearer on the APIs** (`src/console/bearer.ts`): a token audienced at the issuer, `at+jwt`, from the Constellation
  client, carrying `gid` (the grant, added by `extraTokenClaims` for this audience only) — then the grant, the
  person and their Constellation access are re-checked on every request. Native step-up is a passkey or code, never
  a password, recorded in `native_step_up` per grant.
- **problem+json** (`src/console/problems.ts`) for Bearer requests or `Accept: application/problem+json`; the
  console keeps `{error, message}`.
- **Deleting your account from the app** (AUTH-T-10.3, AUTH-ADR-009): `POST /api/account/delete
  {confirmation: <issuer host>, totp}` with the Constellation grant's own-audience Bearer only. The code is checked
  first, then the last active owner gets `409 last_owner`. Otherwise the person is suspended with `delete_after` a
  week out, and every provider session (back-channel logout), token, trusted device, push registration and native
  step-up ends. Reactivate cancels it. The daily `purge-deleted-accounts` job (04:00 UTC) deletes the row, and
  everything under it goes by cascade. `inviteAccept` stays null: invites are accepted in the browser (decided
  2026-12-16, AUTH-T-10.2 cancelled, same reasoning as AUTH-ADR-008).
- **"Open in D3 Constellation"** (AUTH-T-10.1): `apps/console/src/shared/OpenInConstellation.tsx` on the person and
  group pages, Apple devices only, linking to `d3constellation://<host>/d3auth/{person|group}/<id>`.
- **Sign-in approval and login alerts** (AUTH-T-10.5, `src/account/approvals.ts`):
  - An account with a code or passkey and a device registered for `d3auth.signin-approval` gets `push` among its
    factors. It is never offered alone.
  - The browser posts `/api/interaction/:uid/approval` to show a number, and D3 Constellation is pushed
    `d3auth/approval/<id>`. The app reads `GET /api/account/approvals/:id` (three choices) and answers
    `POST {number}|{deny:true}` once.
  - The browser polls `/approval/:id`. An approved approval is consumed once and advances the machine with
    `factor_verified: push`, which records `amr` `pop`.
  - Limits: two minutes, five approvals per sign-in, and a wrong number or a denial counts as a failed factor.
  - Every sign-in that didn't come through the phone pushes `d3auth.login`, linking to `d3auth/sessions`.
- `/.well-known/d3-app.json` (`src/wellknown/d3-app.ts`); the `app-contract` CI job runs the d3-app-contract suite
  with no token (the contract repo and image are public); when the image cannot be pulled, `contract-suite` writes
  the reason to its summary and `app-contract` is skipped, never green (CON-T-002).

## Registration keys (AUTH-ADR-011)
An owner-issued key (`d3ak_<lookup>_<secret>`, Settings → Registration keys) registers **web** apps from a manifest
without the console: `PUT /api/register/apps/:clientId` with `Authorization: Bearer`, idempotent, answering 201 with
the client secret the first time. Code: `src/admin/registration-keys.ts` (service, host rules),
`src/admin/register-routes.ts` (API), alert rule `registration_key_used`. Docs: [docs/registration-keys.md](docs/registration-keys.md).
- A key may only use addresses on its host list, only change apps a key registered (`app.registered_by_key_id`),
  never remove a role in use, never touch people/groups/grants/settings. Keep it that narrow.
- The actor on every audit row is the owner who made the key, with `via: registration_key` in the detail; a key
  dies when its owner is no longer an active owner.
- Refusals are problem+json (Bearer requests, `console/problems.ts`): read `code`, not `error`. Don't reuse a code
  the contract registers (`not_allowed` means `forbidden_role`).
- Coding agents: register a new app with the key in `D3AUTH_REGISTRATION_KEY` rather than asking the owner to
  paste a manifest; never print the returned secret into a log or chat, write it straight into the app's env.

## Conventions
- TypeScript strict, ESM, `typescript-eslint` strictTypeChecked; unused args start with `_`; `eqeqeq`; no empty
  `catch` (auth code never swallows an error).
- Console: `d3-check-usage` runs in its lint — no raw hex, no shadows, design tokens only.
- Copy sounds like a person; the operator display name is configurable.
- Tests sit beside each package in `test/`: server `test/unit`, `test/integration`, `test/adversarial` (one file per
  attack class; the security gate, REQ-128). Python SDK tests in `packages/auth-client-python/tests`.
- Commits: one plain-English sentence saying what changed, often prefixed with the task id
  (`AUTH-T-6.8: close() waits for an in-flight refresh`); body explains why. **No Co-Authored-By or AI attribution.**
- Branches `fix/…`, `feat/…`, `docs/…`, `ci/…`; PRs into `main`, merged with a merge commit.
- Write an ADR (in the vault) for any deviation from the plan. **No time estimates** anywhere — T-shirt sizes only.

## Rules / never do
- **Deploy only through Shipyard, with the owner's approval.** CI publishes images to GHCR from `main` only after
  every job is green; nothing auto-deploys. Never SSH to the host, edit a compose file there, or run
  `docker compose pull/up` on it — a hand deploy is drift and Shipyard refuses the next one. Only a SHA on the
  default branch, green, and ahead of live can ship; a refusal names the gate and the fix — read it, don't retry.
  d3auth is approval-required: a deployer approves in the console; say so and stop. The runbooks' manual steps are
  for the operator.
- **Migrations:** the commit that changes the schema carries a `Shipyard-Migration: expand|contract|none` trailer
  (default `none`; see docs/runbooks/deploy.md §10.5). A `contract` release is never auto-rolled back — a restore is
  a person's decision in the console.
- Never run integration tests against a database not named `*_test` (setup drops its `public` schema).
- Never `wrangler deploy` the mail relay, push a `python-v*` tag (publishes to PyPI), or push to `main`.
- Never weaken `pnpm-workspace.yaml`'s supply-chain settings or add to `onlyBuiltDependencies` without saying why.
- Never put a secret, token, KEK or real `.env` in the repo, a log line, or a test fixture.

## Gotchas
- The server does not load `.env` itself; compose passes it (`env_file`). Outside compose, export the variables.
- Dependencies newer than 7 days are refused (`minimumReleaseAge`), as are provenance downgrades and git/tarball
  transitive deps. Pick an older version rather than loosening the policy.
- `@d3cloud/ui` is installed from a GitHub release tarball URL, not the npm registry.
- Backup integration tests need `pg_dump` 16 (a newer one refuses an older server). Without local tools they set
  `PG_TOOLS_PREFIX="docker exec -i d3-auth-postgres-1"` and run them inside the dev stack's postgres container.
- e2e's global setup re-seeds with `pnpm dev:seed` every run, and starts the Express example on :4000 unless
  `E2E_NO_SERVER` is set. The Express and FastAPI examples share the `dev-web` client at :4000: one at a time.
- `scripts/shipyard-labels.sh` reads the trailer from the HEAD commit of the image build (on `main`, that is the
  commit that lands last — a merge commit when PRs are merged that way).
- Conformance has a 30-minute CI timeout (R-12): an over-long run is a failure, not a wait.

## Plan
`../D3 Cloud Vault/D3 Auth/`:
- **Scope of Work.md** — phases P0–P7, every task with REQ ids; check tasks off as they land.
- **Requirements Register.md** — REQ-001…REQ-140, the traceability spine.
- **Architecture.md**, **Data Model.md**, **API Contract.md**, **UX Flows & Screen Inventory.md**, **Glossary.md**.
- **ADR-001** — why `oidc-provider` on Node 22, not Python/Authlib.
- **ADR-002** — conformance profile: test-only PKCE exemption; `SameSite=Lax` kept over POST authorization;
  expected-results register.
- **Risk Register.md**, **Test Strategy.md**, **Phase Plans/** — open the phase plan before starting a phase.

## Related
- `D3Cloud-io/d3-design-system` — `@d3cloud/ui`, the console's components.
- `D3Cloud-io/d3-app-contract` — the D3 App contract suite run by the `app-contract` CI job.
- D3 Constellation (native app), Bindery and Immich sign in through D3 Auth. Shipyard deploys it.
