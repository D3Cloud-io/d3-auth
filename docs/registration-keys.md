# Registration keys

A registration key lets a deploy script or a coding agent register an app from its manifest, so a
new app needs no trip to the console (AUTH-ADR-011). The owner makes the key once; after that, the
first deploy of an app registers it and gets its client secret back, and later deploys keep it in
line with the manifest.

This is not dynamic client registration (REQ-014 still holds): nobody can register anything without
a key, and a key can only be made by the owner with fresh proof.

## What a key can and cannot do

| A key can | A key cannot |
|---|---|
| Register a **web** app (`confidential_web`) from a manifest | Register a native app |
| Update an app a key registered | Touch an app registered in the console |
| Give such an app a new client secret | Remove a role somebody holds |
| Read such an app's connection sheet | See or change people, groups, access, settings or keys |

- **Hosts.** Every address in the manifest (redirect URIs, post-logout URIs, back-channel logout,
  `home_url`) must be on the key's host list: exact hosts (`notes.example.com`) or a wildcard below a
  domain (`*.example.com`, which does not match `example.com` itself). A wildcard needs at least two
  labels after it, so `*.com` is refused. An existing app can only be changed while all its current
  addresses are still on the list.
- **The manifest** is parsed exactly as a pasted one is (`apps/server/src/admin/manifest.ts`):
  exact redirect URIs, no wildcards or fragments, https except on localhost.
- **The owner's own access.** Registering grants the owner who made the key the manifest's first
  role, as the console does (ADR-007). Anybody else is given access in the console.
- **Lifetime.** A key stops working when it is revoked, when it expires (optional, 1–365 days), or
  when the person who made it is no longer an active owner.
- **Every use is audited** (`app.registered`, `app.updated`, `app.secret_rotated` with
  `via: registration_key`; refusals as `registration_key.refused`) and the alert recipients are
  emailed within five minutes (rule `registration_key_used`). Wrong keys are throttled before any
  hashing.

## Making a key

**Settings → Registration keys** in the console: a name (who holds it, so the alerts make sense),
the hosts it may register apps on, and an optional expiry. The key is shown once:

```
d3ak_<16 hex>_<43 characters>
```

Keep it where the tool that registers apps reads it from, e.g. `D3AUTH_REGISTRATION_KEY` in a
shell profile. Only the Argon2id of its secret half is stored.

## The API

Send the key as `Authorization: Bearer d3ak_…`. Refusals are RFC 9457 `application/problem+json`:
the reason is in `code`, the sentence in `detail`, and manifest or host problems in `problems`.

### `PUT /api/register/apps/:clientId` — register or update

The body is the app's manifest; its `client_id` must match the path. Idempotent, so a deploy can
send it every time.

```bash
curl -sS -X PUT "$D3AUTH_ISSUER/api/register/apps/notes" \
  -H "Authorization: Bearer $D3AUTH_REGISTRATION_KEY" \
  -H 'Content-Type: application/json' \
  --data @notes.d3auth.json
```

- **201** — registered. The body has `secret` (shown this once), `connection` (every value the app
  needs, as on the console's connection sheet), `app`, and `grantedOwner`.
- **200** — already registered by a key; brought in line with the manifest. `diff` says what changed.
  No secret.
- **400** `invalid_manifest` / `client_id_mismatch` · **403** `outside_hosts` (with `problems`),
  `not_managed` (registered in the console), `host_not_allowed` · **409** `roles_in_use` (with
  `blocking`; remove the role in the console).

### `POST /api/register/apps/:clientId/secret` — a new client secret

For when the secret was lost. Answers `{ secret, connection }`; the old secret stops working at once.

### `GET /api/register/apps/:clientId` — the connection sheet

`{ app, connection }`, never a secret.

### `GET /api/register` — which key is this

`{ issuer, key: { name, lookup, allowedHosts, expiresAt } }`. A cheap way to check a key works.

## Putting the secret into the app

D3 Auth hands the secret back once; where it goes is the deployer's job. Today that is the app's env
file on its host (`D3AUTH_CLIENT_SECRET`), next to `D3AUTH_ISSUER` and `D3AUTH_CLIENT_ID`. Once
Citadel's vault exists, it goes there instead.

If the secret is lost between registering and storing it, `POST …/secret` makes a new one.
