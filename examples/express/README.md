# Express example

A relying party on [`@d3cloudio/auth-client`](../../packages/auth-client): authorization code +
PKCE with `state` and `nonce`, identity by `(iss, sub)`, its own session cookie, back-channel and
RP-initiated logout, and dual login — a local account beside *Sign in with D3 Auth*, linked
explicitly and unlinked only with the local password, with an `ssoMode` of `off`, `optional` or
`required`. It is what the [consumer contract](../../docs/consumer-contract.md) asks of every app,
and the app the end-to-end tests sign in to.

## Against the local dev stack

```bash
pnpm dev:up                      # D3 Auth on localhost:3000, seeded with a dev client
pnpm --filter d3auth-express start
open http://localhost:4000
```

## Against a deployed D3 Auth

Register the app in the console first (**Apps → Add an app**, a confidential web app, redirect URI `<BASE_URL>/callback`), grant yourself access, then:

```bash
cp .env.example .env             # issuer, client id and secret, and this app's own base URL
docker compose -f docker-compose.demo.yml up -d --build
```

The app needs a public URL of its own, because the redirect URI must be an exact `https` match for
a confidential client.

| Variable | What it is |
|---|---|
| `D3AUTH_ISSUER` | `https://auth.d3cloud.io` |
| `D3AUTH_CLIENT_ID` | the client id you registered |
| `D3AUTH_CLIENT_SECRET` | shown once when the client was created |
| `BASE_URL` | where this app is reachable, e.g. `https://demo.d3cloud.io` |
